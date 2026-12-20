package strongswan

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// This file renders the extra per-client IKEv2 downloads next to the Apple
// .mobileconfig: an Android strongSwan .sswan profile, the bare CA
// certificate, and a MikroTik RouterOS .rsc client script. The .sswan and
// .rsc files embed the client password in cleartext (both formats require
// it), so treat them like config links.

// caDER decodes and validates a PEM CA certificate, returning its DER form.
func caDER(caPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("ikev2: CA certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ikev2: CA certificate does not parse: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("ikev2: certificate is not a CA certificate")
	}
	return block.Bytes, nil
}

// CACertPEM validates the panel CA and returns it as a PEM file body for
// manual import (Android native VPN, MikroTik, Windows).
func CACertPEM(caPEM []byte) ([]byte, error) {
	der, err := caDER(caPEM)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// deterministicUUID derives a stable RFC 4122 version-5-shaped UUID from a
// seed, so re-downloading and re-importing a profile replaces the previous
// copy on the device instead of stacking duplicates.
func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte("3x-ui-ikev2\x00" + seed))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type androidRemote struct {
	Addr string `json:"addr"`
	ID   string `json:"id"`
	Cert string `json:"cert"`
}

type androidLocal struct {
	EAPID        string `json:"eap_id"`
	SharedSecret string `json:"shared_secret"`
}

type androidSplit struct {
	Subnets []string `json:"subnets"`
}

type androidProfile struct {
	UUID           string        `json:"uuid"`
	Name           string        `json:"name"`
	Type           string        `json:"type"`
	MTU            int           `json:"mtu,omitempty"`
	DNSServers     []string      `json:"dns-servers,omitempty"`
	Remote         androidRemote `json:"remote"`
	Local          androidLocal  `json:"local"`
	SplitTunneling *androidSplit `json:"split-tunneling,omitempty"`
}

// AndroidProfile renders a strongSwan Android VPN Client profile (.sswan,
// JSON/UTF-8) for one client. profileKey identifies the inbound so the UUID
// stays stable per inbound+client+server across re-downloads. Proposals are
// left to the app defaults, which negotiate against the server list; pinning
// one proposal here could only narrow what already works.
func AndroidProfile(displayName, profileKey string, s Settings, c Client, caPEM []byte) ([]byte, error) {
	s = s.WithDefaults()
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateClient(c); err != nil {
		return nil, err
	}
	der, err := caDER(caPEM)
	if err != nil {
		return nil, err
	}
	if displayName == "" {
		displayName = "IKEv2"
	}
	name := displayName
	if !strings.Contains(name, c.Username) {
		name = displayName + " - " + c.Username
	}
	profile := androidProfile{
		UUID: deterministicUUID(profileKey + "\x00" + s.ServerAddress + "\x00" + c.Username),
		Name: name,
		Type: "ikev2-eap",
		MTU:  s.ClientMTU,
		Remote: androidRemote{
			Addr: s.ServerAddress,
			ID:   s.ServerAddress,
			Cert: base64.StdEncoding.EncodeToString(der),
		},
		Local: androidLocal{EAPID: c.Username, SharedSecret: c.Password},
	}
	if len(s.DNSServers) > 0 {
		profile.DNSServers = append([]string(nil), s.DNSServers...)
	}
	if s.TunnelMode == "split" && len(s.SplitNetworks) > 0 {
		profile.SplitTunneling = &androidSplit{
			Subnets: append([]string(nil), s.SplitNetworks...),
		}
	}
	out, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// mikrotikName is the unique RouterOS object name for one client: readable
// username plus a short hash of server+username so two panels/servers or
// sanitized collisions never share objects.
func mikrotikName(s Settings, c Client) string {
	user := identCleanRe.ReplaceAllString(strings.ToLower(c.Username), "-")
	user = strings.Trim(user, "-.")
	if len(user) > 24 {
		user = strings.Trim(user[:24], "-.")
	}
	if user == "" {
		user = "client"
	}
	sum := sha256.Sum256([]byte(s.ServerAddress + "\x00" + c.Username))
	return "xui-ikev2-" + user + "-" + hex.EncodeToString(sum[:4])
}

// routerOSQuote renders s as a RouterOS double-quoted string. Backslash,
// quote and dollar (variable expansion) are escaped; control bytes become
// \XX hex escapes. ValidateClient already rejects CR/LF/NUL in passwords.
func routerOSQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\\' || ch == '"' || ch == '$':
			b.WriteByte('\\')
			b.WriteByte(ch)
		case ch < 0x20 || ch == 0x7f:
			fmt.Fprintf(&b, "\\%02X", ch)
		default:
			b.WriteByte(ch)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// routerOSComment makes arbitrary text safe for a single # comment line.
func routerOSComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// proposalTokens splits a swanctl proposal list into trimmed tokens.
func proposalTokens(list string) []string {
	parts := strings.Split(strings.ToLower(list), ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hasToken(list, want string) bool {
	for _, p := range proposalTokens(list) {
		if p == want {
			return true
		}
	}
	return false
}

// mikrotikPhase1 maps a server IKE proposal RouterOS can express exactly
// (classic enc/hash/DH) to profile parameters. AEAD/curve proposals are
// skipped: RouterOS profile enc-algorithm has no GCM/ChaCha option.
func mikrotikPhase1(s Settings) (enc, hash, dh string, ok bool) {
	for _, cand := range []struct{ token, enc, hash, dh string }{
		{"aes256-sha256-modp2048", "aes-256", "sha256", "modp2048"},
		{"aes128-sha256-modp2048", "aes-128", "sha256", "modp2048"},
		{"aes256-sha384-modp3072", "aes-256", "sha384", "modp3072"},
		{"aes256-sha512-modp4096", "aes-256", "sha512", "modp4096"},
		{"aes256-sha256-ecp256", "aes-256", "sha256", "ecp256"},
		{"aes256-sha384-ecp384", "aes-256", "sha384", "ecp384"},
	} {
		if hasToken(s.IKEProposals, cand.token) {
			return cand.enc, cand.hash, cand.dh, true
		}
	}
	return "aes-256", "sha256", "modp2048", false
}

// mikrotikPhase2 maps a server ESP proposal to RouterOS proposal parameters
// with pfs-group=none, preferring an exact no-DH match.
func mikrotikPhase2(s Settings) (enc, auth string, ok bool) {
	for _, cand := range []struct{ token, enc, auth string }{
		{"aes256-sha256", "aes-256-cbc", "sha256"},
		{"aes128-sha256", "aes-128-cbc", "sha256"},
		{"aes256-sha512", "aes-256-cbc", "sha512"},
		{"aes128-sha512", "aes-128-cbc", "sha512"},
	} {
		if hasToken(s.ESPProposals, cand.token) {
			return cand.enc, cand.auth, true
		}
	}
	// A DH-bearing ESP proposal still negotiates with pfs-group=none on
	// strongSwan (the KE payload is optional for the first CHILD_SA), so
	// mirror its enc/auth rather than guessing an unrelated combination.
	for _, cand := range []struct{ token, enc, auth string }{
		{"aes256-sha256-modp2048", "aes-256-cbc", "sha256"},
		{"aes128-sha256-modp2048", "aes-128-cbc", "sha256"},
	} {
		if hasToken(s.ESPProposals, cand.token) {
			return cand.enc, cand.auth, true
		}
	}
	return "aes-128-cbc", "sha256", false
}

// MikrotikScript renders a RouterOS .rsc that configures this client as an
// IKEv2 EAP (MSCHAPv2) road-warrior client, following MikroTik's official
// IKEv2 EAP client layout. The CA certificate is a separate download and
// must be uploaded/imported first. Re-importing replaces the same-named
// objects; the LAN address-list is only seeded when empty so local edits
// survive a re-import.
func MikrotikScript(displayName string, s Settings, c Client) ([]byte, error) {
	s = s.WithDefaults()
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateClient(c); err != nil {
		return nil, err
	}
	if displayName == "" {
		displayName = "IKEv2"
	}
	name := mikrotikName(s, c)
	lanList := name + "-lan"
	enc1, hash1, dh1, ok1 := mikrotikPhase1(s)
	enc2, auth2, ok2 := mikrotikPhase2(s)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s - IKEv2 EAP client for MikroTik RouterOS (6.45+, 7.x recommended)\n",
		routerOSComment(displayName))
	fmt.Fprintf(&b, "# Server: %s   Username: %s\n",
		routerOSComment(s.ServerAddress), routerOSComment(c.Username))
	b.WriteString("# WARNING: this file contains the client password in cleartext. Keep it private.\n")
	b.WriteString("#\n")
	b.WriteString("# STEP 1 - CA certificate (do this first, once):\n")
	b.WriteString("#   Download ikev2-ca.crt from the panel, upload it to the router\n")
	b.WriteString("#   (WinBox/WebFig Files, or FTP), then run:\n")
	b.WriteString("#     /certificate/import file-name=ikev2-ca.crt passphrase=\"\"\n")
	b.WriteString("#     /certificate/print where name~\"ikev2-ca\"\n")
	b.WriteString("#   It must show the T (trusted) flag; if not:\n")
	b.WriteString("#     /certificate/set [find where name~\"ikev2-ca\"] trusted=yes\n")
	b.WriteString("#\n")
	b.WriteString("# STEP 2 - import this script:\n")
	b.WriteString("#   Upload this .rsc to the router, then:  /import file-name=<this file>\n")
	b.WriteString("#   Re-importing replaces the objects named " + name + ";\n")
	b.WriteString("#   your edited LAN address-list entries are kept.\n")
	b.WriteString("#\n")
	b.WriteString("# STEP 3 - EDIT the LAN subnet: the address-list " + lanList + "\n")
	b.WriteString("#   is seeded with 192.168.88.0/24 (RouterOS default LAN). Change it to\n")
	b.WriteString("#   your real LAN subnet/hosts that should use the tunnel:\n")
	fmt.Fprintf(&b, "#     /ip/firewall/address-list/print where list=%s\n", lanList)
	b.WriteString("#   The mode-config address the server assigns must not overlap your LAN.\n")
	if s.TunnelMode == "split" {
		fmt.Fprintf(&b, "# Split tunnel: only %s is routed into the tunnel (server decides).\n",
			routerOSComment(strings.Join(s.SplitNetworks, ", ")))
	} else {
		b.WriteString("# Full tunnel: LAN traffic in the address-list exits via the server.\n")
	}
	if !ok1 || !ok2 {
		b.WriteString("# NOTE: the server proposal list has no classic combination RouterOS\n")
		b.WriteString("#   can express exactly; the profile/proposal below use aes256/sha256/\n")
		b.WriteString("#   modp2048 + aes-128-cbc/sha256. Add aes256-sha256-modp2048 to the\n")
		b.WriteString("#   inbound IKE proposals and aes128-sha256 to the ESP proposals if\n")
		b.WriteString("#   the tunnel does not establish.\n")
	}
	b.WriteString("# If the tunnel is up but LAN traffic bypasses it, fasttrack is the usual\n")
	b.WriteString("#   cause: add an accept rule with ipsec-policy=out,none before fasttrack.\n")
	b.WriteString("# Verify after import:\n")
	b.WriteString("#   /ip/ipsec/active-peers/print\n")
	b.WriteString("#   /ip/ipsec/installed-sa/print\n")
	b.WriteString("#   /log/print where topics~\"ipsec\"\n")
	b.WriteString("\n")

	// Remove previous copies in dependency order so re-import is clean.
	fmt.Fprintf(&b, ":if ([:len [/ip/ipsec/identity find where peer=%s]] > 0) do={ /ip/ipsec/identity remove [find where peer=%s] }\n", name, name)
	fmt.Fprintf(&b, ":if ([:len [/ip/ipsec/peer find where name=%s]] > 0) do={ /ip/ipsec/peer remove [find where name=%s] }\n", name, name)
	fmt.Fprintf(&b, ":if ([:len [/ip/ipsec/mode-config find where name=%s]] > 0) do={ /ip/ipsec/mode-config remove [find where name=%s] }\n", name, name)
	fmt.Fprintf(&b, ":if ([:len [/ip/ipsec/policy find where group=%s template=yes]] > 0) do={ /ip/ipsec/policy remove [find where group=%s template=yes] }\n", name, name)
	fmt.Fprintf(&b, ":if ([:len [/ip/ipsec/policy/group find where name=%s]] > 0) do={ /ip/ipsec/policy/group remove [find where name=%s] }\n", name, name)
	fmt.Fprintf(&b, ":if ([:len [/ip/ipsec/proposal find where name=%s]] > 0) do={ /ip/ipsec/proposal remove [find where name=%s] }\n", name, name)
	fmt.Fprintf(&b, ":if ([:len [/ip/ipsec/profile find where name=%s]] > 0) do={ /ip/ipsec/profile remove [find where name=%s] }\n", name, name)
	b.WriteString("\n")

	fmt.Fprintf(&b, "/ip/ipsec/profile add name=%s hash-algorithm=%s enc-algorithm=%s dh-group=%s prf-algorithm=%s nat-traversal=yes dpd-interval=30s dpd-maximum-failures=4\n",
		name, hash1, enc1, dh1, hash1)
	fmt.Fprintf(&b, "/ip/ipsec/proposal add name=%s auth-algorithms=%s enc-algorithms=%s pfs-group=none\n",
		name, auth2, enc2)
	fmt.Fprintf(&b, "/ip/ipsec/policy/group add name=%s\n", name)
	fmt.Fprintf(&b, "/ip/ipsec/policy add dst-address=0.0.0.0/0 group=%s proposal=%s src-address=0.0.0.0/0 template=yes\n",
		name, name)
	fmt.Fprintf(&b, ":if ([:len [/ip/firewall/address-list find where list=%s]] = 0) do={ /ip/firewall/address-list add address=192.168.88.0/24 list=%s comment=\"EDIT: LAN subnet that uses the IKEv2 tunnel\" }\n",
		lanList, lanList)
	fmt.Fprintf(&b, "/ip/ipsec/mode-config add name=%s responder=no src-address-list=%s\n", name, lanList)
	fmt.Fprintf(&b, "/ip/ipsec/peer add address=%s exchange-mode=ike2 name=%s profile=%s\n",
		routerOSQuote(s.ServerAddress), name, name)
	fmt.Fprintf(&b, "/ip/ipsec/identity add auth-method=eap certificate=\"\" eap-methods=eap-mschapv2 generate-policy=port-strict mode-config=%s peer=%s policy-template-group=%s username=%s password=%s\n",
		name, name, name, routerOSQuote(c.Username), routerOSQuote(c.Password))
	return []byte(b.String()), nil
}
