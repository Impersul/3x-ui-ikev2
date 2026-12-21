package strongswan

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	caPEM, err := EnsureCerts(CertPaths{
		CACert:     filepath.Join(dir, "ca.pem"),
		CAKey:      filepath.Join(dir, "ca-key.pem"),
		ServerCert: filepath.Join(dir, "srv.pem"),
		ServerKey:  filepath.Join(dir, "srv-key.pem"),
	}, "vpn.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	return caPEM
}

func TestAndroidProfile(t *testing.T) {
	caPEM := testCAPEM(t)
	settings := Settings{
		ServerAddress: "vpn.example.com",
		ClientMTU:     1380,
		DNSServers:    []string{"9.9.9.9"},
	}
	client := Client{Username: "user1", Password: `p"a$s\s word`}
	raw, err := AndroidProfile("My VPN", "inbound-7", settings, client, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		UUID   string   `json:"uuid"`
		Name   string   `json:"name"`
		Type   string   `json:"type"`
		MTU    int      `json:"mtu"`
		DNS    []string `json:"dns-servers"`
		Remote struct {
			Addr string `json:"addr"`
			ID   string `json:"id"`
			Cert string `json:"cert"`
		} `json:"remote"`
		Local struct {
			EAPID        string `json:"eap_id"`
			SharedSecret string `json:"shared_secret"`
		} `json:"local"`
		Split *struct {
			Subnets []string `json:"subnets"`
		} `json:"split-tunneling"`
	}
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatalf("sswan is not JSON: %v\n%s", err, raw)
	}
	if profile.Type != "ikev2-eap" || profile.Name != "My VPN - user1" || profile.MTU != 1380 {
		t.Errorf("profile header wrong: %+v", profile)
	}
	if profile.Remote.Addr != "vpn.example.com" || profile.Remote.ID != "vpn.example.com" {
		t.Errorf("remote wrong: %+v", profile.Remote)
	}
	if profile.Local.EAPID != "user1" || profile.Local.SharedSecret != client.Password {
		t.Errorf("local wrong: %+v", profile.Local)
	}
	if len(profile.DNS) != 1 || profile.DNS[0] != "9.9.9.9" {
		t.Errorf("dns wrong: %v", profile.DNS)
	}
	if profile.Split != nil {
		t.Errorf("full tunnel must not carry split-tunneling: %+v", profile.Split)
	}
	// Embedded cert must be base64 DER of exactly the panel CA.
	der, err := base64.StdEncoding.DecodeString(profile.Remote.Cert)
	if err != nil {
		t.Fatalf("remote.cert not base64: %v", err)
	}
	block, _ := pem.Decode(caPEM)
	if string(der) != string(block.Bytes) {
		t.Error("remote.cert DER != CA DER")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || !cert.IsCA {
		t.Errorf("remote.cert does not parse as CA: %v", err)
	}
	// UUID: RFC 4122 shape, deterministic per inbound+client+server, and
	// different for another client or inbound (reimport replaces, not dupes).
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuidRe.MatchString(profile.UUID) {
		t.Errorf("uuid shape wrong: %q", profile.UUID)
	}
	again, err := AndroidProfile("My VPN", "inbound-7", settings, client, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(raw) {
		t.Error("same inputs must render byte-identical profile")
	}
	other, err := AndroidProfile("My VPN", "inbound-8", settings, client, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(other), profile.UUID) {
		t.Error("different inbound must get a different uuid")
	}
}

func TestAndroidProfileSplitAndRejects(t *testing.T) {
	caPEM := testCAPEM(t)
	settings := Settings{
		ServerAddress: "vpn.example.com",
		TunnelMode:    "split",
		SplitNetworks: []string{"10.0.0.0/8", "192.168.0.0/16"},
	}
	raw, err := AndroidProfile("", "inbound-1", settings,
		Client{Username: "user1", Password: "password1"}, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"split-tunneling"`) ||
		!strings.Contains(string(raw), `"10.0.0.0/8"`) {
		t.Errorf("split subnets missing:\n%s", raw)
	}
	if _, err := AndroidProfile("x", "k", settings,
		Client{Username: "user1", Password: "password1"}, []byte("not pem")); err == nil {
		t.Error("non-PEM CA accepted")
	}
	if _, err := AndroidProfile("x", "k", Settings{ServerAddress: "bad host!"},
		Client{Username: "user1", Password: "password1"}, caPEM); err == nil {
		t.Error("hostile server address accepted")
	}
	if _, err := CACertPEM([]byte("junk")); err == nil {
		t.Error("junk CA accepted by CACertPEM")
	}
	crt, err := CACertPEM(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(crt), "-----BEGIN CERTIFICATE-----") {
		t.Errorf("CA download is not PEM:\n%s", crt)
	}
}

func TestMikrotikScript(t *testing.T) {
	settings := Settings{ServerAddress: "vpn.example.com"}
	client := Client{Username: "user1", Password: `p"a$s\s word`}
	raw, err := MikrotikScript("My VPN", settings, client)
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	name := mikrotikName(settings, client)
	for _, want := range []string{
		"/certificate/import file-name=ikev2-ca.crt",
		"cleartext",
		"/ip/ipsec/profile add name=" + name + " hash-algorithm=sha256 enc-algorithm=aes-256 dh-group=modp2048",
		"/ip/ipsec/proposal add name=" + name + " auth-algorithms=sha256 enc-algorithms=aes-128-cbc pfs-group=none",
		"/ip/ipsec/policy/group add name=" + name,
		"template=yes",
		"/ip/ipsec/mode-config add name=" + name + " responder=no src-address-list=" + name + "-lan",
		"address=192.168.88.0/24 list=" + name + "-lan",
		"EDIT",
		`/ip/ipsec/peer add address="vpn.example.com" exchange-mode=ike2 name=` + name,
		"auth-method=eap",
		"eap-methods=eap-mschapv2",
		"generate-policy=port-strict",
		`username="user1"`,
		`password="p\"a\$s\\s word"`,
		"/ip/ipsec/active-peers/print",
		"/ip/ipsec/installed-sa/print",
		// Re-import replaces same-named objects, identity first.
		"/ip/ipsec/identity remove [find where peer=" + name + "]",
		"/ip/ipsec/profile remove [find where name=" + name + "]",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q\n%s", want, script)
		}
	}
	// The raw hostile password must never appear unescaped.
	if strings.Contains(script, client.Password) {
		t.Error("password leaked unescaped into script")
	}
	// Deterministic, and unique per server.
	again, err := MikrotikScript("My VPN", settings, client)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != script {
		t.Error("same inputs must render byte-identical script")
	}
	other := mikrotikName(Settings{ServerAddress: "vpn2.example.com"}, client)
	if other == name {
		t.Error("object name must differ per server")
	}
}

func TestMikrotikScriptSplitAndProposalMapping(t *testing.T) {
	settings := Settings{
		ServerAddress: "vpn.example.com",
		TunnelMode:    "split",
		SplitNetworks: []string{"10.0.0.0/8"},
		IKEProposals:  "aes128-sha256-modp2048",
		ESPProposals:  "aes256-sha256",
	}
	raw, err := MikrotikScript("VPN\n# injected", settings,
		Client{Username: "user.name-1", Password: "password1"})
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for _, want := range []string{
		"enc-algorithm=aes-128",
		"enc-algorithms=aes-256-cbc",
		"Split tunnel: only 10.0.0.0/8",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q\n%s", want, script)
		}
	}
	if strings.Contains(script, "\n# injected") {
		t.Error("display name newline injected a comment line")
	}
	if _, err := MikrotikScript("x", Settings{ServerAddress: "bad host!"},
		Client{Username: "user1", Password: "password1"}); err == nil {
		t.Error("hostile server address accepted")
	}
	if _, err := MikrotikScript("x", settings,
		Client{Username: "bad user", Password: "password1"}); err == nil {
		t.Error("hostile username accepted")
	}
}

func TestRouterOSQuote(t *testing.T) {
	cases := map[string]string{
		"plain":       `"plain"`,
		`a"b`:         `"a\"b"`,
		`a\b`:         `"a\\b"`,
		"a$b":         `"a\$b"`,
		"a b":         `"a b"`,
		"a\tb":        `"a\09b"`,
		"pässword123": `"pässword123"`,
	}
	for in, want := range cases {
		if got := routerOSQuote(in); got != want {
			t.Errorf("routerOSQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWindowsScript(t *testing.T) {
	caPEM := testCAPEM(t)
	settings := Settings{ServerAddress: "vpn.example.com"}
	client := Client{Username: "user1", Password: "p\"a$s`\\s word"}
	raw, err := WindowsScript("My VPN!", settings, client, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	// ASCII only: Windows PowerShell 5.1 reads .ps1 as ANSI without a BOM.
	for i := 0; i < len(script); i++ {
		if script[i] > 0x7f {
			t.Fatalf("script byte %d is non-ASCII", i)
		}
	}
	b64 := func(s string) string {
		return "'" + base64.StdEncoding.EncodeToString([]byte(s)) + "'"
	}
	block, _ := pem.Decode(caPEM)
	for _, want := range []string{
		"xui-ikev2-windows1",
		"#Requires -RunAsAdministrator",
		"DELETE it after running",
		"$ConnectionName = Decode " + b64("My VPN - user1"),
		"$ServerAddress  = Decode " + b64("vpn.example.com"),
		"$Username       = Decode " + b64("user1"),
		"$Password       = Decode " + b64(client.Password),
		"$CaCertBase64   = '" + base64.StdEncoding.EncodeToString(block.Bytes) + "'",
		"$SplitTunneling = $false",
		"$_.Subject -eq 'CN=3x-ui IKEv2 CA'",
		"'Cert:\\CurrentUser\\Root'",
		"'Cert:\\LocalMachine\\Root'",
		"X509Store('Root', 'LocalMachine')",
		"New-EapConfiguration",
		"Add-VpnConnection",
		"Set-VpnConnection -Name $ConnectionName",
		"-TunnelType Ikev2 -EncryptionLevel Required -AuthenticationMethod Eap",
		"-EapConfigXmlStream $eap.EapConfigXmlStream -RememberCredential",
		"Set-VpnConnectionIPsecConfiguration",
		"-AuthenticationTransformConstants SHA256128",
		"-CipherTransformConstants AES256",
		"-EncryptionMethod AES256",
		"-IntegrityCheckMethod SHA256",
		"-DHGroup Group14",
		"-PfsGroup None -Force",
		"rasdial.exe $ConnectionName $Username $Password",
		"DELETE this script file now",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q\n%s", want, script)
		}
	}
	// Hostile password travels base64 only, never raw.
	if strings.Contains(script, client.Password) {
		t.Error("password leaked raw into script")
	}
	// Deterministic.
	again, err := WindowsScript("My VPN!", settings, client, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != script {
		t.Error("same inputs must render byte-identical script")
	}
	// Split tunnel flips the switch; hostile inputs are rejected.
	splitSettings := Settings{
		ServerAddress: "vpn.example.com",
		TunnelMode:    "split",
		SplitNetworks: []string{"10.0.0.0/8"},
	}
	splitRaw, err := WindowsScript("", splitSettings,
		Client{Username: "user1", Password: "password1"}, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(splitRaw), "$SplitTunneling = $true") ||
		!strings.Contains(string(splitRaw), b64("IKEv2 - user1")) {
		t.Errorf("split script wrong:\n%s", splitRaw)
	}
	if _, err := WindowsScript("x", Settings{ServerAddress: "bad host!"},
		Client{Username: "user1", Password: "password1"}, caPEM); err == nil {
		t.Error("hostile server address accepted")
	}
	if _, err := WindowsScript("x", settings,
		Client{Username: "user1", Password: "password1"}, []byte("not pem")); err == nil {
		t.Error("non-PEM CA accepted")
	}
	// Display-name newline cannot inject a comment/script line: the name is
	// sanitized and base64-encoded, and comments use routerOSComment.
	injected, err := WindowsScript("VPN\nRemove-Item C:\\", settings,
		Client{Username: "user1", Password: "password1"}, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(injected), "\nRemove-Item") {
		t.Error("display name injected a script line")
	}
}
