package exttunnel

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Pairing is exit -> entry setup code. Secret: contains keys.
type Pairing struct {
	V      int     `json:"v"`
	Spec   *Spec   `json:"spec"` // exit spec; entry flips role
	Secret *Secret `json:"secret"`
	Sum    string  `json:"sum"`
}

func prefix(kind string) string {
	if kind == KindWat {
		return "xuiwat1-"
	}
	return "xuirak1-"
}

func (p *Pairing) checksum() string {
	raw, _ := json.Marshal(struct {
		V      int
		Spec   *Spec
		Secret *Secret
	}{p.V, p.Spec, p.Secret})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:6])
}

func EncodePairing(spec *Spec, sec *Secret) (string, error) {
	if spec.Role != RoleExit {
		return "", fmt.Errorf("pairing code is generated on the exit (foreign) panel")
	}
	p := &Pairing{V: 1, Spec: spec, Secret: sec}
	p.Sum = p.checksum()
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return prefix(spec.Kind) + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePairing returns entry spec + entry secret for review.
// Also accepts upstream wat1: and rakhsh:// codes (basic fields).
func DecodePairing(kind, code, name string) (*Spec, *Secret, error) {
	code = strings.TrimSpace(code)
	if kind == KindWat && strings.HasPrefix(code, "wat1:") {
		return decodeWat1(code, name)
	}
	if kind == KindRakhsh && strings.HasPrefix(code, "rakhsh://") {
		return decodeRakhshJoin(code, name)
	}
	if !strings.HasPrefix(code, prefix(kind)) {
		return nil, nil, fmt.Errorf("pairing code must start with %s", prefix(kind))
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, prefix(kind)))
	if err != nil {
		return nil, nil, fmt.Errorf("pairing code is damaged")
	}
	var p Pairing
	if err := json.Unmarshal(raw, &p); err != nil || p.Spec == nil || p.Secret == nil {
		return nil, nil, fmt.Errorf("pairing code is damaged")
	}
	if p.V != 1 || p.Sum != p.checksum() || p.Spec.Kind != kind {
		return nil, nil, fmt.Errorf("pairing code checksum mismatch")
	}
	spec := *p.Spec
	spec.Role = RoleEntry
	if name != "" {
		spec.Name = name
	}
	// Entry dials exit in direct mode: peer host must be filled by
	// user if exit spec did not carry its public host. Keep exit's
	// PeerHost only when it was the entry host (reverse/raw).
	sec := *p.Secret
	if kind == KindRakhsh {
		// Swap identity: entry uses pair secret, peer is exit public.
		sec.StaticSecret = p.Secret.PairStaticSecret
		sec.PeerPublic = p.Secret.PairPublic
		sec.PairStaticSecret = ""
		sec.PairPublic = ""
	}
	spec.Defaults()
	return &spec, &sec, nil
}

// decodeWat1 parses upstream wat1: carrier|peer|key|path|sni|icmp|ports...
func decodeWat1(code, name string) (*Spec, *Secret, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(code, "wat1:"))
	if err != nil {
		return nil, nil, fmt.Errorf("wat1 token is damaged")
	}
	f := strings.Split(string(raw), "|")
	if len(f) < 3 {
		return nil, nil, fmt.Errorf("wat1 token is damaged")
	}
	if name == "" {
		name = "wat-entry"
	}
	spec := &Spec{Kind: KindWat, Name: name, Role: RoleEntry}
	if f[0] != "" && f[0] != "auto" {
		spec.Transports = strings.Split(f[0], "+")
	}
	peer := f[1]
	if i := strings.LastIndex(peer, ":"); i > 0 {
		spec.PeerHost = peer[:i]
		if p, err := strconv.Atoi(peer[i+1:]); err == nil {
			spec.CarrierPort = p
		}
	} else {
		spec.PeerHost = peer
	}
	if len(f) > 3 && f[3] != "" && f[3] != "dns" {
		spec.WSPath = f[3]
	}
	if len(f) > 3 && f[3] == "dns" {
		spec.UDPDNS = true
	}
	if len(f) > 4 {
		spec.SNI = f[4]
	}
	if len(f) > 7 && f[7] == "1" {
		spec.Reverse = true
	}
	spec.Defaults()
	// Key may be hex or raw text; store hex of bytes if not hex.
	key := strings.TrimSpace(f[2])
	if _, err := hex.DecodeString(key); err != nil {
		key = hex.EncodeToString([]byte(key))
	}
	return spec, &Secret{Key: key}, nil
}

// decodeRakhshJoin parses rakhsh://base64(toml) basic fields.
func decodeRakhshJoin(code, name string) (*Spec, *Secret, error) {
	body := strings.TrimPrefix(code, "rakhsh://")
	if i := strings.Index(body, "#"); i >= 0 {
		body = body[:i]
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(body)
		if err != nil {
			return nil, nil, fmt.Errorf("rakhsh join link is damaged")
		}
	}
	get := func(key string) string {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, key+" ") || strings.HasPrefix(line, key+"=") {
				v := strings.TrimSpace(line[len(key):])
				v = strings.TrimSpace(strings.TrimPrefix(v, "="))
				return strings.Trim(v, "\"'")
			}
		}
		return ""
	}
	if name == "" {
		name = "rakhsh-entry"
	}
	spec := &Spec{Kind: KindRakhsh, Name: name, Role: RoleEntry}
	if c := get("carrier"); c != "" {
		spec.Transports = []string{c}
	}
	spec.SNI = get("sni")
	spec.WSPath = get("ws_path")
	if tc := get("tunnel_connect"); tc != "" {
		if i := strings.LastIndex(tc, ":"); i > 0 {
			spec.PeerHost = tc[:i]
			if p, err := strconv.Atoi(tc[i+1:]); err == nil {
				spec.CarrierPort = p
			}
		}
	}
	if get("dial") == "exit" {
		spec.Reverse = true
	}
	spec.Defaults()
	sec := &Secret{
		Token: get("token"), StaticSecret: get("static_secret"),
		PeerPublic: get("peer_public"), WSCredential: get("ws_credential"),
	}
	if err := sec.Validate(KindRakhsh); err != nil {
		return nil, nil, fmt.Errorf("rakhsh join link missing identity fields")
	}
	return spec, sec, nil
}
