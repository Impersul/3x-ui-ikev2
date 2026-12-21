package vlessreverse

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Pairing is entry -> exit setup code. Secret: contains UUIDs.
type Pairing struct {
	V      int     `json:"v"`
	Spec   *Spec   `json:"spec"`
	Secret *Secret `json:"secret"`
	Sum    string  `json:"sum"`
}

const Prefix = "xuivrev1-"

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
	if spec.Role != RoleEntry {
		return "", fmt.Errorf("pairing code is generated on the entry (Iran) panel")
	}
	// Never ship SSL token/state blobs or entry cert metadata to exit.
	specCopy := *spec
	specCopy.SslDomain, specCopy.SslMethod, specCopy.SslEmail = "", "", ""
	specCopy.CertExpiry, specCopy.CertIssuer = 0, ""
	secCopy := *sec
	secCopy.ArvanTokenEnc, secCopy.AcmeStateEnc = "", ""
	p := &Pairing{V: 1, Spec: &specCopy, Secret: &secCopy}
	p.Sum = p.checksum()
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePairing returns exit spec + secret for review/save.
func DecodePairing(code, name string) (*Spec, *Secret, error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, Prefix) {
		return nil, nil, fmt.Errorf("pairing code must start with %s", Prefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, Prefix))
	if err != nil {
		return nil, nil, fmt.Errorf("pairing code is damaged")
	}
	var p Pairing
	if err := json.Unmarshal(raw, &p); err != nil || p.Spec == nil || p.Secret == nil {
		return nil, nil, fmt.Errorf("pairing code is damaged")
	}
	if p.V != 1 || p.Sum != p.checksum() {
		return nil, nil, fmt.Errorf("pairing code checksum mismatch")
	}
	spec := *p.Spec
	spec.Role = RoleExit
	// Cert paths belong to entry server only.
	spec.CertFile, spec.KeyFile = "", ""
	spec.SslDomain, spec.SslMethod, spec.SslEmail = "", "", ""
	spec.CertExpiry, spec.CertIssuer = 0, ""
	p.Secret.ArvanTokenEnc, p.Secret.AcmeStateEnc = "", ""
	if name != "" {
		spec.Name = name
	}
	if err := spec.Validate(); err != nil {
		return nil, nil, err
	}
	return &spec, p.Secret, nil
}
