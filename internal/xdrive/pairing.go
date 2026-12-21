package xdrive

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Pairing is exit -> entry setup code. Secret: contains the uuid,
// encryption pair and Google credentials.
type Pairing struct {
	V      int     `json:"v"`
	Spec   *Spec   `json:"spec"`
	Secret *Secret `json:"secret"`
	Sum    string  `json:"sum"`
}

const Prefix = "xuixdrv1-"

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
	specCopy := *spec
	// Provisioned IDs belong to the exit panel only.
	specCopy.ExitInboundID, specCopy.ForwardInboundID = 0, 0
	if specCopy.ForwardListen == 0 {
		specCopy.ForwardListen = DefaultForwardListen
	}
	secCopy := *sec
	p := &Pairing{V: 1, Spec: &specCopy, Secret: &secCopy}
	p.Sum = p.checksum()
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePairing returns entry spec + secret for review/save.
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
	spec.Role = RoleEntry
	spec.ExitInboundID, spec.ForwardInboundID = 0, 0
	if name != "" {
		spec.Name = name
	}
	if err := spec.Validate(); err != nil {
		return nil, nil, err
	}
	if err := p.Secret.Validate(); err != nil {
		return nil, nil, err
	}
	return &spec, p.Secret, nil
}
