package goose

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Pairing carries exit -> entry setup: public address, server port
// and the tunnel key. Secret: private channel only, never log.
type Pairing struct {
	V             int    `json:"v"`
	Name          string `json:"name"`
	PublicAddress string `json:"publicAddress"`
	ServerPort    int    `json:"serverPort"`
	Key           string `json:"key"`
	ForwardTarget string `json:"forwardTarget,omitempty"`
	Sum           string `json:"sum"`
}

func (p *Pairing) checksum() string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		fmt.Sprint(p.V), p.Name, p.PublicAddress, fmt.Sprint(p.ServerPort), p.Key, p.ForwardTarget,
	}, "|")))
	return hex.EncodeToString(h[:6])
}

func EncodePairing(p *Pairing) (string, error) {
	p.V = 1
	p.Sum = p.checksum()
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return "goose1-" + base64.RawURLEncoding.EncodeToString(raw), nil
}

func DecodePairing(code string) (*Pairing, error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, "goose1-") {
		return nil, fmt.Errorf("pairing code must start with goose1-")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, "goose1-"))
	if err != nil {
		return nil, fmt.Errorf("pairing code is damaged")
	}
	var p Pairing
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("pairing code is damaged")
	}
	if p.V != 1 || p.Sum != p.checksum() {
		return nil, fmt.Errorf("pairing code checksum mismatch")
	}
	if _, err := ParseKey(p.Key); err != nil {
		return nil, err
	}
	if p.PublicAddress == "" || !validPort(p.ServerPort) {
		return nil, fmt.Errorf("pairing code is missing the exit address/port")
	}
	return &p, nil
}

// PairingFromSpec builds the code on the exit panel.
func PairingFromSpec(spec *Spec, key string) (*Pairing, error) {
	if spec.Role != RoleExit {
		return nil, fmt.Errorf("pairing code is generated on the exit (foreign) panel")
	}
	return &Pairing{
		Name: spec.Name, PublicAddress: spec.PublicAddress,
		ServerPort: spec.ServerPort, Key: key, ForwardTarget: spec.ForwardTarget,
	}, nil
}

// SpecFromPairing builds an entry spec for review on the Iran panel.
// Deployments stay empty: the user adds Apps Script deployment IDs
// in the form before saving.
func SpecFromPairing(p *Pairing, name string) (*Spec, string) {
	if name == "" {
		name = p.Name
	}
	spec := &Spec{
		Name: name, Role: RoleEntry,
		PublicAddress: p.PublicAddress, ServerPort: p.ServerPort,
		SocksPort: DefaultSocksPort, ForwardTarget: p.ForwardTarget,
	}
	if spec.ForwardTarget != "" {
		spec.ForwardListen = 2089
	}
	spec.applyDefaults()
	return spec, p.Key
}
