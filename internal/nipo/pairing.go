package nipo

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Pairing is the exit -> entry setup code. Secret: contains a user
// token. Generated only on explicit admin action, never logged.
type Pairing struct {
	V     int    `json:"v"`
	Spec  *Spec  `json:"spec"` // exit spec; entry flips role, users dropped
	Token string `json:"token"`
	User  string `json:"user,omitempty"`
	Sum   string `json:"sum"`
}

const pairingPrefix = "xuinipo1-"

func (p *Pairing) checksum() string {
	raw, _ := json.Marshal(struct {
		V     int
		Spec  *Spec
		Token string
		User  string
	}{p.V, p.Spec, p.Token, p.User})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:6])
}

// EncodePairing builds the code for one exit user (first enabled
// when user is empty).
func EncodePairing(spec *Spec, sec *Secret, user string) (string, error) {
	if spec.Role != RoleExit {
		return "", fmt.Errorf("pairing code is generated on the exit (foreign) panel")
	}
	name, tok, err := sec.TokenFor(spec, user)
	if err != nil {
		return "", err
	}
	cp := *spec
	p := &Pairing{V: 1, Spec: &cp, Token: tok, User: name}
	p.Sum = p.checksum()
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return pairingPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePairing returns an entry spec + secret for review. It also
// accepts an upstream nipovpn:// Android/dashboard link.
func DecodePairing(code, name string) (*Spec, *Secret, error) {
	code = strings.TrimSpace(code)
	if strings.HasPrefix(code, "nipovpn://") {
		return DecodeShareURL(code, name)
	}
	if !strings.HasPrefix(code, pairingPrefix) {
		return nil, nil, fmt.Errorf("pairing code must start with %s (or paste a nipovpn:// link)", pairingPrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, pairingPrefix))
	if err != nil {
		return nil, nil, fmt.Errorf("pairing code is damaged")
	}
	var p Pairing
	if err := json.Unmarshal(raw, &p); err != nil || p.Spec == nil {
		return nil, nil, fmt.Errorf("pairing code is damaged")
	}
	if p.V != 1 || p.Sum != p.checksum() {
		return nil, nil, fmt.Errorf("pairing code checksum mismatch")
	}
	spec := *p.Spec
	spec.Role = RoleEntry
	spec.Users = nil
	spec.TlsCertFile, spec.TlsKeyFile = "", ""
	if name != "" {
		spec.Name = name
	}
	spec.Defaults()
	if err := spec.Validate(); err != nil {
		return nil, nil, err
	}
	sec := &Secret{Token: p.Token}
	if err := sec.EnsureTokens(&spec); err != nil {
		return nil, nil, err
	}
	return &spec, sec, nil
}

// shareConfig mirrors the upstream dashboard/Android nipovpn://
// JSON shape (agentconfig.py share_url / scripts/config2url.py):
// every value is a string except the booleans, lists are
// newline-joined, and the whole {"name","config"} object is
// base64 of JSON with "/" escaped as "\/".
type shareConfig struct {
	Token           string `json:"token"`
	Protocol        string `json:"protocol"`
	FakeUrls        string `json:"fakeUrls"`
	Methods         string `json:"methods"`
	EndPoints       string `json:"endPoints"`
	Timeout         string `json:"timeout"`
	PullTimeout     string `json:"pullTimeout"`
	AesEnable       bool   `json:"aesEnable"`
	TunnelEnable    bool   `json:"tunnelEnable"`
	ConnectionReuse bool   `json:"connectionReuse"`
	TlsEnable       bool   `json:"tlsEnable"`
	Traffic         string `json:"traffic"`
	TlsVerifyPeer   bool   `json:"tlsVerifyPeer"`
	TlsCertFile     string `json:"tlsCertFile"`
	TlsKeyFile      string `json:"tlsKeyFile"`
	TlsCaFile       string `json:"tlsCaFile"`
	LogLevel        string `json:"logLevel"`
	ListenIP        string `json:"listenIp"`
	ListenPort      string `json:"listenPort"`
	ServerIP        string `json:"serverIp"`
	ServerPort      string `json:"serverPort"`
	HttpVersion     string `json:"httpVersion"`
	UserAgent       string `json:"userAgent"`
}

type shareLink struct {
	Name   string      `json:"name"`
	Config shareConfig `json:"config"`
}

// ShareURL renders the Android nipovpn:// link for an agent that
// dials serverIP (already resolved IPv4) with the given token.
func ShareURL(spec *Spec, token, serverIP string, agentPort int, name string) (string, error) {
	if !validToken(token) {
		return "", fmt.Errorf("token must be at least 32 characters")
	}
	cp := *spec
	cp.Defaults()
	if agentPort == 0 {
		agentPort = DefaultPCPort
	}
	if name == "" {
		name = cp.Name
	}
	link := shareLink{
		Name: name,
		Config: shareConfig{
			Token:           token,
			Protocol:        cp.Protocol,
			FakeUrls:        strings.Join(cp.FakeUrls, "\n"),
			Methods:         strings.Join(cp.Methods, "\n"),
			EndPoints:       strings.Join(cp.EndPoints, "\n"),
			Timeout:         strconv.Itoa(cp.Timeout),
			PullTimeout:     strconv.Itoa(cp.PullTimeout),
			AesEnable:       cp.Aes(),
			TunnelEnable:    cp.TunnelEnable,
			ConnectionReuse: cp.Reuse(),
			TlsEnable:       cp.Tls(),
			Traffic:         cp.Traffic,
			TlsVerifyPeer:   false,
			LogLevel:        "INFO",
			ListenIP:        "127.0.0.1",
			ListenPort:      strconv.Itoa(agentPort),
			ServerIP:        serverIP,
			ServerPort:      strconv.Itoa(cp.ServerPort),
			HttpVersion:     cp.HttpVersion,
			UserAgent:       cp.UserAgent,
		},
	}
	raw, err := json.Marshal(link)
	if err != nil {
		return "", err
	}
	text := strings.ReplaceAll(string(raw), "/", `\/`)
	return "nipovpn://" + base64.StdEncoding.EncodeToString([]byte(text)), nil
}

// DecodeShareURL parses a nipovpn:// link into an entry spec.
func DecodeShareURL(code, name string) (*Spec, *Secret, error) {
	body := strings.TrimSpace(strings.TrimPrefix(code, "nipovpn://"))
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(body)
		if err != nil {
			return nil, nil, fmt.Errorf("nipovpn:// link is damaged")
		}
	}
	var link shareLink
	if err := json.Unmarshal(raw, &link); err != nil {
		return nil, nil, fmt.Errorf("nipovpn:// link is damaged")
	}
	c := link.Config
	spec := &Spec{
		Name:            name,
		Role:            RoleEntry,
		PeerHost:        c.ServerIP,
		Protocol:        c.Protocol,
		Traffic:         c.Traffic,
		AesEnable:       boolPtr(c.AesEnable),
		TlsEnable:       boolPtr(c.TlsEnable),
		TunnelEnable:    c.TunnelEnable,
		ConnectionReuse: boolPtr(c.ConnectionReuse),
		FakeUrls:        splitLines(c.FakeUrls),
		Methods:         splitLines(c.Methods),
		EndPoints:       splitLines(c.EndPoints),
		UserAgent:       c.UserAgent,
		HttpVersion:     c.HttpVersion,
	}
	if spec.Name == "" {
		spec.Name = "nipo-main"
	}
	spec.ServerPort, _ = strconv.Atoi(c.ServerPort)
	spec.Timeout, _ = strconv.Atoi(c.Timeout)
	spec.PullTimeout, _ = strconv.Atoi(c.PullTimeout)
	spec.Defaults()
	if err := spec.Validate(); err != nil {
		return nil, nil, err
	}
	sec := &Secret{Token: c.Token}
	if err := sec.EnsureTokens(spec); err != nil {
		return nil, nil, err
	}
	return spec, sec, nil
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// AgentExport is the PC/Android export payload. Secret: contains
// the user token; explicit admin action only, no-store.
type AgentExport struct {
	Filename  string `json:"filename"`
	Config    string `json:"config"` // agent config.yaml for Windows/Linux
	ShareURL  string `json:"shareUrl"`
	User      string `json:"user"`
	ServerIP  string `json:"serverIp"`
	AgentPort int    `json:"agentPort"`
	Version   string `json:"version"`
}

// ExportAgent builds a ready agent config + nipovpn:// link.
// Exit profiles export for the chosen user; entry profiles use
// their stored server/token. serverIP must be resolved IPv4.
func ExportAgent(spec *Spec, sec *Secret, user, serverIP string, agentPort int) (*AgentExport, error) {
	userName, tok, err := sec.TokenFor(spec, user)
	if err != nil {
		return nil, err
	}
	if agentPort == 0 {
		agentPort = DefaultPCPort
	}
	if !validPort(agentPort) {
		return nil, fmt.Errorf("agentPort must be 1-65535")
	}
	cfg, err := RenderConfig(spec, sec, RenderOptions{
		ServerIP: serverIP, AgentPort: agentPort, Token: tok,
		LogFile: "nipovpn.log", ForExport: true,
	})
	if err != nil {
		return nil, err
	}
	header := "# NipoVPN agent config for user " + userName + " (panel export, contains secret token).\n" +
		"# Run: nipovpn agent config.yaml   then use proxy 127.0.0.1:" + strconv.Itoa(agentPort) + "\n" +
		"# Delete this file after importing it on the device.\n"
	link, err := ShareURL(spec, tok, serverIP, agentPort, spec.Name+"-"+userName)
	if err != nil {
		return nil, err
	}
	return &AgentExport{
		Filename: "config.yaml", Config: header + cfg, ShareURL: link,
		User: userName, ServerIP: serverIP, AgentPort: agentPort, Version: Version,
	}, nil
}
