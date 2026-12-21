// Package xdrive provisions XDRIVE tunnels: Xray VLESS over Google
// Drive files. Client (entry) and server (exit) never connect to each
// other; both poll the same shared Drive folder. No sidecar: Xray
// built-in transport "xdrive", needs Xray >= 26.11.8, a VLESS
// encryption/decryption pair (xray vlessenc), mux on the client and
// no flow.
package xdrive

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

const (
	RoleEntry = "entry" // Iran / client side
	RoleExit  = "exit"  // foreign / server side

	MinXrayVersion = "26.11.8"

	DefaultEagerWindowMs = 10000
	DefaultAddress       = "www.google.com"
	DefaultServerName    = "www.google.com"
	DefaultExitPort      = 10000
	DefaultForwardListen = 2100
	DefaultTargetHost    = "127.0.0.1"
	DefaultTargetPort    = 2095
	DefaultSocksPort     = 10808
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidProfileName reports whether name is a safe profile name.
func ValidProfileName(name string) bool { return nameRe.MatchString(name) }

// Spec is the panel-visible profile definition (no secrets).
type Spec struct {
	Name string `json:"name"`
	Role string `json:"role"` // exit|entry
	// FolderID is the shared Google Drive folder id both ends poll.
	FolderID      string `json:"folderId"`
	EagerWindowMs int    `json:"eagerWindowMs"`
	ALPN          string `json:"alpn"` // h2|h3 (entry outbound TLS)
	// Address/ServerName are the client outbound dial address and TLS
	// SNI (guide: www.google.com:443). XDRIVE itself talks to Drive;
	// these only shape the VLESS outbound.
	Address    string `json:"address"`
	ServerName string `json:"serverName"`
	// Xmux is optional client xdriveSettings.xmux, emitted only when
	// non-empty and only on the entry/client side.
	Xmux map[string]any `json:"xmux,omitempty"`
	// ExitPort is the exit inbound listen port (127.0.0.1, guide
	// default 10000; XDRIVE does not accept real TCP there).
	ExitPort int `json:"exitPort"`
	// ForwardListen is the entry user TCP port (tunnel inbound routed
	// to the xdrive outbound). 0 = off. Defaults() deliberately does
	// not fill it (0 must stay off); pairing codes and the panel form
	// default it to DefaultForwardListen.
	ForwardListen int    `json:"forwardListen"`
	TargetHost    string `json:"targetHost"`
	TargetPort    int    `json:"targetPort"`
	// Provisioned inbound IDs (ownership record).
	ExitInboundID    int `json:"exitInboundId,omitempty"`
	ForwardInboundID int `json:"forwardInboundId,omitempty"`
}

// Secret holds the VLESS uuid + encryption pair and the Google Drive
// OAuth credentials. Never returned by list APIs or logged; stored
// AES-GCM encrypted, shipped only inside pairing codes / PC configs.
type Secret struct {
	UUID         string `json:"uuid"`
	Encryption   string `json:"encryption"`
	Decryption   string `json:"decryption"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	RefreshToken string `json:"refreshToken"`
}

// Tags are deterministic ownership markers.
func (s *Spec) ExitInboundTag() string    { return "xdrive-" + s.Name + "-exit" }
func (s *Spec) ForwardInboundTag() string { return "xdrive-" + s.Name + "-fwd" }
func (s *Spec) OutboundTag() string       { return "xdrive-" + s.Name + "-out" }
func (s *Spec) ClientEmail() string       { return "xdrive-" + s.Name + "@xdrive.local" }

func (s *Spec) Defaults() {
	if s.Name == "" {
		s.Name = "xdrive-main"
	}
	if s.Role == "" {
		s.Role = RoleExit
	}
	s.FolderID = strings.TrimSpace(s.FolderID)
	if s.EagerWindowMs == 0 {
		s.EagerWindowMs = DefaultEagerWindowMs
	}
	if s.ALPN == "" {
		s.ALPN = "h2"
	}
	s.Address = strings.TrimSpace(s.Address)
	if s.Address == "" {
		s.Address = DefaultAddress
	}
	s.ServerName = strings.TrimSpace(s.ServerName)
	if s.ServerName == "" {
		s.ServerName = DefaultServerName
	}
	if s.ExitPort == 0 {
		s.ExitPort = DefaultExitPort
	}
	s.TargetHost = strings.TrimSpace(s.TargetHost)
	if s.TargetHost == "" {
		s.TargetHost = DefaultTargetHost
	}
	if s.TargetPort == 0 {
		s.TargetPort = DefaultTargetPort
	}
}

func (s *Spec) Validate() error {
	s.Defaults()
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("name must be lowercase letters, digits, dashes (max 32)")
	}
	if s.Role != RoleEntry && s.Role != RoleExit {
		return fmt.Errorf("role must be entry or exit")
	}
	if s.FolderID == "" {
		return fmt.Errorf("folderId (shared Google Drive folder id) is required")
	}
	if s.EagerWindowMs < 0 {
		return fmt.Errorf("eagerWindowMs must be >= 0")
	}
	if s.ALPN != "h2" && s.ALPN != "h3" {
		return fmt.Errorf("alpn must be h2 or h3")
	}
	if s.Address == "" {
		return fmt.Errorf("address is required")
	}
	if s.ServerName == "" {
		return fmt.Errorf("serverName is required")
	}
	if s.TargetHost == "" {
		return fmt.Errorf("targetHost is required")
	}
	for _, p := range []struct {
		label string
		port  int
	}{{"exitPort", s.ExitPort}, {"targetPort", s.TargetPort}} {
		if p.port < 1 || p.port > 65535 {
			return fmt.Errorf("%s must be 1-65535", p.label)
		}
	}
	if s.ForwardListen < 0 || s.ForwardListen > 65535 {
		return fmt.Errorf("forwardListen must be 0-65535 (0 = off)")
	}
	return nil
}

// Trim removes surrounding whitespace from every field in place.
func (sec *Secret) Trim() {
	sec.UUID = strings.TrimSpace(sec.UUID)
	sec.Encryption = strings.TrimSpace(sec.Encryption)
	sec.Decryption = strings.TrimSpace(sec.Decryption)
	sec.ClientID = strings.TrimSpace(sec.ClientID)
	sec.ClientSecret = strings.TrimSpace(sec.ClientSecret)
	sec.RefreshToken = strings.TrimSpace(sec.RefreshToken)
}

// HasGoogle reports whether all three Google credentials are present.
func (sec *Secret) HasGoogle() bool {
	return sec != nil && sec.ClientID != "" && sec.ClientSecret != "" && sec.RefreshToken != ""
}

func (sec *Secret) Validate() error {
	if sec == nil {
		return fmt.Errorf("secret is required")
	}
	sec.Trim()
	if _, err := uuid.Parse(sec.UUID); err != nil {
		return fmt.Errorf("uuid must be a valid UUID")
	}
	if sec.Encryption == "" || sec.Encryption == "none" {
		return fmt.Errorf("encryption is required (xray vlessenc pair, not \"none\")")
	}
	if sec.Decryption == "" || sec.Decryption == "none" {
		return fmt.Errorf("decryption is required (xray vlessenc pair, not \"none\")")
	}
	if !sec.HasGoogle() {
		return fmt.Errorf("google credentials required: clientId, clientSecret and refreshToken")
	}
	return nil
}
