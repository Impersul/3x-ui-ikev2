// Package goose integrates GooseRelayVPN (MIT, separate unmodified
// binaries) as a backup carrier: an exit profile runs goose-server,
// an entry profile runs goose-client exposing localhost SOCKS5 plus
// an optional fixed TCP forward through that SOCKS5.
package goose

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

const (
	Version      = "1.7.1"
	ClientBinary = "/usr/local/bin/goose-client"
	ServerBinary = "/usr/local/bin/goose-server"

	RoleExit  = "exit"  // foreign server: goose-server
	RoleEntry = "entry" // Iran server: goose-client SOCKS5

	DefaultServerPort = 8446
	DefaultSocksPort  = 10808
	DefaultGoogleHost = "216.239.38.120"
)

var (
	nameRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	deploymentRe = regexp.MustCompile(`^[A-Za-z0-9_-]{20,}$`)
	accountRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _-]{0,31}$`)
	allowedSNIs  = map[string]bool{
		"www.google.com": true, "mail.google.com": true, "accounts.google.com": true,
	}
)

type Deployment struct {
	ID      string `json:"id"`
	Account string `json:"account,omitempty"`
}

// Spec is the panel-side Goose profile. The tunnel key is stored
// separately in the DB row and never returned by list APIs.
type Spec struct {
	Name          string       `json:"name"`
	Role          string       `json:"role"`
	PublicAddress string       `json:"publicAddress,omitempty"` // exit public IP/host for Apps Script RELAY_URLS
	ServerPort    int          `json:"serverPort,omitempty"`    // exit listen port
	SocksPort     int          `json:"socksPort,omitempty"`     // entry localhost SOCKS5 port
	ForwardListen int          `json:"forwardListen,omitempty"` // entry optional user TCP port, 0 = off
	ForwardTarget string       `json:"forwardTarget,omitempty"` // host:port dialed from exit
	GoogleHost    string       `json:"googleHost,omitempty"`
	SNIs          []string     `json:"snis,omitempty"`
	Deployments   []Deployment `json:"deployments,omitempty"`
	CoalesceMs    int          `json:"coalesceMs,omitempty"`
	IdleSlots     int          `json:"idleSlots,omitempty"`
	UpstreamProxy string       `json:"upstreamProxy,omitempty"` // exit optional socks5://127.0.0.1:port
}

// NormalizeDeploymentID accepts a bare ID or full /exec URL.
func NormalizeDeploymentID(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "/macros/s/"); i >= 0 {
		s = s[i+len("/macros/s/"):]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func (s *Spec) applyDefaults() {
	if s.ServerPort == 0 {
		s.ServerPort = DefaultServerPort
	}
	if s.SocksPort == 0 {
		s.SocksPort = DefaultSocksPort
	}
	if s.GoogleHost == "" {
		s.GoogleHost = DefaultGoogleHost
	}
	if len(s.SNIs) == 0 {
		s.SNIs = []string{"www.google.com", "mail.google.com", "accounts.google.com"}
	}
	if s.IdleSlots == 0 {
		s.IdleSlots = 2
	}
	for i := range s.Deployments {
		s.Deployments[i].ID = NormalizeDeploymentID(s.Deployments[i].ID)
		s.Deployments[i].Account = strings.TrimSpace(s.Deployments[i].Account)
	}
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func (s *Spec) Validate() error {
	s.Name = strings.TrimSpace(strings.ToLower(s.Name))
	s.PublicAddress = strings.TrimSpace(s.PublicAddress)
	s.ForwardTarget = strings.TrimSpace(s.ForwardTarget)
	s.applyDefaults()
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("name must be lowercase letters, digits and dashes (max 32)")
	}
	if s.Role != RoleExit && s.Role != RoleEntry {
		return fmt.Errorf("role must be exit (foreign) or entry (Iran)")
	}
	if !validPort(s.ServerPort) || !validPort(s.SocksPort) {
		return fmt.Errorf("ports must be 1-65535")
	}
	if s.CoalesceMs < 0 || s.CoalesceMs > 200 {
		return fmt.Errorf("coalesceMs must be 0-200")
	}
	if s.IdleSlots < 1 || s.IdleSlots > 3 {
		return fmt.Errorf("idleSlots must be 1-3")
	}
	for _, sni := range s.SNIs {
		if !allowedSNIs[sni] {
			return fmt.Errorf("unsupported SNI %q (use www/mail/accounts.google.com)", sni)
		}
	}
	if s.Role == RoleExit {
		if s.PublicAddress == "" {
			return fmt.Errorf("publicAddress is required on the exit (foreign) profile: Apps Script must reach this server")
		}
		if strings.ContainsAny(s.PublicAddress, "/: \t") {
			return fmt.Errorf("publicAddress must be a bare IP or hostname, no scheme or port")
		}
		if s.UpstreamProxy != "" && !strings.HasPrefix(s.UpstreamProxy, "socks5://") {
			return fmt.Errorf("upstreamProxy must start with socks5://")
		}
		return nil
	}
	// entry
	if len(s.Deployments) == 0 {
		return fmt.Errorf("add at least one Apps Script deployment ID")
	}
	if len(s.Deployments) > 12 {
		return fmt.Errorf("at most 12 deployments")
	}
	for _, d := range s.Deployments {
		if !deploymentRe.MatchString(d.ID) {
			return fmt.Errorf("deployment ID looks invalid (paste the ID or full /exec URL)")
		}
		if d.Account != "" && !accountRe.MatchString(d.Account) {
			return fmt.Errorf("account label %q is invalid", d.Account)
		}
	}
	if s.ForwardListen != 0 {
		if !validPort(s.ForwardListen) {
			return fmt.Errorf("forwardListen must be 1-65535")
		}
		if s.ForwardListen == s.SocksPort {
			return fmt.Errorf("forwardListen cannot equal the SOCKS port")
		}
		host, port, err := net.SplitHostPort(s.ForwardTarget)
		if err != nil || host == "" {
			return fmt.Errorf("forwardTarget must be host:port, e.g. 127.0.0.1:2087")
		}
		if p, err := strconv.Atoi(port); err != nil || !validPort(p) {
			return fmt.Errorf("forwardTarget port must be 1-65535")
		}
	}
	return nil
}

// GenerateKey returns a fresh 64-char hex AES-256 tunnel key.
func GenerateKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ParseKey validates/canonicalizes a tunnel key.
func ParseKey(key string) (string, error) {
	key = strings.ToLower(strings.TrimSpace(key))
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("tunnel key must be 64 hex characters")
	}
	return key, nil
}
