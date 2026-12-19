// Package openconnectserver renders and controls a system ocserv daemon
// (OpenConnect / Cisco AnyConnect compatible) driven by one panel inbound;
// it never touches Xray config.
package openconnectserver

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
)

// Settings is the openconnect inbound settings JSON stored on the inbound.
type Settings struct {
	ServerAddress      string   `json:"serverAddress"`
	ListenAddress      string   `json:"listenAddress,omitempty"`
	PoolCIDR           string   `json:"poolCIDR,omitempty"`
	DNSServers         []string `json:"dnsServers,omitempty"`
	TunnelMode         string   `json:"tunnelMode,omitempty"` // full (default) | split
	SplitNetworks      []string `json:"splitNetworks,omitempty"`
	MaxSessionsPerUser int      `json:"maxSessionsPerUser,omitempty"`
	MTU                int      `json:"mtu,omitempty"`       // 0 = ocserv auto
	Keepalive          int      `json:"keepalive,omitempty"` // seconds
	DPD                int      `json:"dpd,omitempty"`       // dead peer detection seconds
	DTLS               *bool    `json:"dtls,omitempty"`      // nil/true = UDP DTLS on same port
	CertMode           string   `json:"certMode,omitempty"`  // auto (default) | custom
	CertFile           string   `json:"certFile,omitempty"`  // custom mode: server cert PEM path
	KeyFile            string   `json:"keyFile,omitempty"`   // custom mode: server key PEM path
	CACertFile         string   `json:"caCertFile,omitempty"`
	Banner             string   `json:"banner,omitempty"`
}

// Client is one username/password credential derived from a panel client.
type Client struct {
	Username string
	Password string
	Email    string
}

const (
	// DefaultPort avoids the OpenVPN inbound's TCP 443 on the same server;
	// AnyConnect clients enter the server as domain:8447. Setting the
	// inbound port to 443 also works when OpenVPN is not using it.
	DefaultPort     = 8447
	DefaultPoolCIDR = "10.9.0.0/24"
)

var (
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{2,63}$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
)

// WithDefaults fills empty fields with the panel defaults.
func (s Settings) WithDefaults() Settings {
	if s.PoolCIDR == "" {
		s.PoolCIDR = DefaultPoolCIDR
	}
	if len(s.DNSServers) == 0 {
		s.DNSServers = []string{"1.1.1.1", "8.8.8.8"}
	}
	if s.TunnelMode == "" {
		s.TunnelMode = "full"
	}
	if s.MaxSessionsPerUser == 0 {
		s.MaxSessionsPerUser = 2
	}
	if s.Keepalive == 0 {
		s.Keepalive = 60
	}
	if s.DPD == 0 {
		s.DPD = 90
	}
	if s.CertMode == "" {
		s.CertMode = "auto"
	}
	if s.DTLS == nil {
		enabled := true
		s.DTLS = &enabled
	}
	s.Banner = strings.TrimSpace(s.Banner)
	return s
}

// DTLSEnabled reports whether the UDP DTLS channel is on (default yes).
func (s Settings) DTLSEnabled() bool {
	return s.DTLS == nil || *s.DTLS
}

// Validate checks the settings a generated ocserv config depends on.
// Every value interpolated into the config passes through here, so
// nothing can inject extra config directives.
func (s Settings) Validate() error {
	s = s.WithDefaults()
	if s.ServerAddress == "" {
		return errors.New("openconnect: server address is required")
	}
	if ip := net.ParseIP(s.ServerAddress); ip == nil && !hostnameRe.MatchString(s.ServerAddress) {
		return fmt.Errorf("openconnect: invalid server address %q", s.ServerAddress)
	}
	if s.ListenAddress != "" && s.ListenAddress != "0.0.0.0" && net.ParseIP(s.ListenAddress) == nil {
		return fmt.Errorf("openconnect: invalid listen address %q", s.ListenAddress)
	}
	pool, err := netip.ParsePrefix(s.PoolCIDR)
	if err != nil || !pool.Addr().Is4() || pool.Bits() < 16 || pool.Bits() > 30 {
		return fmt.Errorf("openconnect: client pool must be an IPv4 CIDR /16-/30, got %q", s.PoolCIDR)
	}
	for _, dns := range s.DNSServers {
		if ip := net.ParseIP(dns); ip == nil || ip.To4() == nil {
			return fmt.Errorf("openconnect: invalid DNS server %q", dns)
		}
	}
	if s.MaxSessionsPerUser < 1 || s.MaxSessionsPerUser > 16 {
		return errors.New("openconnect: max sessions per user must be 1-16")
	}
	if s.MTU != 0 && (s.MTU < 576 || s.MTU > 9000) {
		return errors.New("openconnect: MTU must be 0 (auto) or 576-9000")
	}
	if s.Keepalive < 10 || s.Keepalive > 86400 {
		return errors.New("openconnect: keepalive must be 10-86400 seconds")
	}
	if s.DPD < 10 || s.DPD > 86400 {
		return errors.New("openconnect: DPD must be 10-86400 seconds")
	}
	switch s.TunnelMode {
	case "full":
	case "split":
		if len(s.SplitNetworks) == 0 {
			return errors.New("openconnect: split tunnel needs at least one network")
		}
		for _, n := range s.SplitNetworks {
			prefix, err := netip.ParsePrefix(n)
			if err != nil || !prefix.Addr().Is4() {
				return fmt.Errorf("openconnect: invalid split network %q", n)
			}
		}
	default:
		return fmt.Errorf("openconnect: invalid tunnel mode %q", s.TunnelMode)
	}
	switch s.CertMode {
	case "auto":
	case "custom":
		if err := validateCertPath("cert file", s.CertFile); err != nil {
			return err
		}
		if err := validateCertPath("key file", s.KeyFile); err != nil {
			return err
		}
		if s.CACertFile != "" {
			if err := validateCertPath("CA cert file", s.CACertFile); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("openconnect: invalid cert mode %q", s.CertMode)
	}
	if strings.ContainsAny(s.Banner, "\r\n\"") || len(s.Banner) > 200 {
		return errors.New("openconnect: banner must be one line, max 200 chars, no quotes")
	}
	return nil
}

func validateCertPath(label, path string) error {
	if path == "" {
		return fmt.Errorf("openconnect: %s is required in custom cert mode", label)
	}
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\r\n\" \t") {
		return fmt.Errorf("openconnect: %s must be an absolute path without spaces: %q", label, path)
	}
	return nil
}

// ValidateClient checks one credential before it reaches the ocpasswd
// file or a client instructions export. Same rules as ikev2/openvpn.
func ValidateClient(c Client) error {
	if !usernameRe.MatchString(c.Username) {
		return fmt.Errorf("openconnect: username %q must be 3-64 chars of letters, digits, . _ @ -", c.Username)
	}
	if len(c.Password) < 8 || len(c.Password) > 128 {
		return errors.New("openconnect: password must be 8-128 characters")
	}
	if strings.ContainsAny(c.Password, "\r\n\x00") {
		return errors.New("openconnect: password contains control characters")
	}
	return nil
}

// PoolNetwork returns the pool's network address and netmask.
func (s Settings) PoolNetwork() (network, netmask string, err error) {
	prefix, err := netip.ParsePrefix(s.WithDefaults().PoolCIDR)
	if err != nil {
		return "", "", err
	}
	masked := prefix.Masked()
	mask := net.CIDRMask(masked.Bits(), 32)
	return masked.Addr().String(), net.IP(mask).String(), nil
}
