// Package openvpnserver renders and controls a system OpenVPN daemon
// driven by one panel inbound; it never touches Xray config. It is the
// inbound counterpart of internal/openvpn, which is the outbound client.
package openvpnserver

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Settings is the openvpn inbound settings JSON stored on the inbound.
type Settings struct {
	ServerAddress      string   `json:"serverAddress"`
	ListenAddress      string   `json:"listenAddress,omitempty"`
	Transport          string   `json:"transport,omitempty"` // tcp (default) | udp
	PoolCIDR           string   `json:"poolCIDR,omitempty"`
	DNSServers         []string `json:"dnsServers,omitempty"`
	Cipher             string   `json:"cipher,omitempty"`
	AuthDigest         string   `json:"authDigest,omitempty"`
	DuplicateCN        *bool    `json:"duplicateCn,omitempty"`
	MaxSessionsPerUser int      `json:"maxSessionsPerUser,omitempty"`
	TunnelMode         string   `json:"tunnelMode,omitempty"` // full (default) | split
	SplitNetworks      []string `json:"splitNetworks,omitempty"`
	Keepalive          string   `json:"keepalive,omitempty"` // "<ping> <restart>" seconds; mirrors the two ints below
	KeepalivePing      int      `json:"keepalivePing,omitempty"`
	KeepaliveTimeout   int      `json:"keepaliveTimeout,omitempty"`
}

// Client is one username/password credential derived from a panel client.
type Client struct {
	Username string
	Password string
	Email    string
}

const (
	DefaultPort     = 443
	DefaultPoolCIDR = "10.8.0.0/24"
	// ManagementPort is the localhost-only OpenVPN management interface
	// used to kill sessions. It has no password; binding it to 127.0.0.1
	// is the only thing keeping local users out, so never widen it.
	ManagementPort = 7505
)

var (
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{2,63}$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
)

var (
	allowedCiphers = map[string]bool{
		"AES-256-GCM": true, "AES-128-GCM": true,
		"AES-256-CBC": true, "CHACHA20-POLY1305": true,
	}
	allowedDigests = map[string]bool{"SHA256": true, "SHA384": true, "SHA512": true}
)

// WithDefaults fills empty fields with the panel defaults.
func (s Settings) WithDefaults() Settings {
	s.Transport = strings.ToLower(strings.TrimSpace(s.Transport))
	if s.Transport == "" {
		s.Transport = "tcp"
	}
	if s.PoolCIDR == "" {
		s.PoolCIDR = DefaultPoolCIDR
	}
	if len(s.DNSServers) == 0 {
		s.DNSServers = []string{"1.1.1.1", "8.8.8.8"}
	}
	s.Cipher = strings.ToUpper(strings.TrimSpace(s.Cipher))
	if s.Cipher == "" {
		s.Cipher = "AES-256-GCM"
	}
	s.AuthDigest = strings.ToUpper(strings.TrimSpace(s.AuthDigest))
	if s.AuthDigest == "" {
		s.AuthDigest = "SHA256"
	}
	if s.MaxSessionsPerUser == 0 {
		s.MaxSessionsPerUser = 2
	}
	if s.TunnelMode == "" {
		s.TunnelMode = "full"
	}
	if s.KeepalivePing == 0 && s.KeepaliveTimeout == 0 {
		if fields := strings.Fields(s.Keepalive); len(fields) == 2 {
			s.KeepalivePing, _ = strconv.Atoi(fields[0])
			s.KeepaliveTimeout, _ = strconv.Atoi(fields[1])
		}
	}
	if s.KeepalivePing == 0 {
		s.KeepalivePing = 10
	}
	if s.KeepaliveTimeout == 0 {
		s.KeepaliveTimeout = 120
	}
	s.Keepalive = fmt.Sprintf("%d %d", s.KeepalivePing, s.KeepaliveTimeout)
	return s
}

// DuplicateCNEnabled reports whether one username may hold several
// sessions. Unset means "yes when the session cap allows more than one";
// the panel job still kills sessions beyond MaxSessionsPerUser.
func (s Settings) DuplicateCNEnabled() bool {
	s = s.WithDefaults()
	if s.DuplicateCN != nil {
		return *s.DuplicateCN
	}
	return s.MaxSessionsPerUser > 1
}

// KeepalivePair returns the validated keepalive ping/restart seconds.
func (s Settings) KeepalivePair() (ping, restart int) {
	s = s.WithDefaults()
	return s.KeepalivePing, s.KeepaliveTimeout
}

// Validate checks the settings a generated server config depends on.
// Every value interpolated into the config or a client profile passes
// through here, so nothing can inject extra config directives.
func (s Settings) Validate() error {
	s = s.WithDefaults()
	if s.ServerAddress == "" {
		return errors.New("openvpn: server address is required")
	}
	if ip := net.ParseIP(s.ServerAddress); ip == nil && !hostnameRe.MatchString(s.ServerAddress) {
		return fmt.Errorf("openvpn: invalid server address %q", s.ServerAddress)
	}
	if s.ListenAddress != "" && s.ListenAddress != "0.0.0.0" && net.ParseIP(s.ListenAddress) == nil {
		return fmt.Errorf("openvpn: invalid listen address %q", s.ListenAddress)
	}
	if s.Transport != "tcp" && s.Transport != "udp" {
		return fmt.Errorf("openvpn: invalid transport %q (want tcp or udp)", s.Transport)
	}
	pool, err := netip.ParsePrefix(s.PoolCIDR)
	if err != nil || !pool.Addr().Is4() || pool.Bits() < 16 || pool.Bits() > 30 {
		return fmt.Errorf("openvpn: client pool must be an IPv4 CIDR /16-/30, got %q", s.PoolCIDR)
	}
	for _, dns := range s.DNSServers {
		if ip := net.ParseIP(dns); ip == nil || ip.To4() == nil {
			return fmt.Errorf("openvpn: invalid DNS server %q", dns)
		}
	}
	if !allowedCiphers[s.Cipher] {
		return fmt.Errorf("openvpn: unsupported cipher %q", s.Cipher)
	}
	if !allowedDigests[s.AuthDigest] {
		return fmt.Errorf("openvpn: unsupported auth digest %q", s.AuthDigest)
	}
	if s.MaxSessionsPerUser < 1 || s.MaxSessionsPerUser > 16 {
		return errors.New("openvpn: max sessions per user must be 1-16")
	}
	ping, restart := s.KeepalivePair()
	if ping < 1 || ping > 3600 || restart <= ping || restart > 86400 {
		return fmt.Errorf("openvpn: keepalive must satisfy 1<=ping<restart seconds, got ping=%d timeout=%d", ping, restart)
	}
	switch s.TunnelMode {
	case "full":
	case "split":
		if len(s.SplitNetworks) == 0 {
			return errors.New("openvpn: split tunnel needs at least one network")
		}
		for _, n := range s.SplitNetworks {
			prefix, err := netip.ParsePrefix(n)
			if err != nil || !prefix.Addr().Is4() {
				return fmt.Errorf("openvpn: invalid split network %q", n)
			}
		}
	default:
		return fmt.Errorf("openvpn: invalid tunnel mode %q", s.TunnelMode)
	}
	return nil
}

// ValidateClient checks one credential before it reaches the users file
// or a client profile. Same rules as the ikev2 inbound.
func ValidateClient(c Client) error {
	if !usernameRe.MatchString(c.Username) {
		return fmt.Errorf("openvpn: username %q must be 3-64 chars of letters, digits, . _ @ -", c.Username)
	}
	if len(c.Password) < 8 || len(c.Password) > 128 {
		return errors.New("openvpn: password must be 8-128 characters")
	}
	if strings.ContainsAny(c.Password, "\r\n\x00") {
		return errors.New("openvpn: password contains control characters")
	}
	return nil
}

// PoolNetwork returns the pool's network address and netmask for the
// `server <network> <netmask>` directive.
func (s Settings) PoolNetwork() (network, netmask string, err error) {
	prefix, err := netip.ParsePrefix(s.WithDefaults().PoolCIDR)
	if err != nil {
		return "", "", err
	}
	masked := prefix.Masked()
	mask := net.CIDRMask(masked.Bits(), 32)
	return masked.Addr().String(), net.IP(mask).String(), nil
}
