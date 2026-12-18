// Package strongswan renders and controls a strongSwan IKEv2 server
// driven by one panel inbound; it never touches Xray config.
package strongswan

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// Settings is the ikev2 inbound settings JSON stored on the inbound.
type Settings struct {
	ServerAddress      string   `json:"serverAddress"`
	ListenAddress      string   `json:"listenAddress,omitempty"`
	PoolCIDR           string   `json:"poolCIDR,omitempty"`
	DNSServers         []string `json:"dnsServers,omitempty"`
	EAPMethod          string   `json:"eapMethod,omitempty"`
	MaxSessionsPerUser int      `json:"maxSessionsPerUser,omitempty"`
	ClientMTU          int      `json:"clientMtu,omitempty"`
	MSSClamp           int      `json:"mssClamp,omitempty"`
	IKEProposals       string   `json:"ikeProposals,omitempty"`
	ESPProposals       string   `json:"espProposals,omitempty"`
	DPDDelay           string   `json:"dpdDelay,omitempty"`
	DPDTimeout         string   `json:"dpdTimeout,omitempty"`
	IKERekeyTime       string   `json:"ikeRekeyTime,omitempty"`
	ChildRekeyTime     string   `json:"childRekeyTime,omitempty"`
	Fragmentation      *bool    `json:"fragmentation,omitempty"`
	MOBIKE             *bool    `json:"mobike,omitempty"`
	ForceUDPEncap      *bool    `json:"forceUdpEncap,omitempty"`
	TunnelMode         string   `json:"tunnelMode,omitempty"`
	SplitNetworks      []string `json:"splitNetworks,omitempty"`
}

// Client is one EAP credential derived from a panel client.
type Client struct {
	Username string
	Password string
	Email    string
}

const (
	DefaultPoolCIDR = "10.10.10.0/24"
	// Apple profiles pin AES-256/SHA2-256/DH14, so it must stay offered.
	DefaultIKEProposals = "aes256gcm16-prfsha384-ecp384,aes128gcm16-prfsha256-curve25519,chacha20poly1305-prfsha256-curve25519,aes256-sha256-modp2048,aes128-sha256-modp2048"
	DefaultESPProposals = "aes256gcm16-ecp384,aes128gcm16-curve25519,chacha20poly1305-curve25519,aes256-sha256-modp2048,aes128-sha256"
)

var (
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{2,63}$`)
	proposalRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_,.-]*$`)
	durationRe = regexp.MustCompile(`^[0-9]+(s|m|h|d)$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
)

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// WithDefaults fills empty fields with the reference-panel defaults.
func (s Settings) WithDefaults() Settings {
	if s.ListenAddress == "" {
		s.ListenAddress = "%any"
	}
	if s.PoolCIDR == "" {
		s.PoolCIDR = DefaultPoolCIDR
	}
	if len(s.DNSServers) == 0 {
		s.DNSServers = []string{"1.1.1.1", "8.8.8.8"}
	}
	if s.EAPMethod == "" {
		s.EAPMethod = "eap-mschapv2"
	}
	if s.MaxSessionsPerUser == 0 {
		s.MaxSessionsPerUser = 2
	}
	if s.ClientMTU == 0 {
		s.ClientMTU = 1400
	}
	if s.MSSClamp == 0 {
		s.MSSClamp = 1360
	}
	if s.IKEProposals == "" {
		s.IKEProposals = DefaultIKEProposals
	}
	if s.ESPProposals == "" {
		s.ESPProposals = DefaultESPProposals
	}
	if s.DPDDelay == "" {
		s.DPDDelay = "30s"
	}
	if s.DPDTimeout == "" {
		s.DPDTimeout = "120s"
	}
	if s.IKERekeyTime == "" {
		s.IKERekeyTime = "4h"
	}
	if s.ChildRekeyTime == "" {
		s.ChildRekeyTime = "1h"
	}
	if s.TunnelMode == "" {
		s.TunnelMode = "full"
	}
	return s
}

// Validate checks the settings a generated swanctl.conf depends on.
func (s Settings) Validate() error {
	s = s.WithDefaults()
	if s.ServerAddress == "" {
		return errors.New("ikev2: server address is required")
	}
	if ip := net.ParseIP(s.ServerAddress); ip == nil && !hostnameRe.MatchString(s.ServerAddress) {
		return fmt.Errorf("ikev2: invalid server address %q", s.ServerAddress)
	}
	if s.ListenAddress != "%any" && net.ParseIP(s.ListenAddress) == nil {
		return fmt.Errorf("ikev2: invalid listen address %q", s.ListenAddress)
	}
	pool, err := netip.ParsePrefix(s.PoolCIDR)
	if err != nil || !pool.Addr().Is4() || pool.Bits() < 16 || pool.Bits() > 30 {
		return fmt.Errorf("ikev2: client pool must be an IPv4 CIDR /16-/30, got %q", s.PoolCIDR)
	}
	for _, dns := range s.DNSServers {
		if ip := net.ParseIP(dns); ip == nil || ip.To4() == nil {
			return fmt.Errorf("ikev2: invalid DNS server %q", dns)
		}
	}
	if s.EAPMethod != "eap-mschapv2" {
		return fmt.Errorf("ikev2: unsupported EAP method %q", s.EAPMethod)
	}
	if s.MaxSessionsPerUser < 1 || s.MaxSessionsPerUser > 16 {
		return errors.New("ikev2: max sessions per user must be 1-16")
	}
	if s.ClientMTU < 576 || s.ClientMTU > 1500 {
		return errors.New("ikev2: client MTU must be 576-1500")
	}
	if s.MSSClamp < 536 || s.MSSClamp > 1460 {
		return errors.New("ikev2: MSS clamp must be 536-1460")
	}
	for name, p := range map[string]string{"IKE": s.IKEProposals, "ESP": s.ESPProposals} {
		if !proposalRe.MatchString(strings.ToLower(p)) || strings.Contains(p, "null") {
			return fmt.Errorf("ikev2: invalid %s proposals %q", name, p)
		}
	}
	for name, d := range map[string]string{
		"DPD delay": s.DPDDelay, "DPD timeout": s.DPDTimeout,
		"IKE rekey": s.IKERekeyTime, "CHILD rekey": s.ChildRekeyTime,
	} {
		if !durationRe.MatchString(d) {
			return fmt.Errorf("ikev2: %s must look like 30s/4h, got %q", name, d)
		}
	}
	switch s.TunnelMode {
	case "full":
	case "split":
		if len(s.SplitNetworks) == 0 {
			return errors.New("ikev2: split tunnel needs at least one network")
		}
		for _, n := range s.SplitNetworks {
			if _, err := netip.ParsePrefix(n); err != nil {
				return fmt.Errorf("ikev2: invalid split network %q", n)
			}
		}
	default:
		return fmt.Errorf("ikev2: invalid tunnel mode %q", s.TunnelMode)
	}
	return nil
}

// ValidateClient checks one EAP credential before it reaches swanctl.
func ValidateClient(c Client) error {
	if !usernameRe.MatchString(c.Username) {
		return fmt.Errorf("ikev2: username %q must be 3-64 chars of letters, digits, . _ @ -", c.Username)
	}
	if len(c.Password) < 8 || len(c.Password) > 128 {
		return errors.New("ikev2: password must be 8-128 characters")
	}
	if strings.ContainsAny(c.Password, "\r\n\x00") {
		return errors.New("ikev2: password contains control characters")
	}
	return nil
}
