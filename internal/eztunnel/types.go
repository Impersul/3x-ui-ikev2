// Package eztunnel manages EZTunnel (pinned v0.15.0, AGPL-3.0) sidecar
// tunnels from the panel: it generates upstream config JSON, pairing
// codes (ezt1- compatible), systemd units, health status via the
// control socket, and transport checks via the upstream CLI. The
// eztunnel binary itself is a separate unmodified program installed
// by the installer; no upstream code is copied into the panel.
package eztunnel

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// Version is the pinned upstream EZTunnel release.
const Version = "0.15.0"

// BinaryPath is where the installer puts the upstream binary.
const BinaryPath = "/usr/local/bin/eztunnel"

// Roles: entry is the Iran side (mode server, holds port maps),
// exit is the foreign side (mode client, holds allowed targets).
const (
	RoleEntry = "iran"
	RoleExit  = "foreign"
)

// Directions: reverse = exit dials entry; direct = entry dials exit.
const (
	DirectionReverse = "reverse"
	DirectionDirect  = "direct"
)

// Carry modes.
const (
	CarryPorts    = "ports"
	CarrySocks    = "socks"
	CarryTun      = "tun"
	CarryTunPorts = "tunports"
)

// Transport names as shown in the panel. GAME is Game mode (gaming
// block) over a UDP-carrying carrier; the rest map 1:1 to upstream
// transport values, with ipv6 selecting tcp6 / IPv6 addressing.
var Transports = []string{
	"tcp", "ipv6", "wss", "ws", "xhttps", "xhttp", "https", "http",
	"kcp", "fec-udp", "fec-raw", "game", "raw-tun", "parallax", "mirage",
}

// upstreamTransport maps a panel transport to the upstream value.
// game rides on fec-udp with the gaming block; raw-tun is tun.
func upstreamTransport(t string) string {
	switch t {
	case "ipv6":
		return "tcp6"
	case "game":
		return "fec-udp"
	case "raw-tun":
		return "tun"
	default:
		return t
	}
}

func isRawTransport(t string) bool {
	switch upstreamTransport(t) {
	case "fec-raw", "fec-raw-gaming", "tun", "mirage":
		return true
	}
	return false
}

func usesTLS(t string) bool {
	switch upstreamTransport(t) {
	case "wss", "https", "xhttps":
		return true
	}
	return false
}

func usesHTTP(t string) bool {
	switch upstreamTransport(t) {
	case "ws", "wss", "http", "https", "xhttp", "xhttps":
		return true
	}
	return false
}

// Carrier is one transport path between the two servers. In a
// failover tunnel carriers are tried in slice order.
type Carrier struct {
	Transport string `json:"transport"`
	Port      int    `json:"port"`
	Enabled   bool   `json:"enabled"`
	// PeerHost is the other server address/domain this side dials
	// (empty when this side listens). CdnHost, when set, is dialed
	// instead (CDN edge) for xhttp/xhttps/ws/wss/http/https.
	PeerHost string `json:"peerHost,omitempty"`
	CdnHost  string `json:"cdnHost,omitempty"`
	// ListenIP overrides the bind address on the listening side.
	ListenIP string `json:"listenIp,omitempty"`

	HTTPPath     string `json:"httpPath,omitempty"`
	SNI          string `json:"sni,omitempty"`
	XhttpMode    string `json:"xhttpMode,omitempty"`    // stream-up|packet-up|auto
	ParallaxMode string `json:"parallaxMode,omitempty"` // stream|packet
	IPv6         bool   `json:"ipv6,omitempty"`
	TLSFragment  bool   `json:"tlsFragment,omitempty"`

	// Game mode (transport game, or enabled on a UDP carrier).
	GameMode   bool `json:"gameMode,omitempty"`
	GamePort   int  `json:"gamePort,omitempty"`
	GameCopies int  `json:"gameCopies,omitempty"`
	// GamePeerIP is the entry server IP the exit sends datagrams to.
	GamePeerIP string `json:"gamePeerIp,omitempty"`

	// Raw carriers (fec-raw, raw-tun, mirage).
	RawProfile string `json:"rawProfile,omitempty"` // tcp|udp|icmp|gre|ipip|raw|dns
	RawPeerIP  string `json:"rawPeerIp,omitempty"`
	RawLocalIP string `json:"rawLocalIp,omitempty"`
	RawIface   string `json:"rawInterface,omitempty"`
	Proto58    bool   `json:"proto58,omitempty"`
	SpoofSrcIP string `json:"spoofSrcIp,omitempty"` // mirage
	SpoofDstIP string `json:"spoofDstIp,omitempty"` // mirage
	LowDelay   bool   `json:"lowDelay,omitempty"`   // fec-raw gaming profile
	FecPacer   bool   `json:"fecPacer,omitempty"`
	HopFirst   int    `json:"hopFirst,omitempty"` // fec-udp/kcp port hopping
	HopLast    int    `json:"hopLast,omitempty"`
}

// Forward is one user port forwarded entry -> exit target.
type Forward struct {
	Listen   int    `json:"listen"`
	Target   string `json:"target"`   // host:port on exit side
	Protocol string `json:"protocol"` // tcp|udp|both
	BindIP   string `json:"bindIp,omitempty"`
}

// TunSettings for carry tun/tunports and raw-tun transport.
type TunSettings struct {
	Name           string `json:"name,omitempty"`
	Address        string `json:"address,omitempty"`
	PeerAddress    string `json:"peerAddress,omitempty"`
	MTU            int    `json:"mtu,omitempty"`
	ForwardingPort int    `json:"forwardingPort,omitempty"`
}

// Failover settings; carriers beyond the first are backups.
type Failover struct {
	Enabled        bool `json:"enabled"`
	ReturnAfterSec int  `json:"returnAfterSec,omitempty"`
	DownAfterSec   int  `json:"downAfterSec,omitempty"`
	Spread         bool `json:"spread,omitempty"`
}

// Spec is the full panel-side tunnel definition (without the key).
type Spec struct {
	Name      string      `json:"name"`
	Role      string      `json:"role"`      // iran|foreign
	Direction string      `json:"direction"` // reverse|direct
	Carry     string      `json:"carry"`     // ports|socks|tun|tunports
	Carriers  []Carrier   `json:"carriers"`
	Forwards  []Forward   `json:"forwards,omitempty"`
	SocksBind string      `json:"socksBind,omitempty"`
	Allowed   []string    `json:"allowedTargets,omitempty"`
	Tun       TunSettings `json:"tun,omitempty"`
	Failover  Failover    `json:"failover,omitempty"`
	// PublicAddress is how the other server reaches this one; used
	// in pairing codes when the peer must dial this side.
	PublicAddress string `json:"publicAddress,omitempty"`
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// EnabledCarriers returns carriers that take part, in order.
func (s *Spec) EnabledCarriers() []Carrier {
	var out []Carrier
	for _, c := range s.Carriers {
		if c.Enabled {
			out = append(out, c)
		}
	}
	return out
}

// Dials reports whether this side opens the carrier connection.
// Entry+reverse listens; exit+reverse dials; direct flips both.
// Raw carriers exchange packets both ways (no dial/listen split
// for addressing beyond peer_ip).
func (s *Spec) Dials() bool {
	entry := s.Role == RoleEntry
	if s.Direction == DirectionDirect {
		return entry
	}
	return !entry
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

// Validate checks the spec for panel-level errors. Upstream
// --check remains the authority for carrier-specific rules.
func (s *Spec) Validate() error {
	if !nameRe.MatchString(s.Name) {
		return errors.New("name must be 1-64 letters, digits, - or _")
	}
	if s.Role != RoleEntry && s.Role != RoleExit {
		return fmt.Errorf("role must be %s or %s", RoleEntry, RoleExit)
	}
	if s.Direction != DirectionReverse && s.Direction != DirectionDirect {
		return errors.New("direction must be reverse or direct")
	}
	switch s.Carry {
	case CarryPorts, CarrySocks, CarryTun, CarryTunPorts:
	default:
		return errors.New("carry must be ports, socks, tun or tunports")
	}
	carriers := s.EnabledCarriers()
	if len(carriers) == 0 {
		return errors.New("at least one enabled carrier is required")
	}
	if len(carriers) > 8 {
		return errors.New("at most 8 carriers (failover limit)")
	}
	if len(carriers) > 1 && !s.Failover.Enabled {
		return errors.New("multiple carriers need failover enabled")
	}
	if s.Failover.Enabled && len(carriers) < 2 {
		return errors.New("failover needs at least 2 enabled carriers")
	}
	if s.Failover.ReturnAfterSec != 0 && (s.Failover.ReturnAfterSec < 30 || s.Failover.ReturnAfterSec > 86400) {
		return errors.New("failover returnAfterSec must be 30..86400")
	}
	if s.Failover.DownAfterSec != 0 && (s.Failover.DownAfterSec < 5 || s.Failover.DownAfterSec > 3600) {
		return errors.New("failover downAfterSec must be 5..3600")
	}
	seenPorts := map[int]bool{}
	for i, c := range carriers {
		if err := c.validate(s, i == 0); err != nil {
			return fmt.Errorf("carrier %d (%s): %w", i+1, c.Transport, err)
		}
		if seenPorts[c.Port] {
			return fmt.Errorf("carrier port %d used twice", c.Port)
		}
		seenPorts[c.Port] = true
		if len(carriers) > 1 && isRawTransport(c.Transport) {
			return errors.New("raw carriers (fec-raw, raw-tun, mirage) cannot be in a failover group")
		}
		if len(carriers) > 1 && (c.GameMode || c.Transport == "game") {
			return errors.New("game mode cannot be in a failover group")
		}
	}
	if (s.Carry == CarryTun || s.Carry == CarryTunPorts) && len(carriers) != 1 {
		return errors.New("TUN carry needs exactly one carrier")
	}
	if s.Role == RoleEntry && (s.Carry == CarryPorts || s.Carry == CarryTunPorts) {
		if len(s.Forwards) == 0 {
			return errors.New("entry side needs at least one forwarded port")
		}
		for _, f := range s.Forwards {
			if !validPort(f.Listen) {
				return fmt.Errorf("forward listen port %d invalid", f.Listen)
			}
			if _, _, err := net.SplitHostPort(f.Target); err != nil {
				return fmt.Errorf("forward target %q must be host:port", f.Target)
			}
			switch f.Protocol {
			case "tcp", "udp", "both", "":
			default:
				return fmt.Errorf("forward protocol %q invalid", f.Protocol)
			}
		}
	}
	if s.Carry == CarryTun || s.Carry == CarryTunPorts || carriers[0].Transport == "raw-tun" {
		if s.Tun.Address == "" || s.Tun.PeerAddress == "" {
			return errors.New("tun address and peerAddress are required")
		}
		if _, err := netip.ParseAddr(s.Tun.Address); err != nil {
			return errors.New("tun address must be an IP literal")
		}
		if _, err := netip.ParseAddr(s.Tun.PeerAddress); err != nil {
			return errors.New("tun peerAddress must be an IP literal")
		}
		if s.Carry == CarryTunPorts && !validPort(s.Tun.ForwardingPort) {
			return errors.New("tunports needs tun forwardingPort")
		}
	}
	return nil
}

func (c *Carrier) validate(s *Spec, main bool) error {
	ok := false
	for _, t := range Transports {
		if c.Transport == t {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("unknown transport %q", c.Transport)
	}
	if !validPort(c.Port) {
		return errors.New("port invalid")
	}
	if isRawTransport(c.Transport) {
		if c.RawPeerIP == "" {
			return errors.New("rawPeerIp is required (real IP of the other server)")
		}
		if _, err := netip.ParseAddr(c.RawPeerIP); err != nil {
			return errors.New("rawPeerIp must be an IP literal")
		}
		switch c.RawProfile {
		case "", "tcp", "udp", "icmp", "gre", "ipip", "raw", "dns":
		default:
			return fmt.Errorf("rawProfile %q invalid", c.RawProfile)
		}
		if c.Transport == "mirage" && c.SpoofSrcIP == "" {
			return errors.New("mirage needs spoofSrcIp (an address you are permitted to use)")
		}
	} else if s.Dials() && c.PeerHost == "" && c.CdnHost == "" {
		return errors.New("peerHost (other server address/domain) is required on the dialing side")
	}
	if c.Transport == "ipv6" && s.Dials() {
		host := c.PeerHost
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil || !ip.Is6() {
			return errors.New("ipv6 transport needs a literal IPv6 peer address")
		}
	}
	if c.XhttpMode != "" {
		switch c.XhttpMode {
		case "stream-up", "packet-up", "auto":
		default:
			return errors.New("xhttpMode must be stream-up, packet-up or auto")
		}
	}
	if c.ParallaxMode != "" && c.ParallaxMode != "stream" && c.ParallaxMode != "packet" {
		return errors.New("parallaxMode must be stream or packet")
	}
	if (c.GameMode || c.Transport == "game") && s.Role == RoleExit && c.GamePeerIP == "" && c.PeerHost != "" {
		if _, err := netip.ParseAddr(c.PeerHost); err != nil {
			return errors.New("game mode needs gamePeerIp (entry server IP) when peerHost is a domain")
		}
	}
	_ = main
	return nil
}
