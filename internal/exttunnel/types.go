// Package exttunnel integrates WatTunnel (MIT) and Rakhsh (AGPL-3.0)
// as separate unmodified sidecar binaries beside EZTunnel/Goose.
// Panel writes configs + systemd units only; upstream installers and
// web panels are never used or exposed.
package exttunnel

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"net"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
)

const (
	KindWat    = "wattunnel"
	KindRakhsh = "rakhsh"

	WatVersion    = "4.6.4"
	RakhshVersion = "0.2.0"

	WatBinary    = "/usr/local/bin/wattun"
	RakhshBinary = "/usr/local/bin/rakhsh"

	RoleExit  = "exit"
	RoleEntry = "entry"
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// WatTransports: every engine carrier (auto/fortress are manager
// aliases; fortress is offered as its explicit bond).
var WatTransports = []string{
	"icmp", "udp", "tcp", "tls", "ws", "wss", "h2", "h2c", "grpc",
	"gre", "ipip", "ptcp", "spray",
	"tcp-rev", "tls-rev", "ws-rev", "wss-rev", "h2-rev", "h2c-rev", "grpc-rev",
	"sit", "6to4", "xfrm-ipsec", "etherip", "l2tpv3",
	"fou-gre", "gue-ipip", "vxlan", "geneve", "dnscrypt-udp",
	"ntp-direct", "openvpn-dco", "srtp-direct",
}

// RakhshCarriers: every carrier incl. shabdiz datagram tier.
var RakhshCarriers = []string{
	"tcp", "tls", "ws", "wss", "quic", "quicv2", "kcp",
	"faketcp", "l2tcp", "icmp", "spoof",
	"shabdiz-udp", "shabdiz-tcp", "shabdiz-gre", "shabdiz-gre6",
	"shabdiz-esp", "shabdiz-ipip", "shabdiz-6to4", "shabdiz-etherip",
	"shabdiz-l2tp", "shabdiz-mpls", "shabdiz-l2", "shabdiz-braid",
}

func Transports(kind string) []string {
	if kind == KindWat {
		return WatTransports
	}
	return RakhshCarriers
}

func transportSet(kind string) map[string]bool {
	m := map[string]bool{}
	for _, t := range Transports(kind) {
		m[t] = true
	}
	return m
}

// RawTransport needs CAP_NET_RAW / bare-IP peer / IP-protocol firewall.
func RawTransport(kind, t string) bool {
	if kind == KindWat {
		switch t {
		case "icmp", "gre", "ipip", "ptcp", "spray", "sit", "6to4",
			"xfrm-ipsec", "etherip", "l2tpv3":
			return true
		}
		return false
	}
	switch t {
	case "tcp", "tls", "ws", "wss", "quic", "quicv2", "kcp",
		"shabdiz-udp", "shabdiz-tcp":
		return false
	}
	return true
}

// BareIPTransport peers by IP only (no carrier port).
func BareIPTransport(kind, t string) bool {
	if kind == KindWat {
		return RawTransport(kind, t) && t != "ptcp" && t != "spray"
	}
	return RawTransport(kind, t)
}

// UDPTransport carrier uses UDP port.
func UDPTransport(kind, t string) bool {
	if kind == KindWat {
		switch t {
		case "udp", "fou-gre", "gue-ipip", "vxlan", "geneve",
			"dnscrypt-udp", "ntp-direct", "openvpn-dco", "srtp-direct", "spray":
			return true
		}
		return false
	}
	switch t {
	case "quic", "quicv2", "kcp", "shabdiz-udp":
		return true
	}
	return false
}

type Forward struct {
	Listen int  `json:"listen"`
	Target int  `json:"target"` // exit loopback target port
	UDP    bool `json:"udp,omitempty"`
	Both   bool `json:"both,omitempty"`
}

// Spec is panel-side profile; secrets stored separately in DB row.
type Spec struct {
	Kind          string    `json:"kind"`
	Name          string    `json:"name"`
	Role          string    `json:"role"` // exit|entry
	PeerHost      string    `json:"peerHost,omitempty"`
	CarrierPort   int       `json:"carrierPort,omitempty"`
	Transports    []string  `json:"transports,omitempty"`
	Reverse       bool      `json:"reverse,omitempty"` // wat reverse / rakhsh dial=exit
	BondMode      string    `json:"bondMode,omitempty"`
	Lanes         int       `json:"lanes,omitempty"`
	Resume        bool      `json:"resume,omitempty"`
	SNI           string    `json:"sni,omitempty"`
	WSPath        string    `json:"wsPath,omitempty"`
	FakeSNI       string    `json:"fakeSni,omitempty"` // wat fake-sni host, optional
	UDPDNS        bool      `json:"udpDns,omitempty"`  // wat DNS-shaped UDP modifier
	ECH           string    `json:"ech,omitempty"`     // wat ech off|auto|ladder
	Forwards      []Forward `json:"forwards,omitempty"`
	MetricsPort   int       `json:"metricsPort,omitempty"` // wat loopback metrics
	MaxMbps       int       `json:"maxMbps,omitempty"`
	EncryptionOff bool      `json:"encryptionOff,omitempty"` // rakhsh only, discouraged
}

func (s *Spec) Defaults() {
	if s.CarrierPort == 0 {
		if s.Kind == KindWat {
			s.CarrierPort = 18443
		} else {
			s.CarrierPort = 17000
		}
	}
	if len(s.Transports) == 0 {
		if s.Kind == KindWat {
			s.Transports = []string{"tcp"}
		} else {
			s.Transports = []string{"wss"}
			if s.SNI == "" {
				s.SNI = "www.cloudflare.com"
			}
			if s.WSPath == "" {
				s.WSPath = "/live"
			}
		}
	}
	if s.BondMode == "" {
		s.BondMode = "balanced"
	}
	if s.Lanes == 0 {
		s.Lanes = 4
	}
	if s.Kind == KindWat && s.MetricsPort == 0 {
		h := fnv.New32a()
		_, _ = h.Write([]byte(s.Name))
		s.MetricsPort = 19700 + int(h.Sum32()%1000)
	}
	if len(s.Forwards) == 0 {
		listen := 2097
		if s.Kind == KindRakhsh {
			listen = 2098
		}
		s.Forwards = []Forward{{Listen: listen, Target: 2095}}
	}
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func (s *Spec) Validate() error {
	s.Name = strings.TrimSpace(strings.ToLower(s.Name))
	s.PeerHost = strings.TrimSpace(s.PeerHost)
	s.Defaults()
	if s.Kind != KindWat && s.Kind != KindRakhsh {
		return fmt.Errorf("kind must be wattunnel or rakhsh")
	}
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("name must be lowercase letters, digits and dashes (max 32)")
	}
	if s.Role != RoleExit && s.Role != RoleEntry {
		return fmt.Errorf("role must be exit (foreign) or entry (Iran)")
	}
	if !validPort(s.CarrierPort) {
		return fmt.Errorf("carrierPort must be 1-65535")
	}
	allowed := transportSet(s.Kind)
	seen := map[string]bool{}
	for _, t := range s.Transports {
		if !allowed[t] {
			return fmt.Errorf("unsupported transport %q for %s", t, s.Kind)
		}
		if seen[t] {
			return fmt.Errorf("transport %q used twice", t)
		}
		seen[t] = true
	}
	if len(s.Transports) > 8 {
		return fmt.Errorf("at most 8 transports/lanes carriers")
	}
	// Dialing side needs peer host. Wat direct: entry dials.
	// Wat reverse: exit dials. Rakhsh dial=entry (Reverse=false):
	// entry dials. Rakhsh dial=exit (Reverse=true): exit dials.
	dials := (s.Role == RoleEntry) != s.Reverse
	raw := false
	for _, t := range s.Transports {
		if RawTransport(s.Kind, t) {
			raw = true
		}
	}
	if dials && s.PeerHost == "" {
		return fmt.Errorf("peerHost is required on the dialing side (other server IP/hostname)")
	}
	if raw && s.PeerHost == "" {
		return fmt.Errorf("raw carriers need peerHost = other server public IPv4 on both sides")
	}
	if s.PeerHost != "" && strings.ContainsAny(s.PeerHost, "/: \t") {
		return fmt.Errorf("peerHost must be a bare IP or hostname, no scheme or port")
	}
	if raw && s.PeerHost != "" && net.ParseIP(s.PeerHost) == nil {
		return fmt.Errorf("raw carriers need peerHost as public IPv4, not hostname")
	}
	switch s.BondMode {
	case "balanced", "active-backup", "replicate", "adaptive":
	default:
		return fmt.Errorf("bondMode must be balanced, active-backup, replicate or adaptive")
	}
	if s.Lanes < 1 || s.Lanes > 16 {
		return fmt.Errorf("lanes must be 1-16")
	}
	if s.MaxMbps < 0 || s.MaxMbps > 100000 {
		return fmt.Errorf("maxMbps out of range")
	}
	if s.ECH != "" && s.ECH != "off" && s.ECH != "auto" && s.ECH != "ladder" {
		return fmt.Errorf("ech must be off, auto or ladder")
	}
	if s.Kind == KindWat && len(s.Transports) > 1 {
		for _, t := range s.Transports {
			if t == "ptcp" || t == "spray" || (RawTransport(s.Kind, t) && t != "icmp" && t != "gre" && t != "ipip") {
				return fmt.Errorf("shaped/ptcp/spray carriers are single-carrier only in WatTunnel, cannot bond %q", t)
			}
		}
	}
	if s.Kind == KindRakhsh {
		for _, t := range s.Transports {
			if strings.HasPrefix(t, "shabdiz-") && len(s.Transports) > 1 {
				return fmt.Errorf("shabdiz carriers replace the session and cannot combine with other carriers")
			}
			if strings.HasPrefix(t, "shabdiz-") {
				if len(s.Forwards) != 1 || !s.Forwards[0].UDP || s.Forwards[0].Both {
					return fmt.Errorf("shabdiz carrier needs exactly one UDP forward, no proxy/lanes/resume")
				}
			}
		}
	}
	if len(s.Forwards) == 0 || len(s.Forwards) > 16 {
		return fmt.Errorf("forwards must be 1-16")
	}
	fseen := map[string]bool{}
	for _, f := range s.Forwards {
		if !validPort(f.Listen) || !validPort(f.Target) {
			return fmt.Errorf("forward ports must be 1-65535")
		}
		protos := []string{"tcp"}
		if f.UDP {
			protos = []string{"udp"}
		}
		if f.Both {
			protos = []string{"tcp", "udp"}
		}
		for _, p := range protos {
			k := p + "/" + strconv.Itoa(f.Listen)
			if fseen[k] {
				return fmt.Errorf("forward listen %s used twice", k)
			}
			fseen[k] = true
		}
	}
	if s.Kind == KindWat && !validPort(s.MetricsPort) {
		return fmt.Errorf("metricsPort must be 1-65535")
	}
	return nil
}

// ListenPorts returns local ports this profile binds (proto,port,label)
// for cross-profile conflict checking. Target ports are not listens.
func (s *Spec) ListenPorts() [][3]string {
	var out [][3]string
	add := func(proto string, port int, label string) {
		out = append(out, [3]string{proto, strconv.Itoa(port), label})
	}
	listensCarrier := (s.Role == RoleExit) != s.Reverse
	if s.Kind == KindRakhsh && len(s.Transports) > 0 && RawTransport(s.Kind, s.Transports[0]) {
		listensCarrier = false // raw: no port
	}
	if listensCarrier {
		for i, t := range s.Transports {
			if BareIPTransport(s.Kind, t) {
				continue
			}
			proto := "tcp"
			if UDPTransport(s.Kind, t) {
				proto = "udp"
			}
			add(proto, s.CarrierPort+i, s.Kind+" carrier "+t)
		}
	}
	if s.Role == RoleEntry {
		for _, f := range s.Forwards {
			if f.Both || !f.UDP {
				add("tcp", f.Listen, s.Kind+" forward")
			}
			if f.Both || f.UDP {
				add("udp", f.Listen, s.Kind+" forward")
			}
		}
	}
	if s.Kind == KindWat && s.MetricsPort != 0 {
		add("tcp", s.MetricsPort, "wattunnel metrics")
	}
	return out
}

// Secret is stored in DB row, never in list views.
type Secret struct {
	Key          string `json:"key,omitempty"`          // wat PSK hex
	Token        string `json:"token,omitempty"`        // rakhsh PSK b64
	StaticSecret string `json:"staticSecret,omitempty"` // rakhsh own
	PeerPublic   string `json:"peerPublic,omitempty"`
	WSCredential string `json:"wsCredential,omitempty"`
	// Pairing-only: other side identity generated on exit.
	PairStaticSecret string `json:"pairStaticSecret,omitempty"`
	PairPublic       string `json:"pairPublic,omitempty"`
}

func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// GenerateSecret creates fresh secrets for a new exit profile,
// including the entry identity for rakhsh pairing.
func GenerateSecret(kind string) (*Secret, error) {
	if kind == KindWat {
		b, err := randBytes(32)
		if err != nil {
			return nil, err
		}
		return &Secret{Key: hex.EncodeToString(b)}, nil
	}
	token, err := randBytes(32)
	if err != nil {
		return nil, err
	}
	ownPriv, ownPub, err := x25519Pair()
	if err != nil {
		return nil, err
	}
	pairPriv, pairPub, err := x25519Pair()
	if err != nil {
		return nil, err
	}
	ws, err := randBytes(18)
	if err != nil {
		return nil, err
	}
	return &Secret{
		Token:            base64.StdEncoding.EncodeToString(token),
		StaticSecret:     ownPriv,
		PeerPublic:       pairPub,
		WSCredential:     hex.EncodeToString(ws),
		PairStaticSecret: pairPriv,
		PairPublic:       ownPub,
	}, nil
}

func x25519Pair() (privB64, pubB64 string, err error) {
	priv, err := randBytes(32)
	if err != nil {
		return "", "", err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv),
		base64.StdEncoding.EncodeToString(pub), nil
}

func (sec *Secret) Validate(kind string) error {
	if sec == nil {
		return fmt.Errorf("secret missing")
	}
	if kind == KindWat {
		raw, err := hex.DecodeString(strings.TrimSpace(sec.Key))
		if err != nil || len(raw) < 16 {
			return fmt.Errorf("wattunnel key must be hex, at least 16 bytes")
		}
		return nil
	}
	for name, v := range map[string]string{
		"token": sec.Token, "staticSecret": sec.StaticSecret, "peerPublic": sec.PeerPublic,
	} {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("rakhsh %s must be base64 32 bytes", name)
		}
	}
	return nil
}
