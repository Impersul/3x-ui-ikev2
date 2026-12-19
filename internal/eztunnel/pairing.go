package eztunnel

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/blake2s"
)

// Pairing mirrors upstream ezt1- codes: JSON with short field
// names + 4-byte Blake2s checksum, base64url without padding.
// Codes made here import into upstream EZTunnel and vice versa
// for the fields both understand.
type Pairing struct {
	Key          string            `json:"k"`
	Creator      string            `json:"s"` // iran|foreign
	Direct       bool              `json:"d,omitempty"`
	Transport    string            `json:"t"`
	Port         int               `json:"p"`
	Address      string            `json:"a,omitempty"`
	Cdn          string            `json:"c,omitempty"`
	HTTPPath     string            `json:"h,omitempty"`
	SNI          string            `json:"n,omitempty"`
	XhttpMode    string            `json:"x,omitempty"`
	ParallaxMode string            `json:"m,omitempty"`
	TLSFragment  bool              `json:"g,omitempty"`
	Raw          *[2]any           `json:"r,omitempty"` // [profile, proto58]
	Carry        string            `json:"w,omitempty"`
	Ports        string            `json:"f,omitempty"`
	Protocol     string            `json:"u,omitempty"`
	Tun          *[4]any           `json:"v,omitempty"` // [addr, peer, mtu, fwdPort]
	WireVersion  int               `json:"e,omitempty"`
	Game         *[2]any           `json:"q,omitempty"` // [port, copies]
	IPv6         bool              `json:"i,omitempty"`
	LowDelay     bool              `json:"y,omitempty"`
	Settings     map[string]uint64 `json:"z,omitempty"`
	Backups      [][2]any          `json:"b,omitempty"` // [transport, port]
	Hopping      *[2]any           `json:"j,omitempty"` // [first, last]
}

func pairingChecksum(jsonBytes []byte) []byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte("eztunnel pairing code v1\x00"))
	h.Write(jsonBytes)
	return h.Sum(nil)[:4]
}

// EncodePairing renders an ezt1- code. Secret: contains the key.
func EncodePairing(p *Pairing) (string, error) {
	if _, err := ParseKey(p.Key); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	raw = append(raw, pairingChecksum(raw)...)
	return "ezt1-" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePairing parses and checksum-verifies an ezt1- code.
func DecodePairing(text string) (*Pairing, error) {
	compact := strings.Join(strings.Fields(text), "")
	body, ok := strings.CutPrefix(compact, "ezt1-")
	if !ok {
		return nil, errors.New("this is not a pairing code (they start with ezt1-)")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(raw) <= 4 {
		return nil, errors.New("the pairing code is damaged or incomplete; copy it again")
	}
	jsonBytes, check := raw[:len(raw)-4], raw[len(raw)-4:]
	want := pairingChecksum(jsonBytes)
	for i := range check {
		if check[i] != want[i] {
			return nil, errors.New("the pairing code is damaged or incomplete; copy it again")
		}
	}
	var p Pairing
	if err := json.Unmarshal(jsonBytes, &p); err != nil {
		return nil, errors.New("the pairing code comes from a newer EZTunnel")
	}
	if _, err := ParseKey(p.Key); err != nil {
		return nil, errors.New("the pairing code holds an invalid key")
	}
	if p.Creator != RoleEntry && p.Creator != RoleExit {
		return nil, errors.New("the pairing code names an unknown server side")
	}
	return &p, nil
}

// formatPorts renders forwards in upstream compact form:
// "443, 2083=2053, 8080=10.0.0.5:80".
func formatPorts(forwards []Forward) string {
	parts := []string{}
	for _, f := range forwards {
		host, port, err := splitTarget(f.Target)
		if err != nil {
			continue
		}
		if (host == "127.0.0.1" || host == "localhost") && port == f.Listen {
			parts = append(parts, strconv.Itoa(f.Listen))
		} else if host == "127.0.0.1" || host == "localhost" {
			parts = append(parts, fmt.Sprintf("%d=%d", f.Listen, port))
		} else {
			parts = append(parts, fmt.Sprintf("%d=%s", f.Listen, f.Target))
		}
	}
	return strings.Join(parts, ", ")
}

func splitTarget(target string) (string, int, error) {
	i := strings.LastIndex(target, ":")
	if i < 0 {
		return "", 0, errors.New("bad target")
	}
	port, err := strconv.Atoi(target[i+1:])
	return strings.Trim(target[:i], "[]"), port, err
}

// parsePorts parses upstream compact port form into forwards.
func parsePorts(text string, protocol string) ([]Forward, error) {
	var out []Forward
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		listenStr, targetStr, hasEq := strings.Cut(part, "=")
		listen, err := strconv.Atoi(strings.TrimSpace(listenStr))
		if err != nil || !validPort(listen) {
			return nil, fmt.Errorf("bad forwarded port %q", part)
		}
		target := fmt.Sprintf("127.0.0.1:%d", listen)
		if hasEq {
			targetStr = strings.TrimSpace(targetStr)
			if p, err := strconv.Atoi(targetStr); err == nil {
				target = fmt.Sprintf("127.0.0.1:%d", p)
			} else {
				target = targetStr
			}
		}
		out = append(out, Forward{Listen: listen, Target: target, Protocol: protocol})
	}
	return out, nil
}

// PairingFromSpec builds the code the other panel imports.
// address is how the peer reaches this server when it must dial.
func PairingFromSpec(s *Spec, key string) (*Pairing, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	carriers := s.EnabledCarriers()
	main := carriers[0]
	p := &Pairing{
		Key:         key,
		Creator:     s.Role,
		Direct:      s.Direction == DirectionDirect,
		Transport:   upstreamTransport(main.Transport),
		Port:        main.Port,
		Carry:       s.Carry,
		WireVersion: WireVersion,
		IPv6:        main.IPv6 || main.Transport == "ipv6",
		LowDelay:    main.LowDelay,
	}
	if main.HTTPPath != "" && main.HTTPPath != "/tunnel" {
		p.HTTPPath = main.HTTPPath
	}
	if s.Dials() {
		p.SNI = main.SNI
		p.TLSFragment = main.TLSFragment
	}
	if main.XhttpMode != "" {
		p.XhttpMode = main.XhttpMode
	}
	if main.ParallaxMode == "packet" {
		p.ParallaxMode = "packet"
	}
	if isRawTransport(main.Transport) {
		profile := main.RawProfile
		if profile == "" {
			profile = "tcp"
		}
		p.Raw = &[2]any{profile, main.Proto58}
		p.Address = main.RawPeerIP
		// Creator address for raw: peer needs our real IP; the
		// public address field carries it when set.
		if s.PublicAddress != "" {
			p.Address = s.PublicAddress
		}
	} else if !s.Dials() || main.GameMode || main.Transport == "game" {
		p.Address = s.PublicAddress
	}
	if main.CdnHost != "" {
		p.Cdn = main.CdnHost
	}
	if main.GameMode || main.Transport == "game" {
		gamePort := main.GamePort
		if gamePort == 0 {
			gamePort = main.Port + 1
		}
		copies := main.GameCopies
		if copies == 0 {
			copies = 3
		}
		p.Game = &[2]any{gamePort, copies}
		if p.Address == "" {
			p.Address = s.PublicAddress
		}
	}
	if s.Role == RoleEntry && (s.Carry == CarryPorts || s.Carry == CarryTunPorts) {
		p.Ports = formatPorts(s.Forwards)
		proto := "tcp"
		hasUDP, hasTCP := false, false
		for _, f := range s.Forwards {
			if f.Protocol == "udp" || f.Protocol == "both" {
				hasUDP = true
			}
			if f.Protocol != "udp" {
				hasTCP = true
			}
		}
		if hasUDP && hasTCP {
			proto = "both"
		} else if hasUDP {
			proto = "udp"
		}
		p.Protocol = proto
	}
	if s.Carry == CarryTun || s.Carry == CarryTunPorts || main.Transport == "raw-tun" {
		mtu := s.Tun.MTU
		if mtu == 0 {
			mtu = 1400
		}
		var fwd any
		if s.Tun.ForwardingPort > 0 {
			fwd = s.Tun.ForwardingPort
		}
		p.Tun = &[4]any{s.Tun.Address, s.Tun.PeerAddress, mtu, fwd}
	}
	for _, c := range carriers[1:] {
		p.Backups = append(p.Backups, [2]any{upstreamTransport(c.Transport), c.Port})
	}
	if main.HopFirst > 0 && main.HopLast >= main.HopFirst {
		p.Hopping = &[2]any{main.HopFirst, main.HopLast}
	}
	return p, nil
}

// SpecFromPairing builds this side's spec from a code made by the
// other panel. name is chosen locally. Returns spec + key.
func SpecFromPairing(p *Pairing, name string) (*Spec, string, error) {
	role := RoleExit
	if p.Creator == RoleExit {
		role = RoleEntry
	}
	direction := DirectionReverse
	if p.Direct {
		direction = DirectionDirect
	}
	carry := p.Carry
	if carry == "" {
		carry = CarryPorts
	}
	transport := p.Transport
	switch transport {
	case "tcp6":
		transport = "ipv6"
	case "tun":
		transport = "raw-tun"
	case "fec-raw-gaming":
		transport = "fec-raw"
	}
	main := Carrier{
		Transport: transport, Port: p.Port, Enabled: true,
		HTTPPath: p.HTTPPath, SNI: p.SNI, XhttpMode: p.XhttpMode,
		ParallaxMode: p.ParallaxMode, IPv6: p.IPv6,
		TLSFragment: p.TLSFragment, LowDelay: p.LowDelay,
	}
	spec := &Spec{Name: name, Role: role, Direction: direction, Carry: carry}
	dials := spec.Dials()
	if p.Raw != nil {
		profile, _ := p.Raw[0].(string)
		proto58, _ := p.Raw[1].(bool)
		main.RawProfile = profile
		main.Proto58 = proto58
		main.RawPeerIP = p.Address
	} else if dials {
		// Keep the peer address even when a CDN host is set: the
		// CDN host only overrides where the main carrier dials,
		// and clearing it in the edit form must not lose the
		// other server's address.
		main.PeerHost = p.Address
		if p.Cdn != "" {
			main.CdnHost = p.Cdn
		}
	} else if p.Cdn != "" {
		main.CdnHost = p.Cdn
		// Origin port differs from CDN edge port in the code.
		if usesTLS(transport) {
			main.Port = 8443
		} else {
			main.Port = 8080
		}
	}
	if p.Game != nil {
		port := intFromAny(p.Game[0])
		copies := intFromAny(p.Game[1])
		main.GameMode = true
		main.GamePort = port
		main.GameCopies = copies
		if role == RoleExit {
			main.GamePeerIP = p.Address
		}
	}
	if p.Hopping != nil {
		main.HopFirst = intFromAny(p.Hopping[0])
		main.HopLast = intFromAny(p.Hopping[1])
	}
	spec.Carriers = []Carrier{main}
	for _, b := range p.Backups {
		bt, _ := b[0].(string)
		if bt == "tcp6" {
			bt = "ipv6"
		}
		bc := Carrier{Transport: bt, Port: intFromAny(b[1]), Enabled: true, IPv6: p.IPv6}
		if dials {
			// Backups dial the peer address directly on their
			// own port. The main carrier's CDN host must not
			// leak into them: a CDN edge only forwards to the
			// main carrier's origin port, and non-HTTP backups
			// (e.g. FEC-UDP) cannot use a CDN at all.
			bc.PeerHost = main.PeerHost
		}
		spec.Carriers = append(spec.Carriers, bc)
	}
	if len(spec.Carriers) > 1 {
		spec.Failover.Enabled = true
	}
	proto := p.Protocol
	if proto == "" {
		proto = "tcp"
	}
	if p.Ports != "" {
		forwards, err := parsePorts(p.Ports, proto)
		if err != nil {
			return nil, "", err
		}
		spec.Forwards = forwards
	}
	if role == RoleExit {
		if carry == CarrySocks {
			spec.Allowed = []string{"*"}
		} else if len(spec.Forwards) > 0 {
			spec.Allowed = AllowedFromForwards(spec.Forwards)
			spec.Forwards = nil // forwards live on entry side
		}
	}
	if p.Tun != nil {
		addr, _ := p.Tun[0].(string)
		peer, _ := p.Tun[1].(string)
		spec.Tun = TunSettings{
			Name: "ez0", Address: peer, PeerAddress: addr,
			MTU: intFromAny(p.Tun[2]), ForwardingPort: intFromAny(p.Tun[3]),
		}
	}
	if spec.Role == RoleEntry && carry == CarryPorts && len(spec.Forwards) == 0 {
		// Creator was exit and did not know forwards; user fills in
		// the form before saving (API returns spec for review).
		spec.Forwards = []Forward{{Listen: 443, Target: "127.0.0.1:443", Protocol: "tcp"}}
	}
	key, err := ParseKey(p.Key)
	if err != nil {
		return nil, "", err
	}
	return spec, key, nil
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}
