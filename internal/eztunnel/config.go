package eztunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// WireVersion matches upstream manager-created tunnels.
const WireVersion = 3

func hostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// carrierEntry builds one listeners[]/paths[] entry.
func (s *Spec) carrierEntry(c Carrier, main bool) map[string]any {
	dials := s.Dials()
	transport := upstreamTransport(c.Transport)
	entry := map[string]any{"transport": transport}

	var addr string
	switch {
	case isRawTransport(c.Transport):
		if s.Role == RoleEntry {
			local := c.RawLocalIP
			if local == "" {
				local = "0.0.0.0"
			}
			addr = hostPort(local, c.Port)
		} else {
			addr = hostPort(c.RawPeerIP, c.Port)
		}
	case dials:
		if c.CdnHost != "" {
			port := 80
			if usesTLS(c.Transport) {
				port = 443
			}
			// CDN edge port is fixed; carrier port is the origin port
			// the other side listens on (kept for pairing).
			addr = hostPort(c.CdnHost, port)
		} else {
			addr = hostPort(c.PeerHost, c.Port)
		}
	default:
		listen := c.ListenIP
		if listen == "" {
			if c.IPv6 || c.Transport == "ipv6" {
				listen = "::"
			} else {
				listen = "0.0.0.0"
			}
		}
		addr = hostPort(listen, c.Port)
	}
	entry["addr"] = addr

	if usesHTTP(c.Transport) && c.HTTPPath != "" && c.HTTPPath != "/tunnel" {
		entry["http_path"] = c.HTTPPath
	}
	if usesTLS(c.Transport) {
		if !dials || c.CdnHost == "" {
			entry["tls_auto"] = true
		}
		if dials {
			name := c.SNI
			if name == "" {
				name = c.CdnHost
			}
			if name != "" {
				entry["server_name"] = name
			}
			if c.TLSFragment {
				entry["tls_fragment"] = map[string]any{"enabled": true}
			}
		}
	}

	// FEC options.
	fec := map[string]any{}
	if c.FecPacer {
		switch transport {
		case "kcp", "fec-udp", "fec-raw", "fec-raw-gaming", "mirage":
			fec["pacer"] = true
		}
	}
	if c.LowDelay && transport == "fec-raw" {
		fec["profile"] = "gaming"
	}
	if transport == "fec-udp" && c.HopFirst > 0 && c.HopLast >= c.HopFirst {
		fec["hopping"] = map[string]any{
			"enabled": true, "first_port": c.HopFirst, "last_port": c.HopLast,
		}
	}
	if len(fec) > 0 {
		entry["fec"] = fec
	}
	if transport == "kcp" && c.HopFirst > 0 && c.HopLast >= c.HopFirst {
		entry["kcp"] = map[string]any{"hopping": map[string]any{
			"enabled": true, "first_port": c.HopFirst, "last_port": c.HopLast,
		}}
	}
	if transport == "parallax" && c.ParallaxMode == "packet" {
		entry["parallax"] = map[string]any{"mode": "packet"}
	}
	if transport == "xhttp" || transport == "xhttps" {
		xhttp := map[string]any{}
		mode := c.XhttpMode
		if mode == "" {
			mode = "stream-up"
		}
		xhttp["mode"] = mode
		if dials && c.CdnHost != "" {
			xhttp["host"] = c.CdnHost
		}
		if !dials && c.CdnHost != "" {
			xhttp["max_requests_per_ip"] = 0
		}
		entry["xhttp"] = xhttp
	}
	if isRawTransport(c.Transport) {
		profile := c.RawProfile
		if profile == "" {
			profile = "tcp"
		}
		raw := map[string]any{
			"profile": profile,
			"peer_ip": c.RawPeerIP,
			"l4_port": c.Port,
		}
		if c.Proto58 {
			raw["proto58_mode"] = true
		}
		if c.RawIface != "" {
			raw["interface"] = c.RawIface
		}
		if c.RawLocalIP != "" {
			raw["local_ip"] = c.RawLocalIP
		}
		if c.Transport == "mirage" {
			raw["spoof_src_ip"] = c.SpoofSrcIP
			raw["mirage_acknowledgement"] = "experimental-v1"
			if c.SpoofDstIP != "" {
				raw["spoof_dst_ip"] = c.SpoofDstIP
			}
		}
		entry["raw"] = raw
	}

	// Port maps live on the entry side's first listener only.
	if s.Role == RoleEntry && main && (s.Carry == CarryPorts || s.Carry == CarryTunPorts) {
		maps := []any{}
		for _, f := range s.Forwards {
			bindIP := f.BindIP
			if bindIP == "" {
				bindIP = "0.0.0.0"
			}
			bind := hostPort(bindIP, f.Listen)
			proto := f.Protocol
			if proto == "" {
				proto = "tcp"
			}
			if proto != "udp" {
				maps = append(maps, map[string]any{"type": "tcp", "bind": bind, "target": f.Target})
			}
			if proto != "tcp" {
				maps = append(maps, map[string]any{"type": "udp", "bind": bind, "target": f.Target})
			}
		}
		entry["maps"] = maps
	}
	return entry
}

// ConfigJSON renders the upstream eztunnel config for this side.
// The key is a secret: callers must store the result 0600 and
// never log it.
func (s *Spec) ConfigJSON(key string) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	canonical, err := ParseKey(key)
	if err != nil {
		return nil, err
	}
	carriers := s.EnabledCarriers()
	root := map[string]any{}
	if s.Role == RoleEntry {
		root["mode"] = "server"
	} else {
		root["mode"] = "client"
	}
	if s.Direction == DirectionDirect && !isRawTransport(carriers[0].Transport) {
		root["server_dials"] = true
	}
	root["tunnel_key"] = canonical
	root["wire_version"] = WireVersion

	if s.Carry == CarryTun || s.Carry == CarryTunPorts || carriers[0].Transport == "raw-tun" {
		name := s.Tun.Name
		if name == "" {
			name = "ez0"
		}
		mtu := s.Tun.MTU
		if mtu == 0 {
			mtu = 1400
		}
		tun := map[string]any{
			"name": name, "address": s.Tun.Address,
			"peer_address": s.Tun.PeerAddress, "mtu": mtu,
		}
		if s.Tun.ForwardingPort > 0 {
			tun["forwarding_port"] = s.Tun.ForwardingPort
		}
		root["tun"] = tun
	}

	// Game mode block (main carrier only).
	main := carriers[0]
	if main.GameMode || main.Transport == "game" {
		gamePort := main.GamePort
		if gamePort == 0 {
			gamePort = main.Port + 1
		}
		copies := main.GameCopies
		if copies == 0 {
			copies = 3
		}
		var control string
		if s.Role == RoleEntry {
			control = hostPort("0.0.0.0", gamePort)
		} else {
			host := main.GamePeerIP
			if host == "" {
				host = main.PeerHost
			}
			control = hostPort(host, gamePort)
		}
		root["gaming"] = map[string]any{
			"control_address": control,
			"udp_bind":        hostPort("0.0.0.0", gamePort),
			"copies":          copies,
		}
	}

	entries := []any{}
	for i, c := range carriers {
		entries = append(entries, s.carrierEntry(c, i == 0))
	}
	if s.Role == RoleEntry {
		root["listeners"] = entries
		if s.Carry == CarrySocks {
			bind := s.SocksBind
			if bind == "" {
				bind = "127.0.0.1:1080"
			}
			root["socks5"] = bind
		}
	} else {
		root["paths"] = entries
		if s.Carry != CarryTun {
			allowed := s.Allowed
			if len(allowed) == 0 {
				if s.Carry == CarrySocks {
					allowed = []string{"*"}
				} else {
					allowed = []string{"127.0.0.1:*"}
				}
			}
			root["allowed_targets"] = allowed
		}
	}

	if len(carriers) > 1 {
		fo := map[string]any{"enabled": true}
		if s.Failover.ReturnAfterSec > 0 {
			fo["return_after_sec"] = s.Failover.ReturnAfterSec
		}
		if s.Failover.DownAfterSec > 0 {
			fo["down_after_sec"] = s.Failover.DownAfterSec
		}
		if s.Failover.Spread && s.Role == RoleEntry {
			fo["spread"] = true
		}
		root["failover"] = fo
	}

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// AllowedFromForwards derives exit-side allowed_targets from the
// entry forwards carried in a pairing code: exact targets, or
// loopback-any when every target is loopback.
func AllowedFromForwards(forwards []Forward) []string {
	seen := map[string]bool{}
	var targets []string
	allLoopback := len(forwards) > 0
	for _, f := range forwards {
		host, _, err := net.SplitHostPort(f.Target)
		if err != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
			allLoopback = false
		}
		if !seen[f.Target] {
			seen[f.Target] = true
			targets = append(targets, f.Target)
		}
	}
	if allLoopback {
		return []string{"127.0.0.1:*"}
	}
	return targets
}
