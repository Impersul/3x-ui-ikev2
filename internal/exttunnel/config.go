package exttunnel

import (
	"fmt"
	"strconv"
	"strings"
)

// ConfigPath / dirs per kind.
func ConfigDir(kind string) string {
	if kind == KindWat {
		return "/etc/wattunnel/profiles"
	}
	return "/etc/rakhsh/profiles"
}

func Binary(kind string) string {
	if kind == KindWat {
		return WatBinary
	}
	return RakhshBinary
}

func UnitName(kind, name string) string {
	if kind == KindWat {
		return "x-ui-wattunnel-" + name + ".service"
	}
	return "x-ui-rakhsh-" + name + ".service"
}

func configFile(kind, name string) string {
	ext := ".toml"
	if kind == KindWat {
		ext = ".yml"
	}
	return ConfigDir(kind) + "/" + name + ext
}

func keyFile(name string) string { return ConfigDir(KindWat) + "/" + name + ".key" }

func controlSocket(name string) string { return "/run/rakhsh-" + name + ".sock" }

// RenderConfig returns upstream config text. Secrets inside:
// file must be written 0600, never logged.
func RenderConfig(spec *Spec, sec *Secret) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	if err := sec.Validate(spec.Kind); err != nil {
		return "", err
	}
	if spec.Kind == KindWat {
		return renderWat(spec), nil
	}
	return renderRakhsh(spec, sec), nil
}

func renderWat(s *Spec) string {
	var b strings.Builder
	mode := "server"
	if s.Role == RoleEntry {
		mode = "client"
	}
	fmt.Fprintf(&b, "mode: %s\n", mode)
	fmt.Fprintf(&b, "key-file: %s\n", keyFile(s.Name))
	fmt.Fprintf(&b, "carrier: %s\n", strings.Join(s.Transports, "+"))
	if len(s.Transports) > 1 {
		fmt.Fprintf(&b, "bond-mode: %s\n", s.BondMode)
	}
	if s.Reverse {
		b.WriteString("reverse: true\n")
	}
	// Per-leg endpoints: carrierPort+index keeps TCP legs distinct;
	// both ends compute the same map from the same spec.
	for i, t := range s.Transports {
		port := s.CarrierPort + i
		dials := (s.Role == RoleEntry) != s.Reverse
		leg := t
		if len(s.Transports) == 1 {
			if BareIPTransport(s.Kind, t) {
				if dials {
					fmt.Fprintf(&b, "peer: %s\n", s.PeerHost)
				}
			} else if dials {
				fmt.Fprintf(&b, "peer: %s:%d\n", s.PeerHost, port)
			} else {
				fmt.Fprintf(&b, "listen: \":%d\"\n", port)
			}
			continue
		}
		// Bond legs: -rev legs listen on entry / dial on exit.
		revLeg := strings.HasSuffix(t, "-rev")
		legDials := dials != revLeg
		base := strings.TrimSuffix(t, "-rev")
		if BareIPTransport(s.Kind, base) {
			if legDials {
				fmt.Fprintf(&b, "peer-%s: %s\n", leg, s.PeerHost)
			}
			continue
		}
		if legDials {
			fmt.Fprintf(&b, "peer-%s: %s:%d\n", leg, s.PeerHost, port)
		} else {
			fmt.Fprintf(&b, "listen-%s: \":%d\"\n", leg, port)
		}
	}
	if s.SNI != "" {
		fmt.Fprintf(&b, "sni: %s\n", s.SNI)
	}
	if s.WSPath != "" {
		fmt.Fprintf(&b, "path: %s\n", s.WSPath)
	}
	if s.FakeSNI != "" {
		fmt.Fprintf(&b, "fake-sni: %s\n", s.FakeSNI)
	}
	if s.UDPDNS {
		b.WriteString("udp-dns: true\n")
	}
	if s.ECH != "" && s.ECH != "off" {
		fmt.Fprintf(&b, "ech: %s\n", s.ECH)
	}
	if s.Lanes > 0 {
		fmt.Fprintf(&b, "lanes: %d\n", s.Lanes)
	}
	if s.MaxMbps > 0 {
		fmt.Fprintf(&b, "max-mbps: %d\n", s.MaxMbps)
	}
	fmt.Fprintf(&b, "metrics: 127.0.0.1:%d\n", s.MetricsPort)
	// Critical: never auto-pair / Scepter management from a peer.
	b.WriteString("pairing: false\n")
	b.WriteString("ports:\n")
	for _, f := range s.Forwards {
		suffix := ""
		if f.Both {
			suffix = "/both"
		} else if f.UDP {
			suffix = "/udp"
		}
		if s.Role == RoleEntry {
			fmt.Fprintf(&b, "  - %d:%d%s\n", f.Listen, f.Target, suffix)
		} else {
			// Exit: allowlist of target ports only.
			fmt.Fprintf(&b, "  - %d%s\n", f.Target, suffix)
		}
	}
	return b.String()
}

func tomlStr(s string) string { return strconv.Quote(s) }

func renderRakhsh(s *Spec, sec *Secret) string {
	var b strings.Builder
	fmt.Fprintf(&b, "role = %s\n", tomlStr(s.Role))
	fmt.Fprintf(&b, "token = %s\n", tomlStr(sec.Token))
	fmt.Fprintf(&b, "static_secret = %s\n", tomlStr(sec.StaticSecret))
	fmt.Fprintf(&b, "peer_public = %s\n", tomlStr(sec.PeerPublic))
	enc := "full"
	if s.EncryptionOff {
		enc = "none"
	}
	fmt.Fprintf(&b, "encryption = %s\n", tomlStr(enc))
	shabdiz := len(s.Transports) == 1 && strings.HasPrefix(s.Transports[0], "shabdiz-")
	if !shabdiz {
		fmt.Fprintf(&b, "resume = %v\n", s.Resume)
	}
	dial := "entry"
	if s.Reverse {
		dial = "exit"
	}
	fmt.Fprintf(&b, "dial = %s\n", tomlStr(dial))
	primary := s.Transports[0]
	fmt.Fprintf(&b, "carrier = %s\n", tomlStr(primary))
	if s.SNI != "" {
		fmt.Fprintf(&b, "sni = %s\n", tomlStr(s.SNI))
	}
	if primary == "ws" || primary == "wss" {
		path := s.WSPath
		if path == "" {
			path = "/live"
		}
		fmt.Fprintf(&b, "ws_path = %s\n", tomlStr(path))
		if sec.WSCredential != "" {
			fmt.Fprintf(&b, "ws_credential = %s\n", tomlStr(sec.WSCredential))
		}
		b.WriteString("decoy = true\n")
	}
	raw := RawTransport(s.Kind, primary)
	if raw && s.PeerHost != "" {
		fmt.Fprintf(&b, "peer_ip = %s\n", tomlStr(s.PeerHost))
	}
	listens := (s.Role == RoleExit) != s.Reverse
	if !raw {
		if listens {
			fmt.Fprintf(&b, "tunnel_listen = %s\n", tomlStr(fmt.Sprintf("0.0.0.0:%d", s.CarrierPort)))
		} else {
			fmt.Fprintf(&b, "tunnel_connect = %s\n", tomlStr(fmt.Sprintf("%s:%d", s.PeerHost, s.CarrierPort)))
		}
	}
	if !shabdiz {
		fmt.Fprintf(&b, "lanes = %d\n", s.Lanes)
	}
	fmt.Fprintf(&b, "control_socket = %s\n", tomlStr(controlSocket(s.Name)))
	if len(s.Transports) > 1 {
		// Top-level key: must precede [[link]] tables or TOML
		// assigns it to the last link (rakhsh check rejects).
		b.WriteString("link_policy = \"failover\"\n")
	}
	// Extra carriers as links (failover lanes on other carriers).
	for i, t := range s.Transports[1:] {
		b.WriteString("\n[[link]]\n")
		fmt.Fprintf(&b, "carrier = %s\n", tomlStr(t))
		if RawTransport(s.Kind, t) {
			fmt.Fprintf(&b, "addr = %s\n", tomlStr(s.PeerHost))
		} else if listens {
			fmt.Fprintf(&b, "addr = %s\n", tomlStr(fmt.Sprintf("0.0.0.0:%d", s.CarrierPort+1+i)))
		} else {
			fmt.Fprintf(&b, "addr = %s\n", tomlStr(fmt.Sprintf("%s:%d", s.PeerHost, s.CarrierPort+1+i)))
		}
		if (t == "ws" || t == "wss") && s.SNI != "" {
			fmt.Fprintf(&b, "sni = %s\n", tomlStr(s.SNI))
		}
	}
	for _, f := range s.Forwards {
		b.WriteString("\n[[forward]]\n")
		fmt.Fprintf(&b, "listen = %s\n", tomlStr(fmt.Sprintf("0.0.0.0:%d", f.Listen)))
		fmt.Fprintf(&b, "target = %s\n", tomlStr(fmt.Sprintf("127.0.0.1:%d", f.Target)))
		fmt.Fprintf(&b, "udp = %v\n", f.UDP || f.Both)
	}
	return b.String()
}
