package openconnectserver

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

// ServerFiles are the absolute paths the generated ocserv config points
// at, all inside the ocserv config directory (default /etc/ocserv). The
// panel runs its own x-ui-ocserv systemd unit with this config, so a
// distro ocserv.conf / ocserv.service is left untouched.
type ServerFiles struct {
	Dir          string
	Config       string
	CACert       string
	ServerCert   string
	ServerKey    string
	Passwd       string
	OcctlSocket  string
	WorkerSocket string
	PIDFile      string
	UnitFile     string
}

// FilesIn names every panel-managed file inside dir.
func FilesIn(dir string) ServerFiles {
	return ServerFiles{
		Dir:          dir,
		Config:       filepath.Join(dir, "x-ui-ocserv.conf"),
		CACert:       filepath.Join(dir, "x-ui-ocserv-ca.pem"),
		ServerCert:   filepath.Join(dir, "x-ui-ocserv-server.pem"),
		ServerKey:    filepath.Join(dir, "x-ui-ocserv-server-key.pem"),
		Passwd:       filepath.Join(dir, "x-ui-ocpasswd"),
		OcctlSocket:  "/run/x-ui-occtl.socket",
		WorkerSocket: "/run/x-ui-ocserv-socket",
		PIDFile:      "/run/x-ui-ocserv.pid",
		UnitFile:     "/etc/systemd/system/x-ui-ocserv.service",
	}
}

// UnitName is the panel-owned systemd unit running ocserv.
const UnitName = "x-ui-ocserv"

// RenderServerConfig renders x-ui-ocserv.conf for the one openconnect
// inbound. certFile/keyFile/caFile are the resolved certificate paths
// (auto-generated copies or the operator's custom files).
func RenderServerConfig(s Settings, port int, files ServerFiles, certFile, keyFile, caFile string) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("openconnect: invalid port %d", port)
	}
	s = s.WithDefaults()
	network, netmask, err := s.PoolNetwork()
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("# Managed by 3x-ui — do not edit, regenerated from the OpenConnect inbound.\n")
	fmt.Fprintf(&b, "auth = \"plain[passwd=%s]\"\n", files.Passwd)
	fmt.Fprintf(&b, "tcp-port = %d\n", port)
	if s.DTLSEnabled() {
		fmt.Fprintf(&b, "udp-port = %d\n", port)
	} else {
		b.WriteString("udp-port = 0\n")
	}
	if s.ListenAddress != "" && s.ListenAddress != "0.0.0.0" {
		fmt.Fprintf(&b, "listen-host = %s\n", s.ListenAddress)
	}
	fmt.Fprintf(&b, "occtl-socket-file = %s\n", files.OcctlSocket)
	// Required worker-main IPC socket; distinct from occtl socket above.
	// ocserv appends .PID to this path.
	fmt.Fprintf(&b, "socket-file = %s\n", files.WorkerSocket)
	fmt.Fprintf(&b, "pid-file = %s\n", files.PIDFile)
	b.WriteString("use-occtl = true\n")
	b.WriteString("isolate-workers = true\n")
	fmt.Fprintf(&b, "server-cert = %s\n", certFile)
	fmt.Fprintf(&b, "server-key = %s\n", keyFile)
	if caFile != "" {
		fmt.Fprintf(&b, "ca-cert = %s\n", caFile)
	}
	// No client-certificate auth: AnyConnect username/password only.
	// ca-cert above is only for verifying client certificates; it does
	// not make AnyConnect trust the server certificate.
	b.WriteString("max-clients = 0\n")
	fmt.Fprintf(&b, "max-same-clients = %d\n", s.MaxSessionsPerUser)
	fmt.Fprintf(&b, "keepalive = %d\n", s.Keepalive)
	fmt.Fprintf(&b, "dpd = %d\n", s.DPD)
	b.WriteString("mobile-dpd = 1800\n")
	if s.MTU > 0 {
		fmt.Fprintf(&b, "mtu = %d\n", s.MTU)
	} else {
		b.WriteString("try-mtu-discovery = true\n")
	}
	b.WriteString("device = vpns\n")
	b.WriteString("predictable-ips = true\n")
	fmt.Fprintf(&b, "ipv4-network = %s\n", network)
	fmt.Fprintf(&b, "ipv4-netmask = %s\n", netmask)
	if s.TunnelMode == "split" {
		for _, n := range s.SplitNetworks {
			prefix, _ := netip.ParsePrefix(n) // validated above
			masked := prefix.Masked()
			fmt.Fprintf(&b, "route = %s/%s\n", masked.Addr(), netmaskOf(masked.Bits()))
		}
	} else {
		b.WriteString("route = default\n")
	}
	for _, dns := range s.DNSServers {
		fmt.Fprintf(&b, "dns = %s\n", dns)
	}
	b.WriteString("tunnel-all-dns = true\n")
	if _, err := netip.ParseAddr(s.ServerAddress); err != nil {
		fmt.Fprintf(&b, "default-domain = %s\n", s.ServerAddress)
	}
	if s.Banner != "" {
		fmt.Fprintf(&b, "banner = \"%s\"\n", s.Banner)
	}
	b.WriteString("cisco-client-compat = true\n")
	b.WriteString("dtls-legacy = true\n")
	b.WriteString("rekey-method = ssl\n")
	b.WriteString("cookie-timeout = 300\n")
	b.WriteString("auth-timeout = 240\n")
	b.WriteString("log-level = 2\n")
	return b.String(), nil
}

func netmaskOf(bits int) string {
	var octets [4]int
	for i := range 4 {
		remaining := bits - i*8
		switch {
		case remaining >= 8:
			octets[i] = 255
		case remaining <= 0:
			octets[i] = 0
		default:
			octets[i] = 256 - (1 << (8 - remaining))
		}
	}
	return fmt.Sprintf("%d.%d.%d.%d", octets[0], octets[1], octets[2], octets[3])
}

// RenderUnit renders the panel-owned systemd unit. ocservPath is the
// detected ocserv binary; configPath the generated config.
func RenderUnit(ocservPath, configPath string) string {
	return `# Managed by 3x-ui — do not edit, regenerated from the OpenConnect inbound.
[Unit]
Description=3x-ui OpenConnect server (ocserv)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + ocservPath + ` -c ` + configPath + ` -f
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_SYS_CHROOT
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=-/etc/ocserv -/run
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`
}
