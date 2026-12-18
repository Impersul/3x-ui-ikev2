package openvpnserver

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

// ServerFiles are the absolute paths the generated server config points at,
// all inside the OpenVPN server directory (default /etc/openvpn/server).
type ServerFiles struct {
	Dir        string
	Config     string
	CACert     string
	ServerCert string
	ServerKey  string
	TLSCrypt   string
	Users      string
	AuthScript string
	Status     string
	IPPool     string
}

// FilesIn names every panel-managed file inside dir.
func FilesIn(dir string) ServerFiles {
	return ServerFiles{
		Dir:        dir,
		Config:     filepath.Join(dir, "x-ui-openvpn.conf"),
		CACert:     filepath.Join(dir, "x-ui-openvpn-ca.pem"),
		ServerCert: filepath.Join(dir, "x-ui-openvpn-server.pem"),
		ServerKey:  filepath.Join(dir, "x-ui-openvpn-server-key.pem"),
		TLSCrypt:   filepath.Join(dir, "x-ui-openvpn-tls-crypt.key"),
		Users:      filepath.Join(dir, "x-ui-openvpn-users.txt"),
		AuthScript: filepath.Join(dir, "x-ui-openvpn-auth.py"),
		Status:     filepath.Join(dir, "x-ui-openvpn-status.log"),
		IPPool:     filepath.Join(dir, "x-ui-openvpn-ipp.txt"),
	}
}

// dataCiphers lists the negotiated ciphers with the configured one first.
func dataCiphers(cipher string) string {
	ordered := []string{cipher}
	for _, c := range []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"} {
		if c != cipher {
			ordered = append(ordered, c)
		}
	}
	return strings.Join(ordered, ":")
}

// RenderServerConfig renders x-ui-openvpn.conf for the one OpenVPN inbound.
// The daemon deliberately keeps running as root (no user/group drop): the
// auth script and hashed users file are root-only 0600/0700, and dropping
// privileges would need group-readable credentials plus TUN re-open care.
// Revisit if a dedicated openvpn user/group is provisioned by the installer.
func RenderServerConfig(s Settings, port int, files ServerFiles) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("openvpn: invalid port %d", port)
	}
	s = s.WithDefaults()
	network, netmask, err := s.PoolNetwork()
	if err != nil {
		return "", err
	}
	proto := "tcp-server"
	if s.Transport == "udp" {
		proto = "udp"
	}
	ping, restart := s.KeepalivePair()

	var b strings.Builder
	b.WriteString("# Managed by 3x-ui — do not edit, regenerated from the OpenVPN inbound.\n")
	fmt.Fprintf(&b, "port %d\n", port)
	fmt.Fprintf(&b, "proto %s\n", proto)
	if s.ListenAddress != "" && s.ListenAddress != "0.0.0.0" {
		fmt.Fprintf(&b, "local %s\n", s.ListenAddress)
	}
	b.WriteString("dev tun\n")
	fmt.Fprintf(&b, "ca %s\n", files.CACert)
	fmt.Fprintf(&b, "cert %s\n", files.ServerCert)
	fmt.Fprintf(&b, "key %s\n", files.ServerKey)
	b.WriteString("dh none\n")
	b.WriteString("ecdh-curve prime256v1\n")
	b.WriteString("topology subnet\n")
	fmt.Fprintf(&b, "server %s %s\n", network, netmask)
	fmt.Fprintf(&b, "ifconfig-pool-persist %s\n", files.IPPool)
	if s.TunnelMode == "split" {
		for _, n := range s.SplitNetworks {
			prefix, _ := netip.ParsePrefix(n) // validated above
			masked := prefix.Masked()
			fmt.Fprintf(&b, "push \"route %s %s\"\n", masked.Addr(), netmaskOf(masked.Bits()))
		}
	} else {
		b.WriteString("push \"redirect-gateway def1 bypass-dhcp\"\n")
	}
	for _, dns := range s.DNSServers {
		fmt.Fprintf(&b, "push \"dhcp-option DNS %s\"\n", dns)
	}
	fmt.Fprintf(&b, "data-ciphers %s\n", dataCiphers(s.Cipher))
	fmt.Fprintf(&b, "data-ciphers-fallback %s\n", s.Cipher)
	fmt.Fprintf(&b, "auth %s\n", s.AuthDigest)
	fmt.Fprintf(&b, "tls-crypt %s\n", files.TLSCrypt)
	b.WriteString("verify-client-cert none\n")
	b.WriteString("username-as-common-name\n")
	b.WriteString("script-security 2\n")
	fmt.Fprintf(&b, "auth-user-pass-verify %s via-file\n", files.AuthScript)
	if s.DuplicateCNEnabled() {
		b.WriteString("duplicate-cn\n")
	}
	fmt.Fprintf(&b, "keepalive %d %d\n", ping, restart)
	b.WriteString("mssfix 1360\n")
	b.WriteString("persist-key\n")
	b.WriteString("persist-tun\n")
	if s.Transport == "udp" {
		b.WriteString("explicit-exit-notify 1\n")
	}
	fmt.Fprintf(&b, "status %s 5\n", files.Status)
	// Localhost only, no password: any local user can kill sessions or
	// read the client list through this port. Accepted for the MVP;
	// the alternative (management password file) is a follow-up.
	fmt.Fprintf(&b, "management 127.0.0.1 %d\n", ManagementPort)
	b.WriteString("reneg-sec 0\n")
	b.WriteString("mute-replay-warnings\n")
	b.WriteString("verb 3\n")
	return b.String(), nil
}

func netmaskOf(bits int) string {
	var octets [4]int
	for i := 0; i < 4; i++ {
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
