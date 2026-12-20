package dnstunnel

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

// BindKind classifies an auto-detected bind address for status
// display: a private IPv4 behind cloud NAT, or the primary
// (public) IPv4 of a host that has no private address.
type BindKind string

const (
	BindKindPrivate BindKind = "private"
	BindKindPrimary BindKind = "primary"
)

// BindResolution is the effective socket address for a DNS Tunnel
// inbound. Address is what the listener actually binds; Auto reports
// that it was derived from the host's primary IPv4 because the
// operator left Address empty (or 0.0.0.0) on port 53, and Kind
// says whether that address is private or the primary public one.
type BindResolution struct {
	Address string
	Auto    bool
	Kind    BindKind
	Warning string
}

// interfaceAddrs is the testable slice of net.Interface the bind
// detector needs.
type interfaceAddrs struct {
	Name  string
	Flags net.Flags
	IPs   []net.IP
}

// bindDetector finds the host's primary IPv4. The fields are
// injectable so tests never depend on the machine running them.
type bindDetector struct {
	routeSource func() (net.IP, error)
	interfaces  func() ([]interfaceAddrs, error)
}

func defaultBindDetector() bindDetector {
	return bindDetector{
		routeSource: defaultRouteSourceIPv4,
		interfaces:  systemInterfaceAddrs,
	}
}

// ResolveListenAddress maps the configured inbound Address to the
// address the DNS Tunnel listener should bind.
//
// Port 53 with an empty or 0.0.0.0 Address auto-binds the primary
// IPv4 instead of the wildcard: on a fresh Ubuntu cloud server the
// wildcard bind collides with the systemd-resolved stub on
// 127.0.0.53:53 ("address already in use"), while a specific
// interface address coexists with it. A private IPv4 is preferred
// (it still receives the public traffic the cloud NAT forwards to
// it); on a public-only host the primary public IPv4 is bound
// instead. An explicit Address is always respected unchanged, and
// other ports keep the wildcard. When no usable IPv4 can be found
// the wildcard is kept and Warning explains why, so the operator
// can set Address manually.
func ResolveListenAddress(listen string, port int) BindResolution {
	return defaultBindDetector().resolve(listen, port)
}

func (d bindDetector) resolve(listen string, port int) BindResolution {
	configured := strings.TrimSpace(listen)
	if port != DefaultPort || (configured != "" && configured != "0.0.0.0") {
		return BindResolution{Address: configured}
	}
	ip, kind, err := d.primaryIPv4()
	if err != nil {
		return BindResolution{
			Address: "0.0.0.0",
			Warning: fmt.Sprintf("could not auto-detect a usable IPv4 address (%v); binding 0.0.0.0:%d, which can conflict with a local DNS stub such as systemd-resolved — set the inbound Address to the server's primary IPv4 if the listener fails to start", err, port),
		}
	}
	return BindResolution{Address: ip.String(), Auto: true, Kind: kind}
}

// primaryIPv4 picks the auto-bind address. A private IPv4 always
// wins over a public one: on EC2-style NAT hosts the default-route
// source is the private address the cloud forwards public DNS
// traffic to, and even when the route source is public a private
// interface address is the safer bind. Only a host with no private
// IPv4 at all (public-only VPS) binds its primary public IPv4,
// which still avoids the wildcard's collision with the
// systemd-resolved stub. A route source on a container/VPN bridge
// is never trusted — public DNS traffic does not reach it — while
// a route source missing from the interface list is trusted: the
// kernel only reports assigned local addresses, and enumeration can
// race or fail where the route lookup succeeded.
func (d bindDetector) primaryIPv4() (net.IP, BindKind, error) {
	ifaces, ifaceErr := d.interfaces()
	var routeIP net.IP
	if d.routeSource != nil {
		if ip, err := d.routeSource(); err == nil && isUsableIPv4(ip) {
			if name, known := interfaceNameForIP(ifaces, ip); !known || !isVirtualInterface(name) {
				routeIP = ip.To4()
			}
		}
	}
	if routeIP != nil && isUsablePrivateIPv4(routeIP) {
		return routeIP, BindKindPrivate, nil
	}
	if ifaceErr == nil {
		if ip := pickInterfaceIPv4(ifaces, BindKindPrivate); ip != nil {
			return ip, BindKindPrivate, nil
		}
	}
	if routeIP != nil {
		return routeIP, BindKindPrimary, nil
	}
	if ifaceErr != nil {
		return nil, "", ifaceErr
	}
	if ip := pickInterfaceIPv4(ifaces, BindKindPrimary); ip != nil {
		return ip, BindKindPrimary, nil
	}
	return nil, "", errors.New("no usable IPv4 address on any non-virtual interface")
}

// defaultRouteSourceIPv4 asks the kernel which source address a
// packet to a public resolver would use. A connected UDP dial sends
// nothing; it only performs the route lookup.
func defaultRouteSourceIPv4() (net.IP, error) {
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil {
		return nil, errors.New("route lookup returned no local address")
	}
	return addr.IP, nil
}

func systemInterfaceAddrs() ([]interfaceAddrs, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]interfaceAddrs, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		entry := interfaceAddrs{Name: iface.Name, Flags: iface.Flags}
		for _, addr := range addrs {
			switch a := addr.(type) {
			case *net.IPNet:
				entry.IPs = append(entry.IPs, a.IP)
			case *net.IPAddr:
				entry.IPs = append(entry.IPs, a.IP)
			}
		}
		out = append(out, entry)
	}
	return out, nil
}

// isUsableIPv4 reports whether ip can serve as the DNS Tunnel
// bind address at all: a real IPv4 unicast address, not loopback,
// link-local, multicast, broadcast, or unspecified.
func isUsableIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] != 0 && !ip4.Equal(net.IPv4bcast) &&
		!ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() &&
		!ip4.IsLinkLocalMulticast() && !ip4.IsMulticast() && !ip4.IsUnspecified()
}

// isUsablePrivateIPv4 additionally requires RFC1918/CGNAT private.
func isUsablePrivateIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && ip4.IsPrivate() && isUsableIPv4(ip4)
}

// isUsablePublicIPv4 is a usable address that is not private: the
// primary address of a public-only host.
func isUsablePublicIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && !ip4.IsPrivate() && isUsableIPv4(ip4)
}

// isVirtualInterface names bridge/tunnel interfaces whose
// addresses do not receive the host's public DNS traffic.
func isVirtualInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{
		"docker", "br-", "veth", "virbr", "tun", "tap", "wg", "awg",
		"xui-awg", "zt", "tailscale", "cni", "flannel", "cali", "kube",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func interfaceNameForIP(ifaces []interfaceAddrs, ip net.IP) (string, bool) {
	for _, iface := range ifaces {
		for _, candidate := range iface.IPs {
			if candidate.Equal(ip) {
				return iface.Name, true
			}
		}
	}
	return "", false
}

// pickInterfaceIPv4 is the no-default-route fallback: the first
// IPv4 of the requested kind on an up, non-loopback, non-virtual
// interface, preferring physical-looking interface names so a stray
// secondary NIC does not win over the main one.
func pickInterfaceIPv4(ifaces []interfaceAddrs, kind BindKind) net.IP {
	type candidate struct {
		ip    net.IP
		score int
		name  string
	}
	var candidates []candidate
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualInterface(iface.Name) {
			continue
		}
		for _, ip := range iface.IPs {
			usable := isUsablePrivateIPv4(ip)
			if kind == BindKindPrimary {
				usable = isUsablePublicIPv4(ip)
			}
			if usable {
				candidates = append(candidates, candidate{
					ip: ip.To4(), score: interfaceNameScore(iface.Name), name: iface.Name,
				})
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score < candidates[j].score
		}
		return candidates[i].name < candidates[j].name
	})
	return candidates[0].ip
}

func interfaceNameScore(name string) int {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"eth", "ens", "enp", "eno", "enx", "em", "bond"} {
		if strings.HasPrefix(lower, prefix) {
			return 0
		}
	}
	if strings.HasPrefix(lower, "wlan") || strings.HasPrefix(lower, "wlp") {
		return 1
	}
	return 2
}
