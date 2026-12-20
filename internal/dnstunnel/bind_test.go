package dnstunnel

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func fakeDetector(route string, ifaces []interfaceAddrs) bindDetector {
	return bindDetector{
		routeSource: func() (net.IP, error) {
			if route == "" {
				return nil, errors.New("no route")
			}
			return net.ParseIP(route), nil
		},
		interfaces: func() ([]interfaceAddrs, error) { return ifaces, nil },
	}
}

func iface(name string, ips ...string) interfaceAddrs {
	entry := interfaceAddrs{Name: name, Flags: net.FlagUp | net.FlagBroadcast}
	for _, ip := range ips {
		entry.IPs = append(entry.IPs, net.ParseIP(ip))
	}
	return entry
}

// The proven fresh-EC2 case: empty Address on port 53 must bind the
// private IPv4 (default-route source), not 0.0.0.0, so it does not
// collide with the systemd-resolved stub on 127.0.0.53:53.
func TestResolveListenAddressAutoBindsPrivateIPv4(t *testing.T) {
	detector := fakeDetector("172.26.4.73", []interfaceAddrs{
		iface("lo", "127.0.0.1"),
		iface("ens5", "172.26.4.73"),
		iface("docker0", "172.17.0.1"),
	})
	for _, listen := range []string{"", "0.0.0.0", "  "} {
		got := detector.resolve(listen, DefaultPort)
		if got.Address != "172.26.4.73" || !got.Auto || got.Kind != BindKindPrivate || got.Warning != "" {
			t.Errorf("resolve(%q) = %+v, want auto private 172.26.4.73", listen, got)
		}
	}
}

func TestResolveListenAddressExplicitRespected(t *testing.T) {
	detector := fakeDetector("172.26.4.73", []interfaceAddrs{iface("ens5", "172.26.4.73")})
	for _, listen := range []string{"172.26.4.73", "203.0.113.10", "127.0.0.1", "::"} {
		got := detector.resolve(listen, DefaultPort)
		if got.Address != listen || got.Auto || got.Kind != "" || got.Warning != "" {
			t.Errorf("resolve(%q) = %+v, want unchanged explicit", listen, got)
		}
	}
	// Other ports keep the wildcard: auto-bind is a port-53 fix.
	if got := detector.resolve("", 5353); got.Address != "" || got.Auto || got.Kind != "" {
		t.Errorf("resolve empty non-53 = %+v, want wildcard", got)
	}
	if got := detector.resolve("0.0.0.0", 5353); got.Address != "0.0.0.0" || got.Auto || got.Kind != "" {
		t.Errorf("resolve 0.0.0.0 non-53 = %+v, want wildcard", got)
	}
}

func TestResolveListenAddressFallbacks(t *testing.T) {
	// Public route source (direct public IP): scan interfaces for a
	// private address instead, skipping docker bridges.
	detector := fakeDetector("203.0.113.10", []interfaceAddrs{
		iface("docker0", "172.17.0.1"),
		iface("eth0", "203.0.113.10", "10.0.0.5"),
	})
	if got := detector.resolve("", DefaultPort); got.Address != "10.0.0.5" || !got.Auto || got.Kind != BindKindPrivate {
		t.Errorf("public route fallback = %+v, want auto private 10.0.0.5 (private beats public)", got)
	}

	// Route source on a virtual bridge is not trusted.
	detector = fakeDetector("172.17.0.1", []interfaceAddrs{
		iface("docker0", "172.17.0.1"),
		iface("ens5", "172.26.4.73"),
	})
	if got := detector.resolve("", DefaultPort); got.Address != "172.26.4.73" || !got.Auto || got.Kind != BindKindPrivate {
		t.Errorf("virtual route fallback = %+v, want auto private 172.26.4.73", got)
	}

	// No route at all: physical interface wins over wlan/secondary.
	detector = fakeDetector("", []interfaceAddrs{
		iface("wlan0", "192.168.1.20"),
		iface("ens5", "172.26.4.73"),
		{Name: "eth1", Flags: 0, IPs: []net.IP{net.ParseIP("10.9.9.9")}}, // down
	})
	if got := detector.resolve("", DefaultPort); got.Address != "172.26.4.73" || !got.Auto || got.Kind != BindKindPrivate {
		t.Errorf("interface fallback = %+v, want auto private 172.26.4.73", got)
	}

	// Public-only host: no private IPv4 anywhere, so the primary
	// public IPv4 (default-route source) is bound instead of the
	// wildcard, still avoiding the systemd-resolved stub.
	detector = fakeDetector("203.0.113.10", []interfaceAddrs{
		iface("lo", "127.0.0.1"),
		iface("eth0", "203.0.113.10"),
		iface("docker0", "172.17.0.1"),
	})
	if got := detector.resolve("", DefaultPort); got.Address != "203.0.113.10" || !got.Auto || got.Kind != BindKindPrimary || got.Warning != "" {
		t.Errorf("public-only route = %+v, want auto primary 203.0.113.10", got)
	}

	// Public route source with no interface entry is trusted: the
	// kernel only reports assigned local addresses, and interface
	// enumeration can race or fail where the route lookup worked.
	detector = fakeDetector("203.0.113.10", []interfaceAddrs{iface("lo", "127.0.0.1")})
	if got := detector.resolve("", DefaultPort); got.Address != "203.0.113.10" || !got.Auto || got.Kind != BindKindPrimary {
		t.Errorf("public route without interface entry = %+v, want auto primary 203.0.113.10", got)
	}

	// A public route source on a virtual bridge is not trusted;
	// the physical interface's public address wins instead.
	detector = fakeDetector("198.51.100.1", []interfaceAddrs{
		iface("wg0", "198.51.100.1"),
		iface("eth0", "203.0.113.10"),
	})
	if got := detector.resolve("", DefaultPort); got.Address != "203.0.113.10" || !got.Auto || got.Kind != BindKindPrimary {
		t.Errorf("virtual public route fallback = %+v, want auto primary 203.0.113.10", got)
	}

	// No route at all on a public-only host: interface scan picks
	// the physical NIC, skipping virtual/down/link-local addresses.
	detector = fakeDetector("", []interfaceAddrs{
		iface("docker0", "198.51.100.1"),
		iface("wlan0", "192.0.2.20"),
		iface("eth0", "169.254.1.1", "203.0.113.10"),
		{Name: "ens5", Flags: 0, IPs: []net.IP{net.ParseIP("192.0.2.30")}}, // down
	})
	if got := detector.resolve("", DefaultPort); got.Address != "203.0.113.10" || !got.Auto || got.Kind != BindKindPrimary {
		t.Errorf("public interface fallback = %+v, want auto primary 203.0.113.10", got)
	}

	// No usable IPv4 anywhere (loopback/link-local/virtual/down
	// only): wildcard + clear warning, no crash.
	detector = fakeDetector("169.254.1.1", []interfaceAddrs{
		iface("lo", "127.0.0.1"),
		iface("eth0", "169.254.1.1"),
		iface("docker0", "172.17.0.1"),
		{Name: "ens5", Flags: 0, IPs: []net.IP{net.ParseIP("203.0.113.10")}}, // down
	})
	got := detector.resolve("", DefaultPort)
	if got.Address != "0.0.0.0" || got.Auto || got.Kind != "" || !strings.Contains(got.Warning, "usable IPv4") {
		t.Errorf("no-usable fallback = %+v, want 0.0.0.0 + warning", got)
	}
}

// Manager-level regression: an empty-Address port-53 instance
// resolves before fingerprint/status, so status shows the effective
// private bind. Port 53 itself is never bound in tests: the
// instance is unconfigured (no base zone), which stops before
// startListenerLocked but still records desired/status.
func TestManagerAutoBindStatus(t *testing.T) {
	detector := fakeDetector("172.26.4.73", []interfaceAddrs{iface("ens5", "172.26.4.73")})
	mgr := &Manager{DataDir: t.TempDir(), MasterSecret: testMaster, bindDetector: &detector}
	inst := &Instance{
		InboundID: 7, Tag: "in-test", Port: DefaultPort, Listen: "",
		Settings: Settings{}.WithDefaults(), // no base zone: not configured
	}
	if err := mgr.Reconcile(context.Background(), inst); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("reconcile err = %v, want ErrNotConfigured", err)
	}
	st := mgr.Status()
	if st.ListenAddress != "172.26.4.73:53" || !st.AutoBind || st.AutoBindKind != string(BindKindPrivate) || st.BindWarning != "" {
		t.Errorf("status = %+v, want auto-bound private 172.26.4.73:53", st)
	}
	if mgr.desired == nil || mgr.desired.effectiveListen() != "172.26.4.73" {
		t.Errorf("desired effective listen = %+v", mgr.desired)
	}
	// The caller's instance is not mutated; resolution is runtime state.
	if inst.EffectiveListen != "" || inst.AutoBind || inst.AutoBindKind != "" {
		t.Errorf("caller instance mutated: %+v", inst)
	}
}

// Public-only manager regression: status reports the primary
// public bind with kind "primary" so the panel label can say
// "auto primary IPv4" instead of claiming a private address.
func TestManagerAutoBindPrimaryStatus(t *testing.T) {
	detector := fakeDetector("203.0.113.10", []interfaceAddrs{
		iface("lo", "127.0.0.1"),
		iface("eth0", "203.0.113.10"),
	})
	mgr := &Manager{DataDir: t.TempDir(), MasterSecret: testMaster, bindDetector: &detector}
	inst := &Instance{
		InboundID: 7, Tag: "in-test", Port: DefaultPort, Listen: "0.0.0.0",
		Settings: Settings{}.WithDefaults(), // no base zone: not configured
	}
	if err := mgr.Reconcile(context.Background(), inst); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("reconcile err = %v, want ErrNotConfigured", err)
	}
	st := mgr.Status()
	if st.ListenAddress != "203.0.113.10:53" || !st.AutoBind || st.AutoBindKind != string(BindKindPrimary) || st.BindWarning != "" {
		t.Errorf("status = %+v, want auto-bound primary 203.0.113.10:53", st)
	}
	if mgr.desired == nil || mgr.desired.effectiveListen() != "203.0.113.10" || mgr.desired.AutoBindKind != BindKindPrimary {
		t.Errorf("desired effective listen = %+v", mgr.desired)
	}
	if inst.EffectiveListen != "" || inst.AutoBind || inst.AutoBindKind != "" {
		t.Errorf("caller instance mutated: %+v", inst)
	}
}
