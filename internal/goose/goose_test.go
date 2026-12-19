package goose

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestExitConfigAndAppsScript(t *testing.T) {
	spec := &Spec{Name: "goose-main", Role: RoleExit, PublicAddress: "203.0.113.10"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	if spec.ServerPort != DefaultServerPort {
		t.Fatalf("default port %d", spec.ServerPort)
	}
	raw, err := spec.ConfigJSON(testKey)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["tunnel_key"] != testKey || cfg["server_port"] != float64(DefaultServerPort) {
		t.Fatalf("bad server config %v", cfg)
	}
	script := spec.AppsScript()
	if !strings.Contains(script, "http://203.0.113.10:8446/tunnel") {
		t.Fatal("relay URL not filled")
	}
	if strings.Contains(script, testKey) {
		t.Fatal("apps script must not contain tunnel key")
	}
}

func TestEntryConfigDeployments(t *testing.T) {
	spec := &Spec{
		Name: "goose-main", Role: RoleEntry, ForwardListen: 2089, ForwardTarget: "127.0.0.1:2087",
		Deployments: []Deployment{
			{ID: "https://script.google.com/macros/s/AKfycbExampleDeploymentId123456/exec", Account: "acct-a"},
			{ID: "AKfycbSecondDeploymentId1234567"},
		},
	}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	if spec.Deployments[0].ID != "AKfycbExampleDeploymentId123456" {
		t.Fatalf("deployment URL not normalized: %s", spec.Deployments[0].ID)
	}
	raw, err := spec.ConfigJSON(testKey)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["socks_host"] != "127.0.0.1" || cfg["socks_port"] != float64(DefaultSocksPort) {
		t.Fatalf("socks must bind localhost: %v", cfg)
	}
	keys := cfg["script_keys"].([]any)
	if len(keys) != 2 {
		t.Fatalf("script_keys %v", keys)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []*Spec{
		{Name: "Bad Name", Role: RoleExit, PublicAddress: "203.0.113.10"},
		{Name: "x", Role: RoleExit},
		{Name: "x", Role: RoleEntry},
		{Name: "x", Role: RoleEntry, Deployments: []Deployment{{ID: "short"}}},
		{
			Name: "x", Role: RoleEntry, ForwardListen: 2089, ForwardTarget: "nope",
			Deployments: []Deployment{{ID: "AKfycbExampleDeploymentId123456"}},
		},
		{Name: "x", Role: "sideways"},
	}
	for i, spec := range cases {
		if err := spec.Validate(); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestPairingRoundTrip(t *testing.T) {
	exit := &Spec{Name: "goose-main", Role: RoleExit, PublicAddress: "203.0.113.10", ForwardTarget: "127.0.0.1:2087"}
	if err := exit.Validate(); err != nil {
		t.Fatal(err)
	}
	pairing, err := PairingFromSpec(exit, testKey)
	if err != nil {
		t.Fatal(err)
	}
	code, err := EncodePairing(pairing)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, "goose1-") {
		t.Fatal(code)
	}
	decoded, err := DecodePairing(code)
	if err != nil {
		t.Fatal(err)
	}
	spec, key := SpecFromPairing(decoded, "")
	if key != testKey || spec.Role != RoleEntry || spec.ForwardListen != 2089 ||
		spec.ForwardTarget != "127.0.0.1:2087" || spec.PublicAddress != "203.0.113.10" {
		t.Fatalf("bad imported spec %+v", spec)
	}
	if _, err := DecodePairing(code[:len(code)-2] + "AA"); err == nil {
		t.Fatal("tampered pairing accepted")
	}
}

// fakeSocks is a minimal SOCKS5 server that dials the real target,
// standing in for goose-client in the forwarder loopback test.
func fakeSocks(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				head := make([]byte, 3)
				if _, err := io.ReadFull(conn, head); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					b := make([]byte, 4)
					_, _ = io.ReadFull(conn, b)
					host = net.IP(b).String()
				case 0x03:
					lb := make([]byte, 1)
					_, _ = io.ReadFull(conn, lb)
					b := make([]byte, int(lb[0]))
					_, _ = io.ReadFull(conn, b)
					host = string(b)
				default:
					return
				}
				pb := make([]byte, 2)
				_, _ = io.ReadFull(conn, pb)
				port := int(pb[0])<<8 | int(pb[1])
				upstream, err := net.Dial("tcp", net.JoinHostPort(host, itoa(port)))
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer func() { _ = upstream.Close() }()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(upstream, conn) }()
				_, _ = io.Copy(conn, upstream)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func TestForwarderLoopback(t *testing.T) {
	// echo target = the "foreign inbound"
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { defer func() { _ = conn.Close() }(); _, _ = io.Copy(conn, conn) }(conn)
		}
	}()
	socksPort := fakeSocks(t)
	if ok, detail := SocksReachable(context.Background(), socksPort); !ok {
		t.Fatal(detail)
	}
	// free listen port
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	fwd := &Forwarder{}
	target := echo.Addr().String()
	if err := fwd.Start(listenPort, socksPort, target); err != nil {
		t.Fatal(err)
	}
	defer fwd.Stop()
	if fwd.State() != "listening" {
		t.Fatal(fwd.State())
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(listenPort)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("goose-ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("goose-ping"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "goose-ping" {
		t.Fatalf("echo mismatch %q", buf)
	}
}

func TestPCClientConfigFromEntryGolden(t *testing.T) {
	spec := &Spec{
		Name: "goose-main", Role: RoleEntry, CoalesceMs: 30, IdleSlots: 2,
		Deployments: []Deployment{
			{ID: "AKfycbExampleDeploymentId123456", Account: "acct-a"},
			{ID: "AKfycbSecondDeploymentId1234567"},
		},
	}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := spec.PCClientConfigJSON(testKey, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "debug_timing": false,
  "socks_host": "127.0.0.1",
  "socks_port": 1080,
  "google_host": "216.239.38.120",
  "sni": [
    "www.google.com",
    "mail.google.com",
    "accounts.google.com"
  ],
  "script_keys": [
    {
      "account": "acct-a",
      "id": "AKfycbExampleDeploymentId123456"
    },
    "AKfycbSecondDeploymentId1234567"
  ],
  "tunnel_key": "` + testKey + `",
  "coalesce_step_ms": 30,
  "idle_slots_per_bucket": 2
}
`
	if string(raw) != want {
		t.Fatalf("pc config mismatch:\n%s\nwant:\n%s", raw, want)
	}
}

func TestPCClientConfigFromExitNeedsDeployments(t *testing.T) {
	spec := &Spec{Name: "goose-main", Role: RoleExit, PublicAddress: "203.0.113.10"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := spec.PCClientConfigJSON(testKey, 1080, nil); err == nil {
		t.Fatal("exit export without deployments accepted")
	}
	raw, err := spec.PCClientConfigJSON(testKey, 11080, []Deployment{
		{ID: "https://script.google.com/macros/s/AKfycbExampleDeploymentId123456/exec", Account: "acct-a"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["socks_port"] != float64(11080) || cfg["tunnel_key"] != testKey {
		t.Fatalf("bad pc config %v", cfg)
	}
	if _, err := spec.PCClientConfigJSON(testKey, 70000, []Deployment{
		{ID: "AKfycbExampleDeploymentId123456"},
	}); err == nil {
		t.Fatal("invalid socks port accepted")
	}
	if PCConfigFilename != "client_config.json" {
		t.Fatal(PCConfigFilename)
	}
}

func TestRedactLogs(t *testing.T) {
	out := RedactLogs("key " + testKey + " deployment AKfycbExampleDeploymentId123456 ok")
	if strings.Contains(out, testKey) || strings.Contains(out, "AKfycb") {
		t.Fatal(out)
	}
}
