package nipo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/goose"
)

func exitSpec() *Spec {
	return &Spec{
		Name: "nipo-main", Role: RoleExit, PeerHost: "203.0.113.10",
		Users: []User{{Name: "user1", Limit: "2GB"}, {Name: "user2"}},
	}
}

func TestDefaultsSafe(t *testing.T) {
	s := exitSpec()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if !s.Aes() || !s.Tls() || s.TunnelEnable || !s.Reuse() {
		t.Fatalf("unsafe defaults: aes=%t tls=%t tunnel=%t reuse=%t",
			s.Aes(), s.Tls(), s.TunnelEnable, s.Reuse())
	}
	if s.ServerPort != 8448 || s.SocksPort != 10809 ||
		s.ForwardListen != 2099 || s.ForwardTarget != "127.0.0.1:2095" {
		t.Fatalf("default ports wrong: %+v", s)
	}
	if s.Protocol != "mixed" || s.Traffic != "both" || len(s.FakeUrls) == 0 {
		t.Fatalf("default protocol/traffic/fakeUrls wrong: %+v", s)
	}
	// Direct tunnel forces connectionReuse off (upstream rule).
	s.TunnelEnable = true
	s.Defaults()
	if s.Reuse() {
		t.Fatal("tunnel mode must disable connectionReuse")
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []func(*Spec){
		func(s *Spec) { s.Name = "Bad Name" },
		func(s *Spec) { s.PeerHost = "" },
		func(s *Spec) { s.PeerHost = "https://example.com" },
		func(s *Spec) { s.PeerHost = "2001:db8::1" },
		func(s *Spec) { s.Protocol = "http"; s.Traffic = "udp" },
		func(s *Spec) { off := false; s.AesEnable = &off; s.TlsEnable = &off },
		func(s *Spec) { s.FakeUrls = []string{"not a host"} },
		func(s *Spec) { s.Methods = []string{"BREW"} },
		func(s *Spec) { s.Users = []User{{Name: "user1", Limit: "2"}} },
		func(s *Spec) { s.Users = []User{{Name: "user1"}, {Name: "user1"}} },
		func(s *Spec) { off := false; s.Users = []User{{Name: "user1", Enabled: &off}} },
		func(s *Spec) { s.TlsCertFile = "/etc/nipo/x.crt" },
	}
	for i, mutate := range cases {
		s := exitSpec()
		mutate(s)
		if err := s.Validate(); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
	entry := &Spec{
		Name: "nipo-main", Role: RoleEntry, PeerHost: "example.com",
		ForwardListen: 10809, SocksPort: 10809,
	}
	if err := entry.Validate(); err == nil {
		t.Fatal("forwardListen == socksPort must fail")
	}
}

func TestRenderExitConfig(t *testing.T) {
	s := exitSpec()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	sec := &Secret{}
	if err := sec.EnsureTokens(s); err != nil {
		t.Fatal(err)
	}
	if len(sec.UserTokens) != 2 {
		t.Fatalf("want 2 user tokens, got %d", len(sec.UserTokens))
	}
	cfg, err := RenderConfig(s, sec, RenderOptions{
		LogFile:   "/etc/nipo/profiles/nipo-main.log",
		UsageFile: "/etc/nipo/profiles/nipo-main-usage.yaml",
		CertFile:  "/etc/nipo/profiles/nipo-main.crt",
		KeyFile:   "/etc/nipo/profiles/nipo-main.key",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"aesEnable: true", "tunnelEnable: false", "tlsEnable: true",
		`traffic: "both"`, `listenIp: "0.0.0.0"`, "listenPort: 8448",
		`name: "user1"`, `limit: "2GB"`, `name: "user2"`,
		sec.UserTokens["user1"], "resetDay: 1",
		`protocol: "mixed"`, `"google.com"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config missing %q:\n%s", want, cfg)
		}
	}
	// Agent block on the server must not carry a real user token.
	if strings.Count(cfg, sec.UserTokens["user1"]) != 1 {
		t.Fatal("user1 token must appear once (users list only)")
	}
}

func TestPairingRoundtripAndTamper(t *testing.T) {
	s := exitSpec()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	sec := &Secret{}
	if err := sec.EnsureTokens(s); err != nil {
		t.Fatal(err)
	}
	code, err := EncodePairing(s, sec, "user2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, "xuinipo1-") {
		t.Fatalf("bad prefix: %s", code[:12])
	}
	entry, entrySec, err := DecodePairing(code, "nipo-entry")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Role != RoleEntry || entry.Name != "nipo-entry" ||
		entry.PeerHost != "203.0.113.10" || entry.ServerPort != 8448 ||
		entry.ForwardListen != 2099 || len(entry.Users) != 0 {
		t.Fatalf("bad entry spec: %+v", entry)
	}
	if entrySec.Token != sec.UserTokens["user2"] {
		t.Fatal("pairing must carry the chosen user token")
	}
	if !entry.Aes() || !entry.Tls() || entry.TunnelEnable {
		t.Fatal("pairing must carry safe mode settings")
	}
	tampered := code[:len(code)-2] + "AA"
	if _, _, err := DecodePairing(tampered, ""); err == nil {
		t.Fatal("tampered pairing must fail")
	}
	if _, err := EncodePairing(entry, entrySec, ""); err == nil {
		t.Fatal("pairing from entry must fail")
	}
}

func TestShareURLFormatAndImport(t *testing.T) {
	s := exitSpec()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	sec := &Secret{}
	if err := sec.EnsureTokens(s); err != nil {
		t.Fatal(err)
	}
	export, err := ExportAgent(s, sec, "user1", "203.0.113.10", 8080)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(export.ShareURL, "nipovpn://") {
		t.Fatal("share url prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(
		strings.TrimPrefix(export.ShareURL, "nipovpn://"))
	if err != nil {
		t.Fatal(err)
	}
	var link struct {
		Name   string         `json:"name"`
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal(raw, &link); err != nil {
		t.Fatal(err)
	}
	if link.Config["token"] != sec.UserTokens["user1"] ||
		link.Config["serverIp"] != "203.0.113.10" ||
		link.Config["serverPort"] != "8448" ||
		link.Config["aesEnable"] != true ||
		link.Config["tlsEnable"] != true ||
		link.Config["tunnelEnable"] != false ||
		link.Config["traffic"] != "both" {
		t.Fatalf("share config shape wrong: %v", link.Config)
	}
	if !strings.Contains(link.Config["fakeUrls"].(string), "\n") {
		t.Fatal("fakeUrls must be newline-joined")
	}
	// PC config is an agent config, no server users, secret warning.
	if strings.Contains(export.Config, "users:") ||
		!strings.Contains(export.Config, `serverIp: "203.0.113.10"`) ||
		!strings.Contains(export.Config, "Delete this file") ||
		!strings.Contains(export.Config, sec.UserTokens["user1"]) {
		t.Fatalf("export config wrong:\n%s", export.Config)
	}
	// Importing the Android link yields a usable entry profile.
	entry, entrySec, err := DecodePairing(export.ShareURL, "nipo-phone")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Role != RoleEntry || entry.PeerHost != "203.0.113.10" ||
		entrySec.Token != sec.UserTokens["user1"] {
		t.Fatalf("share import wrong: %+v", entry)
	}
}

func TestResolveIPv4(t *testing.T) {
	ip, err := ResolveIPv4(context.Background(), "203.0.113.10")
	if err != nil || ip != "203.0.113.10" {
		t.Fatalf("ipv4 passthrough: %s %v", ip, err)
	}
	if _, err := ResolveIPv4(context.Background(), "2001:db8::1"); err == nil {
		t.Fatal("ipv6 must fail with clear error")
	}
	old := lookupIPv4
	lookupIPv4 = func(context.Context, string) ([]net.IP, error) { return nil, nil }
	defer func() { lookupIPv4 = old }()
	if _, err := ResolveIPv4(context.Background(), "example.com"); err == nil ||
		!strings.Contains(err.Error(), "IPv4") {
		t.Fatalf("unresolvable host must name IPv4 fix, got %v", err)
	}
}

type fakeRunner struct{ calls []string }

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		return "active\n", nil
	}
	if name == "systemctl" && len(args) > 0 && args[0] == "show" {
		return "MemoryCurrent=10485760\n", nil
	}
	return "", nil
}

func TestManagerApplyWritesConfigUnitCert(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "nipovpn")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	m := &Manager{
		ConfigDir: filepath.Join(dir, "profiles"),
		UnitDir:   filepath.Join(dir, "units"),
		Runner:    runner, BinaryOverride: bin,
	}
	s := exitSpec()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	sec := &Secret{}
	if err := sec.EnsureTokens(s); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(context.Background(), s, sec, true); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(m.ConfigDir, "nipo-main.yaml")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %o, want 600", info.Mode().Perm())
	}
	for _, suffix := range []string{".crt", ".key", ".log"} {
		if _, err := os.Stat(filepath.Join(m.ConfigDir, "nipo-main"+suffix)); err != nil {
			t.Fatalf("missing %s: %v", suffix, err)
		}
	}
	unit, err := os.ReadFile(filepath.Join(m.UnitDir, "x-ui-nipo-nipo-main.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=" + bin + " server " + cfgPath,
		"MemoryMax=512M", "LogRateLimitBurst=200",
		"ReadWritePaths=" + m.ConfigDir,
	} {
		if !strings.Contains(string(unit), want) {
			t.Fatalf("unit missing %q:\n%s", want, unit)
		}
	}
	joined := strings.Join(runner.calls, "\n")
	if !strings.Contains(joined, "systemctl daemon-reload") ||
		!strings.Contains(joined, "systemctl restart x-ui-nipo-nipo-main.service") {
		t.Fatalf("systemctl calls wrong:\n%s", joined)
	}
	// Second apply reuses the generated cert.
	certBefore, _ := os.ReadFile(filepath.Join(m.ConfigDir, "nipo-main.crt"))
	if err := m.Apply(context.Background(), s, sec, false); err != nil {
		t.Fatal(err)
	}
	certAfter, _ := os.ReadFile(filepath.Join(m.ConfigDir, "nipo-main.crt"))
	if string(certBefore) != string(certAfter) {
		t.Fatal("cert must be reused across applies")
	}
	if err := m.Remove(context.Background(), "nipo-main"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatal("config must be removed")
	}
}

func TestListenPorts(t *testing.T) {
	exit := exitSpec()
	exit.Validate()
	ports := exit.ListenPorts()
	if len(ports) != 1 || ports[0][1] != "8448" {
		t.Fatalf("exit listens: %v", ports)
	}
	entry := &Spec{Name: "nipo-main", Role: RoleEntry, PeerHost: "203.0.113.10"}
	entry.Validate()
	ports = entry.ListenPorts()
	if len(ports) != 2 || ports[0][1] != "10809" || ports[1][1] != "2099" {
		t.Fatalf("entry listens: %v", ports)
	}
	entry.ForwardListen = -1
	if ports = entry.ListenPorts(); len(ports) != 1 {
		t.Fatalf("forward off listens: %v", ports)
	}
}

func TestRedactLogs(t *testing.T) {
	out := RedactLogs("token abcdef0123456789abcdef0123456789abcdef01 end")
	if strings.Contains(out, "abcdef0123") || !strings.Contains(out, "[redacted]") {
		t.Fatalf("redaction failed: %s", out)
	}
}

// TestEntryForwardLoopback proves the entry fixed-forward path
// (listen -> agent SOCKS5 -> target) with a fake SOCKS5 agent and
// an echo target, the same wiring the service syncs per profile.
func TestEntryForwardLoopback(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	socks, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	go func() {
		for {
			c, err := socks.Accept()
			if err != nil {
				return
			}
			go serveFakeSocks(c)
		}
	}()
	socksPort := socks.Addr().(*net.TCPAddr).Port
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	forwardPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	fwd := &goose.Forwarder{}
	if err := fwd.Start(forwardPort, socksPort, echo.Addr().String()); err != nil {
		t.Fatal(err)
	}
	defer fwd.Stop()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(forwardPort), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("nipo-loopback")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("nipo-loopback"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "nipo-loopback" {
		t.Fatalf("echo mismatch: %q", buf)
	}
}

func serveFakeSocks(c net.Conn) {
	defer c.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, int(head[1]))); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	port := int(pb[0])<<8 | int(pb[1])
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}
