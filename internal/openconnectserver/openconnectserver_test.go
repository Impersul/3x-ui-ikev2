package openconnectserver

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsDefaultsAndValidate(t *testing.T) {
	s := Settings{ServerAddress: "vpn.example.com"}.WithDefaults()
	if s.PoolCIDR != DefaultPoolCIDR || s.MaxSessionsPerUser != 2 || !s.DTLSEnabled() {
		t.Fatalf("defaults: %+v", s)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Settings{
		{},
		{ServerAddress: "bad host!"},
		{ServerAddress: "vpn.example.com", PoolCIDR: "10.9.0.0/8"},
		{ServerAddress: "vpn.example.com", PoolCIDR: "not-a-cidr"},
		{ServerAddress: "vpn.example.com", DNSServers: []string{"999.1.1.1"}},
		{ServerAddress: "vpn.example.com", TunnelMode: "split"},
		{ServerAddress: "vpn.example.com", TunnelMode: "split", SplitNetworks: []string{"10.0.0.0/33"}},
		{ServerAddress: "vpn.example.com", MaxSessionsPerUser: 99},
		{ServerAddress: "vpn.example.com", CertMode: "custom"},
		{ServerAddress: "vpn.example.com", CertMode: "custom", CertFile: "relative.pem", KeyFile: "/etc/key.pem"},
		{ServerAddress: "vpn.example.com", Banner: "line1\nline2"},
	}
	for i, b := range bad {
		if err := b.WithDefaults().Validate(); err == nil {
			t.Errorf("bad[%d] accepted: %+v", i, b)
		}
	}
	off := false
	split := Settings{
		ServerAddress: "vpn.example.com", TunnelMode: "split",
		SplitNetworks: []string{"192.168.1.0/24"}, DTLS: &off,
	}.WithDefaults()
	if err := split.Validate(); err != nil {
		t.Fatal(err)
	}
	if split.DTLSEnabled() {
		t.Fatal("dtls should be off")
	}
}

func TestSHA512CryptVectors(t *testing.T) {
	got := SHA512Crypt("Hello world!", "saltstring", 0)
	want := "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
	got = SHA512Crypt("password123", "abcdefgh12345678", 5000)
	want = "$6$abcdefgh12345678$WnCYDp0Pz8oRnueBmpwAchaEuvuvQ.QaZYEjG962lr23aR/pd2QhxqqMkXH2onQbVcO19JQ3bawJA0qiXDZ1t1"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestRenderPasswdFile(t *testing.T) {
	out, err := RenderPasswdFile([]Client{
		{Username: "user2", Password: "password-2", Email: "b@example.com"},
		{Username: "user1", Password: "password-1", Email: "a@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "password-") {
		t.Fatal("plaintext password leaked")
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "user1:*:$6$") {
		t.Fatalf("unexpected passwd file:\n%s", out)
	}
	if _, err := RenderPasswdFile([]Client{
		{Username: "user1", Password: "password-1", Email: "a@example.com"},
		{Username: "user1", Password: "password-2", Email: "b@example.com"},
	}); err == nil {
		t.Fatal("duplicate username accepted")
	}
}

func TestRenderServerConfig(t *testing.T) {
	files := FilesIn("/etc/ocserv")
	s := Settings{ServerAddress: "vpn.example.com"}.WithDefaults()
	conf, err := RenderServerConfig(s, DefaultPort, files, files.ServerCert, files.ServerKey, files.CACert)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`auth = "plain[passwd=/etc/ocserv/x-ui-ocpasswd]"`,
		"tcp-port = 8447", "udp-port = 8447", "route = default",
		"ipv4-network = 10.9.0.0", "ipv4-netmask = 255.255.255.0",
		"max-same-clients = 2", "use-occtl = true",
		"occtl-socket-file = /run/x-ui-occtl.socket",
		"socket-file = /run/x-ui-ocserv-socket", "pid-file = /run/x-ui-ocserv.pid",
		"cisco-client-compat = true",
		"dtls-legacy = true",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q:\n%s", want, conf)
		}
	}
	off := false
	split := Settings{
		ServerAddress: "203.0.113.10", TunnelMode: "split",
		SplitNetworks: []string{"192.168.1.0/24"}, DTLS: &off,
	}.WithDefaults()
	conf, err = RenderServerConfig(split, 443, files, "/etc/ssl/cert.pem", "/etc/ssl/key.pem", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"udp-port = 0", "route = 192.168.1.0/255.255.255.0", "server-cert = /etc/ssl/cert.pem"} {
		if !strings.Contains(conf, want) {
			t.Errorf("split config missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "route = default") || strings.Contains(conf, "ca-cert") {
		t.Errorf("split config leaked full-tunnel/ca lines:\n%s", conf)
	}
	if files.OcctlSocket == files.WorkerSocket {
		t.Fatal("occtl and worker IPC sockets must be distinct")
	}
	unit := RenderUnit("/usr/sbin/ocserv", files.Config)
	if !strings.Contains(unit, "ExecStart=/usr/sbin/ocserv -c /etc/ocserv/x-ui-ocserv.conf -f") {
		t.Fatalf("unit:\n%s", unit)
	}
}

func TestParseUsers(t *testing.T) {
	jsonOut := `[{"ID":"42","Username":"user1","State":"connected","Remote IP":"203.0.113.5","VPN IPv4":"10.9.0.2","Device":"vpns0","RX":1000,"TX":2000}]`
	sessions, ok := ParseUsersJSON(jsonOut)
	if !ok || len(sessions) != 1 || sessions[0].Username != "user1" ||
		sessions[0].BytesIn != 1000 || sessions[0].BytesOut != 2000 || !sessions[0].HasBytes {
		t.Fatalf("json parse: %+v ok=%v", sessions, ok)
	}
	text := "ID Username Groupname State Remote IP VPN IPv4 VPN IPv6 Device DTLS cipher CSTP cipher\n" +
		"42 user1 connected 203.0.113.5 10.9.0.2 vpns0\n" +
		"43 user2 staff connected 203.0.113.6 10.9.0.3 - vpns1\n"
	sessions = ParseUsersText(text)
	if len(sessions) != 2 || sessions[1].Username != "user2" || sessions[1].VirtualIP != "10.9.0.3" {
		t.Fatalf("text parse: %+v", sessions)
	}
	sess := Session{Username: "user1"}
	if !ParseUserDetail("Username: user1\nRX: 4096\nTX: 8192\n", &sess) ||
		sess.BytesIn != 4096 || sess.BytesOut != 8192 {
		t.Fatalf("detail parse: %+v", sess)
	}
}

// Real occtl 1.3 JSON carries raw and human twins whose normalized
// names collide: "RX" raw bytes vs "_RX" human, "Connected at"
// timestamp vs "_Connected at" duration. The parser must always pick
// the raw fields; alternating forms made every raw poll after a human
// poll look like a counter reset and re-counted the whole session
// (~100x traffic on a real server).
func TestParseUsersJSONRawFieldsWin(t *testing.T) {
	jsonOut := `[{"ID":64378,"Username":"user1","State":"connected","Device":"vpns0",` +
		`"Remote IP":"203.0.113.5","IPv4":"10.9.0.84","P-t-P IPv4":"10.9.0.1",` +
		`"RX":"25172097","TX":"18996791","_RX":"25.2 MB","_TX":"19.0 MB",` +
		`"Average RX":"354.5 kB/s","Average TX":"267.6 kB/s",` +
		`"Connected at":"2026-12-20 09:59","_Connected at":" 1m:11s",` +
		`"raw_connected_at":1797760760,"Session":"abc123"}]`
	for i := 0; i < 50; i++ {
		sessions, ok := ParseUsersJSON(jsonOut)
		if !ok || len(sessions) != 1 {
			t.Fatalf("parse %d: %+v ok=%v", i, sessions, ok)
		}
		s := sessions[0]
		if s.BytesIn != 25172097 || s.BytesOut != 18996791 {
			t.Fatalf("parse %d counters: %+v", i, s)
		}
		if s.ConnectedSince != "1797760760" || s.VirtualIP != "10.9.0.84" || s.ID != "64378" {
			t.Fatalf("parse %d identity: %+v", i, s)
		}
	}
	if got := parseBytes("25.2 MB"); got != 25200000 {
		t.Fatalf("decimal MB parse: %d", got)
	}
	if delta(25172097, 26424115) != 0 {
		t.Fatal("small counter decrease must not re-count the session")
	}
	if delta(1000, 25172097) != 1000 {
		t.Fatal("real counter reset should count the new value")
	}
}

func TestInstructions(t *testing.T) {
	s := Settings{ServerAddress: "vpn.example.com"}.WithDefaults()
	out, err := Instructions(s, DefaultPort, Client{Username: "user1", Password: "password-1", Email: "a@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"vpn.example.com:8447", "user1", "Cisco Secure Client", "openconnect vpn.example.com:8447 -u user1"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("instructions missing %q", want)
		}
	}
	if ServerEntry(s, 443) != "vpn.example.com" {
		t.Fatal("443 entry should omit port")
	}
}

type fakeRunner struct {
	calls []string
	users string
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch name {
	case "ocserv":
		return "ocserv 1.3.0\n", nil
	case "occtl":
		if strings.Contains(strings.Join(args, " "), "show users") {
			return f.users, nil
		}
		return "", nil
	case "systemctl":
		if len(args) > 0 && args[0] == "is-active" {
			return "active\n", nil
		}
		return "", nil
	default:
		return "", nil
	}
}

func TestManagerReconcileAndTraffic(t *testing.T) {
	dir := t.TempDir()
	fr := &fakeRunner{users: `[{"ID":"42","Username":"user1","Remote IP":"203.0.113.5","VPN IPv4":"10.9.0.2","RX":1000,"TX":2000}]`}
	mgr := &Manager{
		ServerDir: filepath.Join(dir, "ocserv"),
		DataDir:   filepath.Join(dir, "data"),
		UnitDir:   filepath.Join(dir, "units"),
		Run:       fr.run,
		LookPath:  func(name string) (string, error) { return "/usr/sbin/" + name, nil },
	}
	inst := &Instance{
		InboundID: 7, Tag: "in-8447", Port: DefaultPort,
		Settings: Settings{ServerAddress: "vpn.example.com"}.WithDefaults(),
		Clients:  []Client{{Username: "user1", Password: "password-1", Email: "a@example.com"}},
	}
	ctx := context.Background()
	if err := mgr.Reconcile(ctx, inst); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(filepath.Join(dir, "ocserv", "x-ui-ocserv.conf"))
	if err != nil || !strings.Contains(string(conf), "tcp-port = 8447") {
		t.Fatalf("config: %v\n%s", err, conf)
	}
	passwd, err := os.ReadFile(filepath.Join(dir, "ocserv", "x-ui-ocpasswd"))
	if err != nil || strings.Contains(string(passwd), "password-1") {
		t.Fatalf("passwd: %v\n%s", err, passwd)
	}
	if info, err := os.Stat(filepath.Join(dir, "ocserv", "x-ui-ocpasswd")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("passwd perms: %v %v", info, err)
	}
	// First collect only baselines; second reports the delta.
	if traffic, online, err := mgr.CollectTraffic(ctx); err != nil || len(traffic) != 0 || len(online) != 1 {
		t.Fatalf("baseline: %+v %v %v", traffic, online, err)
	}
	fr.users = `[{"ID":"42","Username":"user1","Remote IP":"203.0.113.5","VPN IPv4":"10.9.0.2","RX":3000,"TX":6000}]`
	traffic, _, err := mgr.CollectTraffic(ctx)
	if err != nil || len(traffic) != 1 || traffic[0].Up != 2000 || traffic[0].Down != 4000 {
		t.Fatalf("delta: %+v %v", traffic, err)
	}
	// Removing the desired instance stops the unit and deletes config.
	if err := mgr.Reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ocserv", "x-ui-ocserv.conf")); !os.IsNotExist(err) {
		t.Fatalf("config still present: %v", err)
	}
	joined := strings.Join(fr.calls, "\n")
	for _, want := range []string{"systemctl restart x-ui-ocserv", "systemctl stop x-ui-ocserv", "occtl -s /run/x-ui-occtl.socket --no-pager --json show users"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
}
