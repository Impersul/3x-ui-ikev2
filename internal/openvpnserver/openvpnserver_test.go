package openvpnserver

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestSettingsValidate(t *testing.T) {
	good := Settings{ServerAddress: "vpn.example.com"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	d := good.WithDefaults()
	if d.Transport != "tcp" || d.PoolCIDR != DefaultPoolCIDR || d.Cipher != "AES-256-GCM" ||
		d.AuthDigest != "SHA256" || d.MaxSessionsPerUser != 2 || d.Keepalive != "10 120" ||
		!d.DuplicateCNEnabled() {
		t.Errorf("defaults=%+v", d)
	}
	for name, s := range map[string]Settings{
		"noAddr":        {},
		"injectAddr":    {ServerAddress: "vpn.example.com\npush \"route 0.0.0.0 0.0.0.0\""},
		"badListen":     {ServerAddress: "vpn.example.com", ListenAddress: "not-an-ip"},
		"badTransport":  {ServerAddress: "vpn.example.com", Transport: "sctp"},
		"badPool":       {ServerAddress: "vpn.example.com", PoolCIDR: "10.8.0.0/8"},
		"badDNS":        {ServerAddress: "vpn.example.com", DNSServers: []string{"dns.example.com"}},
		"badCipher":     {ServerAddress: "vpn.example.com", Cipher: "AES-256-CFB"},
		"badDigest":     {ServerAddress: "vpn.example.com", AuthDigest: "SHA1"},
		"badSessions":   {ServerAddress: "vpn.example.com", MaxSessionsPerUser: 99},
		"badKeepalive":  {ServerAddress: "vpn.example.com", KeepalivePing: 120, KeepaliveTimeout: 10},
		"badKeepalive2": {ServerAddress: "vpn.example.com", Keepalive: "120 10"},
		"splitEmpty":    {ServerAddress: "vpn.example.com", TunnelMode: "split"},
		"splitBad":      {ServerAddress: "vpn.example.com", TunnelMode: "split", SplitNetworks: []string{"10.0.0.0/33"}},
		"badTunnel":     {ServerAddress: "vpn.example.com", TunnelMode: "half"},
	} {
		if err := s.Validate(); err == nil {
			t.Errorf("%s accepted: %+v", name, s)
		}
	}
	// A hostile keepalive string is normalized away, never rendered raw.
	inj := Settings{ServerAddress: "vpn.example.com", Keepalive: "10 120\nverb 9"}.WithDefaults()
	if inj.Keepalive != "10 120" || inj.KeepalivePing != 10 || inj.KeepaliveTimeout != 120 {
		t.Errorf("keepalive injection not normalized: %+v", inj)
	}
	one := Settings{ServerAddress: "vpn.example.com", MaxSessionsPerUser: 1}
	if one.DuplicateCNEnabled() {
		t.Error("duplicate-cn on with maxSessions=1")
	}
}

func TestRenderServerConfig(t *testing.T) {
	files := FilesIn("/etc/openvpn/server")
	conf, err := RenderServerConfig(Settings{ServerAddress: "vpn.example.com"}, 443, files)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"port 443", "proto tcp-server", "dev tun", "dh none", "topology subnet",
		"server 10.8.0.0 255.255.255.0",
		`push "redirect-gateway def1 bypass-dhcp"`,
		`push "dhcp-option DNS 1.1.1.1"`,
		"data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
		"auth SHA256", "verify-client-cert none", "username-as-common-name",
		"script-security 2",
		"auth-user-pass-verify /etc/openvpn/server/x-ui-openvpn-auth.py via-file",
		"duplicate-cn", "keepalive 10 120", "persist-key", "persist-tun",
		"status /etc/openvpn/server/x-ui-openvpn-status.log 5",
		"management 127.0.0.1 7505", "verb 3",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "explicit-exit-notify") || strings.Contains(conf, "\nlocal ") {
		t.Errorf("tcp config has udp/local lines:\n%s", conf)
	}

	udp, err := RenderServerConfig(Settings{
		ServerAddress: "vpn.example.com", Transport: "udp", ListenAddress: "192.0.2.10",
		TunnelMode: "split", SplitNetworks: []string{"192.168.10.0/24", "10.20.0.0/16"},
		Cipher: "AES-256-CBC", MaxSessionsPerUser: 1,
	}, 1194, files)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"port 1194", "proto udp", "local 192.0.2.10", "explicit-exit-notify 1",
		`push "route 192.168.10.0 255.255.255.0"`,
		`push "route 10.20.0.0 255.255.0.0"`,
		"data-ciphers-fallback AES-256-CBC",
	} {
		if !strings.Contains(udp, want) {
			t.Errorf("udp config missing %q:\n%s", want, udp)
		}
	}
	if strings.Contains(udp, "redirect-gateway") || strings.Contains(udp, "duplicate-cn") {
		t.Errorf("split/single-session config wrong:\n%s", udp)
	}
}

func TestUsersFileHashedAndAuthScript(t *testing.T) {
	users, err := RenderUsersFile([]Client{
		{Username: "user1", Password: "password1", Email: "user1"},
		{Username: "user2", Password: "password2", Email: "user2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(users, "password1") || strings.Contains(users, "password2") {
		t.Fatalf("plaintext password in users file:\n%s", users)
	}
	for _, line := range strings.Split(strings.TrimSpace(users), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 3 || len(parts[1]) != 32 || len(parts[2]) != 64 {
			t.Fatalf("bad users line %q", line)
		}
	}
	// Verify the hash algorithm round-trips for user1.
	for _, line := range strings.Split(users, "\n") {
		if strings.HasPrefix(line, "user1:") {
			parts := strings.Split(line, ":")
			if HashPassword(parts[1], "password1") != parts[2] {
				t.Error("hash does not verify")
			}
			if HashPassword(parts[1], "wrong-password") == parts[2] {
				t.Error("wrong password verifies")
			}
		}
	}
	script := AuthScript("/etc/openvpn/server/x-ui-openvpn-users.txt")
	for _, want := range []string{"hmac.compare_digest", "hashlib.sha256", "x-ui-openvpn-users.txt"} {
		if !strings.Contains(script, want) {
			t.Errorf("auth script missing %q", want)
		}
	}
	if _, err := RenderUsersFile([]Client{
		{Username: "user1", Password: "password1"}, {Username: "user1", Password: "password2"},
	}); err == nil {
		t.Error("duplicate username accepted")
	}
}

// TestAuthScriptRuns executes the generated script with python3 when present.
func TestAuthScriptRuns(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	usersPath := filepath.Join(dir, "users.txt")
	users, err := RenderUsersFile([]Client{{Username: "user1", Password: "password1", Email: "user1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(usersPath, []byte(users), 0o600); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(dir, "auth.py")
	if err := os.WriteFile(scriptPath, []byte(AuthScript(usersPath)), 0o700); err != nil {
		t.Fatal(err)
	}
	try := func(creds string) error {
		credPath := filepath.Join(dir, "creds.txt")
		if err := os.WriteFile(credPath, []byte(creds), 0o600); err != nil {
			t.Fatal(err)
		}
		return exec.Command(python, scriptPath, credPath).Run()
	}
	if err := try("user1\npassword1\n"); err != nil {
		t.Errorf("good credentials rejected: %v", err)
	}
	if err := try("user1\nwrong-password\n"); err == nil {
		t.Error("bad password accepted")
	}
	if err := try("mallory\npassword1\n"); err == nil {
		t.Error("unknown user accepted")
	}
}

func TestCertsTLSCryptAndProfile(t *testing.T) {
	dir := t.TempDir()
	paths := CertPaths{
		CACert: filepath.Join(dir, "ca.pem"), CAKey: filepath.Join(dir, "ca-key.pem"),
		ServerCert: filepath.Join(dir, "server.pem"), ServerKey: filepath.Join(dir, "server-key.pem"),
		TLSCrypt: filepath.Join(dir, "tls-crypt.key"),
	}
	caPEM, err := EnsureCerts(paths, "vpn.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	key, err := EnsureTLSCryptKey(paths.TLSCrypt)
	if err != nil {
		t.Fatal(err)
	}
	if !ValidTLSCryptKey(key) {
		t.Fatalf("generated tls-crypt key invalid:\n%s", key)
	}
	again, err := EnsureTLSCryptKey(paths.TLSCrypt)
	if err != nil || again != key {
		t.Error("tls-crypt key not stable across calls")
	}
	if info, _ := os.Stat(paths.TLSCrypt); info.Mode().Perm() != 0o600 {
		t.Errorf("tls-crypt mode=%v want 0600", info.Mode().Perm())
	}

	profile, err := Profile(Settings{ServerAddress: "vpn.example.com"}, 443,
		Client{Username: "user1", Password: "password1", Email: "user1"}, caPEM, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"client", "dev tun", "proto tcp-client", "remote vpn.example.com 443",
		"resolv-retry infinite", "nobind", "remote-cert-tls server",
		"auth-user-pass", "<ca>", "BEGIN CERTIFICATE", "</ca>",
		"<tls-crypt>", "BEGIN OpenVPN Static key V1", "</tls-crypt>",
		"<auth-user-pass>\nuser1\npassword1\n</auth-user-pass>",
	} {
		if !strings.Contains(string(profile), want) {
			t.Errorf("profile missing %q:\n%s", want, profile)
		}
	}
}

const sampleStatusV1 = `OpenVPN CLIENT LIST
Updated,2026-12-18 10:00:00
Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since
user1,192.0.2.5:51000,1000,2000,2026-12-18 09:59:00
user1,192.0.2.6:51001,300,400,2026-12-18 09:59:30
ROUTING TABLE
Virtual Address,Common Name,Real Address,Last Ref
10.8.0.2,user1,192.0.2.5:51000,2026-12-18 10:00:00
10.8.0.3,user1,192.0.2.6:51001,2026-12-18 10:00:00
GLOBAL STATS
Max bcast/mcast queue length,0
END
`

func TestParseStatus(t *testing.T) {
	sessions := ParseStatus(sampleStatusV1)
	if len(sessions) != 2 {
		t.Fatalf("sessions=%+v", sessions)
	}
	if sessions[0].Username != "user1" || sessions[0].BytesIn != 1000 ||
		sessions[0].BytesOut != 2000 || sessions[0].VirtualIP != "10.8.0.2" ||
		sessions[0].RealAddress != "192.0.2.5:51000" {
		t.Errorf("session0=%+v", sessions[0])
	}
	v2 := "TITLE,OpenVPN 2.6\nCLIENT_LIST,user1,192.0.2.5:51000,10.8.0.2,,1000,2000,2026-12-18 09:59:00,1,0\nEND\n"
	sessions = ParseStatus(v2)
	if len(sessions) != 1 || sessions[0].BytesIn != 1000 || sessions[0].VirtualIP != "10.8.0.2" {
		t.Errorf("v2 sessions=%+v", sessions)
	}
	if got := ParseStatus(""); len(got) != 0 {
		t.Errorf("empty status sessions=%v", got)
	}
}

type fakeRunner struct {
	calls   []string
	rules   map[string]bool
	units   map[string]bool // nil = all units exist
	noBin   bool
	version string
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) (string, error) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	switch {
	case name == "openvpn":
		if f.noBin {
			return "", errors.New(`exec: "openvpn": executable file not found in $PATH`)
		}
		if f.version != "" {
			return f.version, nil
		}
		return "OpenVPN 2.6.12 x86_64-pc-linux-gnu\n", nil
	case name == "systemctl" && len(args) == 2 && args[0] == "cat":
		if f.units != nil && !f.units[args[1]] {
			return "", errors.New("no such unit")
		}
		return "[Unit]\n", nil
	case name == "systemctl" && len(args) == 2 && args[0] == "is-active":
		return "active\n", nil
	case name == "iptables":
		if f.rules == nil {
			f.rules = map[string]bool{}
		}
		key := strings.Join(append([]string{args[1], args[3]}, args[4:]...), " ")
		switch args[2] {
		case "-C":
			if f.rules[key] {
				return "", nil
			}
			return "", errors.New("rule does not exist")
		case "-A":
			f.rules[key] = true
		case "-D":
			delete(f.rules, key)
		}
	}
	return "", nil
}

func (f *fakeRunner) count(substr string) int {
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, substr) {
			n++
		}
	}
	return n
}

// fakeMgmt records kill targets and answers like the management interface.
type fakeMgmt struct {
	kills []string
}

func (f *fakeMgmt) dial(_ context.Context, _ string) (net.Conn, error) {
	server, client := net.Pipe()
	go func() {
		defer server.Close()
		_, _ = server.Write([]byte(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\n"))
		buf := make([]byte, 256)
		n, err := server.Read(buf)
		if err != nil {
			return
		}
		f.kills = append(f.kills, strings.TrimSpace(string(buf[:n])))
		_, _ = server.Write([]byte("SUCCESS: common name killed\n"))
	}()
	return client, nil
}

func testInstance() *Instance {
	return &Instance{
		InboundID: 1, Tag: "in-443-tcp", Port: 443,
		Settings: Settings{ServerAddress: "vpn.example.com", MaxSessionsPerUser: 2},
		Clients: []Client{
			{Username: "user1", Password: "password1", Email: "user1"},
			{Username: "user2", Password: "password2", Email: "user2"},
		},
	}
}

func testManager(t *testing.T, f *fakeRunner, mgmt *fakeMgmt) *Manager {
	t.Helper()
	dir := t.TempDir()
	proc := filepath.Join(dir, "ip_forward")
	if err := os.WriteFile(proc, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Manager{
		ServerDir: filepath.Join(dir, "etc", "openvpn", "server"),
		DataDir:   filepath.Join(dir, "data"),
		Run:       f.run, ProcIPForward: proc, MgmtDial: mgmt.dial,
	}
}

func writeStatus(t *testing.T, m *Manager, content string) {
	t.Helper()
	path := m.files().Status
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func statusOf(entries ...string) string {
	var b strings.Builder
	b.WriteString("OpenVPN CLIENT LIST\nUpdated,2026-12-18 10:00:00\n")
	b.WriteString("Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n")
	for i, e := range entries {
		parts := strings.Split(e, ":")
		// user:in:out
		b.WriteString(parts[0] + ",192.0.2." + string(rune('5'+i)) + ":5100" + string(rune('0'+i)) +
			"," + parts[1] + "," + parts[2] + ",2026-12-18 09:59:0" + string(rune('0'+i)) + "\n")
	}
	b.WriteString("ROUTING TABLE\nGLOBAL STATS\nEND\n")
	return b.String()
}

func TestInstanceFromInbound(t *testing.T) {
	ib := &model.Inbound{
		Id: 7, Tag: "in-443-tcp", Protocol: model.OpenVPN, Enable: true, Port: 443,
		Settings: `{"serverAddress":"vpn.example.com","clients":[
			{"id":"user1","password":"password1","email":"user1","enable":true},
			{"id":"user2","password":"password2","email":"user2","enable":false},
			{"id":"bad user","password":"password3","email":"user3","enable":true}]}`,
	}
	inst, ok := InstanceFromInbound(ib)
	if !ok || len(inst.Clients) != 1 || inst.Clients[0].Email != "user1" ||
		inst.Settings.PoolCIDR != DefaultPoolCIDR || inst.Port != 443 {
		t.Fatalf("inst=%+v ok=%v", inst, ok)
	}
	ib.Protocol = model.VLESS
	if _, ok := InstanceFromInbound(ib); ok {
		t.Error("vless accepted")
	}
}

func TestReconcileAppliesOnceAndKills(t *testing.T) {
	f := &fakeRunner{}
	mgmt := &fakeMgmt{}
	m := testManager(t, f, mgmt)
	ctx := context.Background()
	// 3 sessions for user1 (cap 2) + 1 unknown user.
	writeStatus(t, m, statusOf("user1:100:200", "user1:0:0", "user1:0:0", "mallory:0:0"))
	if err := m.Reconcile(ctx, testInstance()); err != nil {
		t.Fatal(err)
	}
	if got := f.count("systemctl restart openvpn-server@x-ui-openvpn"); got != 1 {
		t.Errorf("restarts=%d want 1, calls=%v", got, f.calls)
	}
	// Excess session killed by real address, unknown user by username.
	joined := strings.Join(mgmt.kills, "|")
	if !strings.Contains(joined, "kill 192.0.2.7:51002") || !strings.Contains(joined, "kill mallory") {
		t.Errorf("kills=%v", mgmt.kills)
	}
	// Files landed with safe modes and no plaintext passwords.
	files := m.files()
	users, err := os.ReadFile(files.Users)
	if err != nil || strings.Contains(string(users), "password1") {
		t.Errorf("users file err=%v content=%s", err, users)
	}
	for path, want := range map[string]os.FileMode{
		files.Config: 0o600, files.Users: 0o600, files.AuthScript: 0o700,
		files.ServerKey: 0o600, files.TLSCrypt: 0o600,
	} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s mode=%v err=%v want %v", path, info.Mode().Perm(), err, want)
		}
	}
	// Same desired again: no restart.
	writeStatus(t, m, statusOf("user1:100:200"))
	if err := m.Reconcile(ctx, testInstance()); err != nil {
		t.Fatal(err)
	}
	if got := f.count("systemctl restart"); got != 1 {
		t.Errorf("re-applied unchanged config, restarts=%d", got)
	}
	// Client change re-applies.
	changed := testInstance()
	changed.Clients = changed.Clients[:1]
	if err := m.Reconcile(ctx, changed); err != nil {
		t.Fatal(err)
	}
	if got := f.count("systemctl restart"); got != 2 {
		t.Errorf("changed config not applied, restarts=%d", got)
	}
	// Nil removes once and stops the unit; second nil is a no-op.
	if err := m.Reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.count("systemctl stop openvpn-server@x-ui-openvpn"); got != 1 {
		t.Errorf("stops=%d want 1", got)
	}
	if _, err := os.Stat(files.Config); !os.IsNotExist(err) {
		t.Errorf("config still exists: %v", err)
	}
	calls := len(f.calls)
	if err := m.Reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != calls {
		t.Error("second nil reconcile did work")
	}
}

func TestCollectTrafficDeltas(t *testing.T) {
	f := &fakeRunner{}
	m := testManager(t, f, &fakeMgmt{})
	ctx := context.Background()
	writeStatus(t, m, statusOf("user1:100:200", "user2:50:60"))
	if err := m.Reconcile(ctx, testInstance()); err != nil {
		t.Fatal(err)
	}
	traffic, online, err := m.CollectTraffic(ctx)
	if err != nil || len(traffic) != 0 || len(online) != 2 {
		t.Fatalf("first collect traffic=%v online=%v err=%v", traffic, online, err)
	}
	writeStatus(t, m, statusOf("user1:350:700", "user2:50:60"))
	traffic, _, err = m.CollectTraffic(ctx)
	if err != nil || len(traffic) != 1 || traffic[0].Email != "user1" ||
		traffic[0].Up != 250 || traffic[0].Down != 500 {
		t.Fatalf("delta traffic=%v err=%v", traffic, err)
	}
	// Counter reset: new smaller value counts in full.
	writeStatus(t, m, statusOf("user1:40:30"))
	traffic, online, err = m.CollectTraffic(ctx)
	if err != nil || len(traffic) != 1 || traffic[0].Up != 40 || traffic[0].Down != 30 || len(online) != 1 {
		t.Fatalf("reset traffic=%v online=%v err=%v", traffic, online, err)
	}
}

func TestStatusAndNotInstalled(t *testing.T) {
	f := &fakeRunner{}
	m := testManager(t, f, &fakeMgmt{})
	st := m.Status(context.Background())
	if !st.Installed || st.Version != "2.6.12" || st.Unit != "openvpn-server@x-ui-openvpn" || !st.ServiceActive {
		t.Errorf("status=%+v", st)
	}
	f.noBin = true
	st = m.Status(context.Background())
	if st.Installed {
		t.Errorf("status installed without binary: %+v", st)
	}
	if err := m.Reconcile(context.Background(), testInstance()); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("reconcile without binary err=%v", err)
	}
	// Removing with no binary is tolerated by reconcile.
	m2 := testManager(t, f, &fakeMgmt{})
	if err := m2.Reconcile(context.Background(), nil); err != nil {
		t.Errorf("nil reconcile without binary: %v", err)
	}
}

func TestFallbackUnitMirrorsConfig(t *testing.T) {
	f := &fakeRunner{units: map[string]bool{"openvpn@x-ui-openvpn": true}}
	m := testManager(t, f, &fakeMgmt{})
	if err := m.Reconcile(context.Background(), testInstance()); err != nil {
		t.Fatal(err)
	}
	fallback := filepath.Join(filepath.Dir(m.ServerDir), "x-ui-openvpn.conf")
	if _, err := os.Stat(fallback); err != nil {
		t.Errorf("fallback config missing: %v", err)
	}
	if got := f.count("systemctl restart openvpn@x-ui-openvpn"); got != 1 {
		t.Errorf("fallback restarts=%d calls=%v", got, f.calls)
	}
	if err := m.Reconcile(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fallback); !os.IsNotExist(err) {
		t.Errorf("fallback config still exists: %v", err)
	}
}
