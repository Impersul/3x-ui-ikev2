package dnstunnel

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/getlantern/soar"
)

var testMaster = []byte("0123456789abcdef0123456789abcdef")

func TestSettingsValidation(t *testing.T) {
	good := Settings{BaseZone: "soar.example.com"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	d := good.WithDefaults()
	if d.NameserverHost != "ns.soar.example.com" || len(d.Resolvers) != 2 ||
		len(d.AllowPorts) != 2 || d.MaxSessions != 1024 || d.CottenMaxSessions != 64 ||
		d.MasterdnsMaxSessions != 64 || d.MaxStreams != 128 ||
		d.SoarCountry != "IR" || d.SoarPreset != "stability" ||
		!d.Engines.Enabled(EngineSoar) || !d.Engines.Enabled(EngineCotten) ||
		!d.Engines.Enabled(EngineMasterDNS) {
		t.Errorf("defaults wrong: %+v", d)
	}
	// Legacy stored defaults (64/64) heal to raised limits; explicit
	// non-default values are operator choice and survive.
	legacy := Settings{BaseZone: "soar.example.com", MaxSessions: 64, MaxStreams: 64}.WithDefaults()
	if legacy.MaxSessions != 1024 || legacy.MaxStreams != 128 {
		t.Errorf("legacy limits not healed: %+v", legacy)
	}
	explicit := Settings{BaseZone: "soar.example.com", MaxSessions: 32, MaxStreams: 16}.WithDefaults()
	if explicit.MaxSessions != 32 || explicit.MaxStreams != 16 {
		t.Errorf("explicit limits overridden: %+v", explicit)
	}
	// Soar country/preset normalize trim+case to canonical forms.
	for _, tc := range []struct{ country, preset, wantCountry, wantPreset string }{
		{"", "", "IR", "stability"},
		{"  ", "  ", "IR", "stability"},
		{" ir ", " Stability ", "IR", "stability"},
		{"global", "BALANCED", "GLOBAL", "balanced"},
		{"GLOBAL", "Performance", "GLOBAL", "performance"},
	} {
		s := Settings{BaseZone: "soar.example.com", SoarCountry: tc.country, SoarPreset: tc.preset}
		if err := s.Validate(); err != nil {
			t.Errorf("country %q preset %q should validate: %v", tc.country, tc.preset, err)
		}
		if got := s.WithDefaults(); got.SoarCountry != tc.wantCountry || got.SoarPreset != tc.wantPreset {
			t.Errorf("normalize %q/%q = %q/%q, want %q/%q",
				tc.country, tc.preset, got.SoarCountry, got.SoarPreset, tc.wantCountry, tc.wantPreset)
		}
	}
	// Unconfigured (no base zone) is saveable but not servable.
	if err := (Settings{}).Validate(); err != nil {
		t.Errorf("empty settings should validate: %v", err)
	}
	if (Settings{}).Configured() {
		t.Error("empty settings must not be Configured")
	}
	bad := []Settings{
		{BaseZone: "not a zone"},
		{BaseZone: "example"},                                // no dot: not delegable
		{BaseZone: strings.Repeat("a", 30) + ".example.com"}, // too long
		{BaseZone: "soar.example.com", NameserverHost: "-bad-.example.com"},
		{BaseZone: "soar.example.com", Resolvers: []string{"dns.example.com"}},
		{BaseZone: "soar.example.com", AllowPorts: []int{0}},
		{BaseZone: "soar.example.com", AllowPorts: []int{70000}},
		{BaseZone: "soar.example.com", MaxSessions: 40000},
		{BaseZone: "soar.example.com", CottenMaxSessions: 70000},
		{BaseZone: "soar.example.com", MasterdnsMaxSessions: 256},
		{BaseZone: "soar.example.com", MaxStreams: 257},
		{BaseZone: "soar.example.com", SoarCountry: "US"},
		{BaseZone: "soar.example.com", SoarCountry: "iran"},
		{BaseZone: "soar.example.com", SoarPreset: "fast"},
		{BaseZone: "soar.example.com", SoarPreset: "stable"},
	}
	for i, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("bad[%d] %+v accepted", i, s)
		}
	}
	// Explicit engine off survives defaults; absent means on.
	off := false
	e := Engines{Cotten: &off}.WithDefaults()
	if e.Enabled(EngineCotten) || !e.Enabled(EngineSoar) {
		t.Errorf("engine defaults wrong: %+v", e)
	}
}

func TestIdentityDeterminismAndRotate(t *testing.T) {
	a := DeriveIdentity(testMaster, 7, "user1", 0, "soar.example.com")
	b := DeriveIdentity(testMaster, 7, "user1", 0, "soar.example.com")
	if a.Label != b.Label || a.Zone != b.Zone || a.CottenKey != b.CottenKey ||
		a.MasterDNSKey != b.MasterDNSKey || !a.PublicKey.Equal(b.PublicKey) {
		t.Fatal("identity not deterministic")
	}
	if len(a.Label) != 26 || a.Zone != a.Label+".soar.example.com" {
		t.Errorf("label/zone wrong: %q %q", a.Label, a.Zone)
	}
	if a.EngineZone(EngineCotten) != "cot."+a.Zone ||
		a.EngineZone(EngineMasterDNS) != "mdns-1."+a.Zone ||
		a.EngineZone(EngineSoar) != a.Zone {
		t.Error("engine zones wrong")
	}
	if len(a.CottenKey) != 64 || len(a.MasterDNSKey) != 64 || a.CottenKey == a.MasterDNSKey {
		t.Error("engine keys wrong shape or not distinct")
	}
	r := DeriveIdentity(testMaster, 7, "user1", 1, "soar.example.com")
	if r.Label == a.Label || r.CottenKey == a.CottenKey || r.MasterDNSKey == a.MasterDNSKey ||
		r.PublicKey.Equal(a.PublicKey) {
		t.Error("rotate must change label and every engine key")
	}
	other := DeriveIdentity(testMaster, 8, "user1", 0, "soar.example.com")
	if other.Label == a.Label {
		t.Error("inbound ID must affect identity")
	}
}

func decodeProfile(t *testing.T, link, scheme string) map[string]any {
	t.Helper()
	rest, ok := strings.CutPrefix(link, scheme+"://")
	if !ok {
		t.Fatalf("link %q lacks %s:// scheme", link, scheme)
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["schema"] != "whitedns.profile" || body["version"] != float64(1) {
		t.Errorf("schema/version wrong: %v", body)
	}
	return body["profile"].(map[string]any)
}

func TestProfileGoldens(t *testing.T) {
	settings := Settings{BaseZone: "soar.example.com"}.WithDefaults()
	id := DeriveIdentity(testMaster, 7, "user1", 0, settings.BaseZone)

	link, err := ProfileLink(settings, EngineSoar, "user1", id)
	if err != nil {
		t.Fatal(err)
	}
	p := decodeProfile(t, link, "soar")
	server := p["server"].(map[string]any)
	if server["domain"] != id.Zone || server["public_key"] == "" || p["soarSettings"] == nil {
		t.Errorf("soar profile wrong: %v", p)
	}

	link, err = ProfileLink(settings, EngineCotten, "user1", id)
	if err != nil {
		t.Fatal(err)
	}
	p = decodeProfile(t, link, "cottendns")
	server = p["server"].(map[string]any)
	if p["engine"] != "cottendns" || server["domain"] != "cot."+id.Zone ||
		server["encryption_key"] != id.CottenKey || server["encryption_method"] != float64(5) {
		t.Errorf("cotten profile wrong: %v", p)
	}

	link, err = ProfileLink(settings, EngineMasterDNS, "user1", id)
	if err != nil {
		t.Fatal(err)
	}
	p = decodeProfile(t, link, "masterdns")
	server = p["server"].(map[string]any)
	if p["engine"] != "masterdns" || server["domain"] != "mdns-1."+id.Zone ||
		server["encryption_key"] != id.MasterDNSKey || server["encryption_method"] != float64(5) {
		t.Errorf("masterdns profile wrong: %v", p)
	}

	if _, err := ProfileLink(settings, "bogus", "user1", id); err == nil {
		t.Error("unknown engine accepted")
	}
}

// TestSoarProfilePresets pins the exact soarSettings block each
// country/preset combination exports. Numbers decode as float64.
func TestSoarProfilePresets(t *testing.T) {
	want := func(country string, maxQName, maxAnswer, maxInflight, maxPathWindow float64) map[string]any {
		return map[string]any{
			"country":              country,
			"transport":            "auto",
			"discovery":            true,
			"discoveryWant":        float64(1),
			"discoveryConcurrency": float64(1),
			"discoveryPaceMs":      float64(1500),
			"safeQName":            float64(101),
			"maxQName":             maxQName,
			"maxAnswer":            maxAnswer,
			"holdMs":               float64(500),
			"maxInflight":          maxInflight,
			"maxPathWindow":        maxPathWindow,
			"maxStreams":           float64(128),
			"streamWindowKiB":      float64(256),
			"sendBufferKiB":        float64(64),
			"sessionIdleSeconds":   float64(90),
			"dialTimeoutSeconds":   float64(90),
		}
	}
	for _, tc := range []struct {
		name     string
		settings Settings
		want     map[string]any
	}{
		// No country/preset stored (pre-existing inbound): the
		// export must default to IR + stability.
		{
			"default IR stability",
			Settings{BaseZone: "soar.example.com"},
			want("IR", 101, 512, 32, 8),
		},
		{
			"GLOBAL performance",
			Settings{BaseZone: "soar.example.com", SoarCountry: "GLOBAL", SoarPreset: "performance"},
			want("", 253, 1232, 128, 32),
		},
		{
			"IR balanced",
			Settings{BaseZone: "soar.example.com", SoarCountry: "IR", SoarPreset: "balanced"},
			want("IR", 180, 896, 64, 16),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := DeriveIdentity(testMaster, 7, "user1", 0, tc.settings.BaseZone)
			link, err := ProfileLink(tc.settings, EngineSoar, "user1", id)
			if err != nil {
				t.Fatal(err)
			}
			got := decodeProfile(t, link, "soar")["soarSettings"]
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("soarSettings = %v, want %v", got, tc.want)
			}
		})
	}
	// Invalid stored values must not silently export a profile.
	id := DeriveIdentity(testMaster, 7, "user1", 0, "soar.example.com")
	for _, s := range []Settings{
		{BaseZone: "soar.example.com", SoarCountry: "US"},
		{BaseZone: "soar.example.com", SoarPreset: "fast"},
	} {
		if _, err := ProfileLink(s, EngineSoar, "user1", id); err == nil {
			t.Errorf("invalid settings %+v exported a soar profile", s)
		}
	}
}

func dnsQuery(id uint16, name string, qtype uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	msg = appendDNSName(msg, name)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassIN)
	return msg
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startManager(t *testing.T, inst *Instance) *Manager {
	t.Helper()
	mgr := &Manager{DataDir: t.TempDir(), MasterSecret: testMaster}
	if err := mgr.Reconcile(context.Background(), inst); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Reconcile(context.Background(), nil) })
	return mgr
}

func testInstance(port int, clients ...Client) *Instance {
	return &Instance{
		InboundID: 7, Tag: "in-test", Port: port, Listen: "127.0.0.1",
		Settings: Settings{
			BaseZone: "soar.example.com", AllowPrivate: true,
			AllowPorts: []int{80, 443},
		}.WithDefaults(),
		Clients: clients,
	}
}

// tcpExchange sends one DNS-over-TCP query. Tests use TCP because
// some sandboxes block UDP sendto from listening sockets; the demux
// code path is identical for UDP (only the socket differs).
func tcpExchange(t *testing.T, addr string, msg []byte) []byte {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)))
	if _, err := conn.Write(append(hdr[:], msg...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestDemuxRouting(t *testing.T) {
	port := freePort(t)
	addr := net.JoinHostPort("127.0.0.1", itoa(port))
	id := DeriveIdentity(testMaster, 7, "user1", 0, "soar.example.com")
	inst := testInstance(port, Client{ID: "user1", Email: "user1", Engines: Engines{}.WithDefaults()})
	startManager(t, inst)

	// NS at apex.
	resp := tcpExchange(t, addr, dnsQuery(1, "soar.example.com", dnsTypeNS))
	if rcode := resp[3] & 0x0F; rcode != rcodeOK || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Errorf("NS apex answer wrong: rcode=%d an=%d", rcode, binary.BigEndian.Uint16(resp[6:8]))
	}
	// SOA under zone (QNAME minimisation) -> NODATA+SOA authority,
	// mirroring WhiteDNS dnsControl (SOA answer only at apex).
	resp = tcpExchange(t, addr, dnsQuery(2, id.Zone, dnsTypeSOA))
	if rcode := resp[3] & 0x0F; rcode != rcodeOK || binary.BigEndian.Uint16(resp[6:8]) != 0 || binary.BigEndian.Uint16(resp[8:10]) != 1 {
		t.Errorf("SOA under zone: rcode=%d an=%d ns=%d want NODATA+SOA", rcode, binary.BigEndian.Uint16(resp[6:8]), binary.BigEndian.Uint16(resp[8:10]))
	}
	// Unknown account label -> NODATA+SOA (never NXDOMAIN/REFUSED
	// inside our zone: resolvers would mark the server lame).
	resp = tcpExchange(t, addr, dnsQuery(3, "aaaaaaaaaaaaaaaaaaaaaaaaaa.soar.example.com", dnsTypeTXT))
	if rcode := resp[3] & 0x0F; rcode != rcodeOK || binary.BigEndian.Uint16(resp[6:8]) != 0 || binary.BigEndian.Uint16(resp[8:10]) != 1 {
		t.Errorf("unknown label: rcode=%d an=%d ns=%d want NODATA+SOA", rcode, binary.BigEndian.Uint16(resp[6:8]), binary.BigEndian.Uint16(resp[8:10]))
	}
	// TCP Soar query -> NODATA+SOA, never delivered to the engine
	// (Soar is UDP-only, mirroring WhiteDNS).
	resp = tcpExchange(t, addr, dnsQuery(5, "x."+id.Zone, dnsTypeTXT))
	if rcode := resp[3] & 0x0F; rcode != rcodeOK || binary.BigEndian.Uint16(resp[6:8]) != 0 || binary.BigEndian.Uint16(resp[8:10]) != 1 {
		t.Errorf("TCP Soar: rcode=%d an=%d ns=%d want NODATA+SOA", rcode, binary.BigEndian.Uint16(resp[6:8]), binary.BigEndian.Uint16(resp[8:10]))
	}
	// Outside zone -> REFUSED.
	resp = tcpExchange(t, addr, dnsQuery(4, "example.org", dnsTypeA))
	if rcode := resp[3] & 0x0F; rcode != rcodeRefused {
		t.Errorf("outside zone rcode=%d want REFUSED", rcode)
	}
	// Cotten + MasterDNS labels reach their engines (any well-formed
	// answer with our ID proves HandleDNS wiring; payload is garbage
	// so the engine itself decides the rcode).
	for i, zone := range []string{id.EngineZone(EngineCotten), id.EngineZone(EngineMasterDNS)} {
		resp = tcpExchange(t, addr, dnsQuery(uint16(10+i), "x."+zone, dnsTypeTXT))
		if binary.BigEndian.Uint16(resp[0:2]) != uint16(10+i) {
			t.Errorf("%s: answer ID mismatch", zone)
		}
	}
}

func TestMeterQuotaCutoff(t *testing.T) {
	mgr := &Manager{DataDir: t.TempDir(), MasterSecret: testMaster}
	const quota = 100
	eg := &egress{manager: mgr, settings: Settings{}.WithDefaults(), alive: func() bool { return true }}
	eg.setSnapshot(Client{ID: "user1", Email: "user1"}, func(email string) (int64, bool) {
		remaining := quota - mgr.Pending(email)
		return remaining, remaining > 0
	})
	// Loopback TCP pair as the origin connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	mgr.acquireStream("user1", 64)
	mc := &meterConn{Conn: raw, egress: eg}
	if n, err := mc.Write(make([]byte, 60)); n != 60 || err != nil {
		t.Fatalf("first write n=%d err=%v", n, err)
	}
	// Second write truncates at the exact quota byte.
	n, err := mc.Write(make([]byte, 60))
	if n != 40 || err == nil {
		t.Fatalf("quota write n=%d err=%v, want 40+error", n, err)
	}
	if got := mgr.Pending("user1"); got != quota {
		t.Errorf("pending=%d want %d", got, quota)
	}
	if _, err := mc.Write([]byte("x")); err == nil {
		t.Error("write past quota accepted")
	}
	_ = mc.Close()
	deltas, _ := mgr.CollectTraffic()
	if len(deltas) != 1 || deltas[0].Up != quota {
		t.Errorf("deltas=%+v", deltas)
	}
}

// TestSoarLoopbackIntegration drives a real upstream Soar client
// through the manager demux to a local echo server and checks
// payload flow plus byte counting. Cotten/MasterDNS client libraries
// are full SOCKS clients (heavy, config-file driven); their wiring
// is covered by TestDemuxRouting reaching HandleDNS/HandleDNSTCP and
// the shared meter tests, since all engines share egress/metering.
func TestSoarLoopbackIntegration(t *testing.T) {
	// Echo origin.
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
	echoPort := echo.Addr().(*net.TCPAddr).Port

	port := freePort(t)
	inst := testInstance(port, Client{ID: "user1", Email: "user1", Engines: Engines{}.WithDefaults()})
	inst.Settings.AllowPorts = []int{echoPort}
	mgr := startManager(t, inst)

	// Soar is UDP-only; some sandboxes block UDP sendto from
	// listening sockets, which would hang the client dial. Probe
	// with a control query and skip only when loopback UDP truly
	// does not answer (CI and real hosts run the full test).
	probe, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	_ = probe.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := probe.Write(dnsQuery(99, "soar.example.com", dnsTypeNS)); err != nil {
		t.Skipf("loopback UDP unavailable: %v", err)
	}
	buf := make([]byte, 512)
	if _, err := probe.Read(buf); err != nil {
		_ = probe.Close()
		t.Skipf("loopback UDP reply unavailable: %v", err)
	}
	_ = probe.Close()

	id := DeriveIdentity(testMaster, 7, "user1", 0, "soar.example.com")
	client, err := soar.NewClient(soar.Config{
		Zone:      id.Zone,
		ServerKey: id.PublicKey,
		Resolvers: []string{net.JoinHostPort("127.0.0.1", itoa(port))},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := []byte("hello dnstunnel")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Errorf("echo mismatch %q", got)
	}
	// Give the meter a moment, then check counted bytes both ways.
	deadline := time.Now().Add(5 * time.Second)
	for mgr.Pending("user1") < int64(2*len(payload)) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	deltas, online := mgr.CollectTraffic()
	if len(deltas) != 1 || deltas[0].Up < int64(len(payload)) || deltas[0].Down < int64(len(payload)) {
		t.Errorf("traffic deltas=%+v", deltas)
	}
	if len(online) != 1 || online[0] != "user1" {
		t.Errorf("online=%v", online)
	}
	if st := mgr.Status(); !st.Running || st.ActiveClients != 1 || st.BaseZone != "soar.example.com" {
		t.Errorf("status=%+v", st)
	}
}

func TestSoarLoggerCoalesces(t *testing.T) {
	var lines []string
	h := &soarLogHandler{zone: "label.soar.example.com", sink: func(args ...any) {
		lines = append(lines, args[0].(string))
	}}
	if h.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("info level should be disabled")
	}
	if !h.Enabled(context.Background(), slog.LevelWarn) {
		t.Error("warn level should be enabled")
	}
	warn := func(msg string) {
		_ = h.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelWarn, msg, 0))
	}
	warn("dial failed")
	warn("dial failed again")
	h.noteQueueDrop()
	if len(lines) != 1 || !strings.Contains(lines[0], "dnstunnel: soar label.soar.example.com warn: dial failed") {
		t.Errorf("logger lines=%q", lines)
	}
	if newSoarLogger("label.soar.example.com") == nil {
		t.Error("newSoarLogger returned nil")
	}
}
