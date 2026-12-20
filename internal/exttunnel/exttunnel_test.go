package exttunnel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func watExit() *Spec {
	return &Spec{
		Kind: KindWat, Name: "demo", Role: RoleExit,
		Transports: []string{"tcp", "icmp"}, CarrierPort: 18443, PeerHost: "198.51.100.7",
		Forwards: []Forward{{Listen: 2097, Target: 2095}},
	}
}

func TestWatConfigAndPairing(t *testing.T) {
	spec := watExit()
	sec, err := GenerateSecret(KindWat)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := RenderConfig(spec, sec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"mode: server", "carrier: tcp+icmp",
		"pairing: false", "listen-tcp:", "  - 2095", "metrics: 127.0.0.1:",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("wat config missing %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, sec.Key) {
		t.Fatal("key leaked into config (must be key-file only)")
	}
	code, err := EncodePairing(spec, sec)
	if err != nil {
		t.Fatal(err)
	}
	entry, entrySec, err := DecodePairing(KindWat, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Role != RoleEntry || entrySec.Key != sec.Key ||
		len(entry.Transports) != 2 || entry.Forwards[0].Listen != 2097 {
		t.Fatalf("pairing roundtrip: %+v", entry)
	}
	entry.PeerHost = "203.0.113.10"
	ecfg, err := RenderConfig(entry, entrySec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ecfg, "peer-tcp: 203.0.113.10:18443") ||
		!strings.Contains(ecfg, "  - 2097:2095") {
		t.Fatalf("entry config:\n%s", ecfg)
	}
}

func TestRakhshConfigAndPairing(t *testing.T) {
	spec := &Spec{
		Kind: KindRakhsh, Name: "demo", Role: RoleExit,
		Transports: []string{"wss", "quic"}, CarrierPort: 17000,
		SNI: "www.example.com", WSPath: "/live", Resume: true,
		Forwards: []Forward{{Listen: 2098, Target: 2095}},
	}
	sec, err := GenerateSecret(KindRakhsh)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := RenderConfig(spec, sec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`role = "exit"`, `carrier = "wss"`,
		`tunnel_listen = "0.0.0.0:17000"`, "[[link]]", `carrier = "quic"`,
		"[[forward]]", `target = "127.0.0.1:2095"`, "control_socket",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("rakhsh config missing %q:\n%s", want, cfg)
		}
	}
	code, err := EncodePairing(spec, sec)
	if err != nil {
		t.Fatal(err)
	}
	entry, entrySec, err := DecodePairing(KindRakhsh, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if entrySec.StaticSecret != sec.PairStaticSecret ||
		entrySec.PeerPublic != sec.PairPublic || entrySec.Token != sec.Token {
		t.Fatal("rakhsh identity swap failed")
	}
	entry.PeerHost = "203.0.113.10"
	ecfg, err := RenderConfig(entry, entrySec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ecfg, `tunnel_connect = "203.0.113.10:17000"`) {
		t.Fatalf("entry config:\n%s", ecfg)
	}
}

func TestValidationLimits(t *testing.T) {
	bad := []*Spec{
		{Kind: KindWat, Name: "x", Role: RoleExit, Transports: []string{"ptcp", "tcp"}},
		{Kind: KindWat, Name: "x", Role: RoleEntry, Transports: []string{"tcp"}},
		{
			Kind: KindRakhsh, Name: "x", Role: RoleExit, Transports: []string{"shabdiz-gre"},
			Forwards: []Forward{{Listen: 2098, Target: 2095}},
		},
		{Kind: KindRakhsh, Name: "x", Role: RoleExit, Transports: []string{"nope"}},
	}
	for i, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("bad[%d] accepted: %+v", i, s)
		}
	}
	// All transports accepted singly (raw needs peer IP both sides).
	for _, kind := range []string{KindWat, KindRakhsh} {
		for _, tr := range Transports(kind) {
			s := &Spec{
				Kind: kind, Name: "x", Role: RoleExit,
				PeerHost: "203.0.113.10", Transports: []string{tr},
				Forwards: []Forward{{Listen: 2097, Target: 2095, UDP: strings.HasPrefix(tr, "shabdiz-")}},
			}
			if err := s.Validate(); err != nil {
				t.Errorf("%s %s rejected: %v", kind, tr, err)
			}
		}
	}
}

type fakeRunner struct{ calls []string }

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		return "active\n", nil
	}
	if len(args) > 0 && args[0] == "status" {
		return `{"lanes_up":2,"target_lanes":4,"rss_mb":21,"cpu_pct":3}`, nil
	}
	return "", nil
}

func TestManagerApplyFakeRunner(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "rakhsh")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fr := &fakeRunner{}
	m := &Manager{
		UnitDir: dir, Runner: fr,
		BinaryOverride: map[string]string{KindRakhsh: bin},
		ConfigDirFn:    func(string) string { return dir },
	}
	spec := &Spec{
		Kind: KindRakhsh, Name: "demo", Role: RoleExit,
		Transports: []string{"wss"}, SNI: "www.example.com",
	}
	sec, _ := GenerateSecret(KindRakhsh)
	if err := m.Apply(context.Background(), spec, sec, true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "demo.toml"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config perms: %v %v", info, err)
	}
	unit, _ := os.ReadFile(filepath.Join(dir, "x-ui-rakhsh-demo.service"))
	if !strings.Contains(string(unit), "MemoryMax=512M") ||
		strings.Contains(string(unit), "CAP_NET_RAW") {
		t.Fatalf("unit hardening:\n%s", unit)
	}
	joined := strings.Join(fr.calls, "\n")
	if !strings.Contains(joined, "check -c") ||
		!strings.Contains(joined, "systemctl restart x-ui-rakhsh-demo.service") {
		t.Fatalf("calls:\n%s", joined)
	}
	st := m.Status(context.Background(), spec)
	if !st.Healthy || st.LanesUp != 2 || st.RAMMB != 21 {
		t.Fatalf("status: %+v", st)
	}
}

func TestListenPorts(t *testing.T) {
	s := watExit()
	s.Role = RoleEntry
	s.PeerHost = "203.0.113.10"
	ports := s.ListenPorts()
	found := false
	for _, p := range ports {
		if p[0] == "tcp" && p[1] == "2097" {
			found = true
		}
		if p[1] == "18443" {
			t.Fatal("dialing side must not listen on carrier port")
		}
	}
	if !found {
		t.Fatalf("forward listen missing: %v", ports)
	}
}
