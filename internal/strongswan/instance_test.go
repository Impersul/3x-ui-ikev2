package strongswan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

type fakeRunner struct {
	calls    []string
	sessions string
	rules    map[string]bool
	noIpt    bool
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) (string, error) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	switch {
	case name == "swanctl" && len(args) > 0 && args[0] == "--list-sas":
		return f.sessions, nil
	case name == "iptables":
		if f.noIpt {
			return "", errors.New("exec: \"iptables\": executable file not found in $PATH")
		}
		if f.rules == nil {
			f.rules = map[string]bool{}
		}
		// args: -t table -C|-A|-D chain rest...
		key := strings.Join(append([]string{args[1], args[3]}, args[4:]...), " ")
		switch args[2] {
		case "-C":
			if f.rules[key] {
				return "", nil
			}
			return "", errors.New("rule does not exist")
		case "-A":
			f.rules[key] = true
			return "", nil
		case "-D":
			delete(f.rules, key)
			return "", nil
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

func testInstance() *Instance {
	return &Instance{
		InboundID: 1, Tag: "in-4500-udp",
		Settings: Settings{ServerAddress: "vpn.example.com", MaxSessionsPerUser: 2},
		Clients: []Client{
			{Username: "alice1234567", Password: "password1", Email: "alice"},
			{Username: "bob123456789", Password: "password2", Email: "bob"},
		},
	}
}

func testManager(t *testing.T, f *fakeRunner) *Manager {
	t.Helper()
	dir := t.TempDir()
	proc := filepath.Join(dir, "ip_forward")
	if err := os.WriteFile(proc, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Manager{
		SwanctlDir: filepath.Join(dir, "swanctl"), DataDir: filepath.Join(dir, "data"),
		Run: f.run, ProcIPForward: proc,
	}
}

func sas(entries ...string) string {
	var b strings.Builder
	for i, e := range entries {
		parts := strings.Split(e, ":")
		fmt.Fprintf(&b, "ikev2: #%d, ESTABLISHED, IKEv2, aaaa:bbbb\n", i+1)
		fmt.Fprintf(&b, "  remote '%s' @ 1.2.3.4[4500] EAP: '%s'\n", parts[0], parts[0])
		fmt.Fprintf(&b, "  child:  %s bytes_i (1 pkts) %s bytes_o (1 pkts)\n", parts[1], parts[2])
	}
	return b.String()
}

func TestInstanceFromInbound(t *testing.T) {
	ib := &model.Inbound{
		Id: 7, Tag: "in-4500-udp", Protocol: model.IKEv2, Enable: true,
		Settings: `{"serverAddress":"vpn.example.com","clients":[
			{"id":"alice1234567","password":"password1","email":"alice","enable":true},
			{"id":"bob123456789","password":"password2","email":"bob","enable":false},
			{"id":"bad user","password":"password3","email":"carol","enable":true}]}`,
	}
	inst, ok := InstanceFromInbound(ib)
	if !ok || len(inst.Clients) != 1 || inst.Clients[0].Email != "alice" || inst.Settings.PoolCIDR != DefaultPoolCIDR {
		t.Fatalf("inst=%+v ok=%v", inst, ok)
	}
	ib.Protocol = model.VLESS
	if _, ok := InstanceFromInbound(ib); ok {
		t.Error("vless accepted")
	}
}

func TestReconcileAppliesOnceAndTerminates(t *testing.T) {
	f := &fakeRunner{sessions: sas(
		"alice1234567:100:200", "alice1234567:0:0", "alice1234567:0:0", "mallory12345:0:0",
	)}
	m := testManager(t, f)
	ctx := context.Background()
	if err := m.Reconcile(ctx, testInstance()); err != nil {
		t.Fatal(err)
	}
	if got := f.count("--load-all"); got != 1 {
		t.Errorf("load-all calls=%d want 1", got)
	}
	// Excess (3rd alice) and unknown user terminated, earliest kept.
	if f.count("--terminate --ike-id 3") != 1 || f.count("--terminate --ike-id 4") != 1 {
		t.Errorf("terminates wrong: %v", f.calls)
	}
	if f.count("--terminate --ike-id 1") != 0 {
		t.Errorf("earliest session terminated: %v", f.calls)
	}
	// Same desired again: no re-apply, limits still enforced.
	f.sessions = sas("alice1234567:100:200")
	if err := m.Reconcile(ctx, testInstance()); err != nil {
		t.Fatal(err)
	}
	if got := f.count("--load-all"); got != 1 {
		t.Errorf("re-applied unchanged config, load-all=%d", got)
	}
	// Client change re-applies.
	changed := testInstance()
	changed.Clients = changed.Clients[:1]
	if err := m.Reconcile(ctx, changed); err != nil {
		t.Fatal(err)
	}
	if got := f.count("--load-all"); got != 2 {
		t.Errorf("changed config not applied, load-all=%d", got)
	}
	// Nil removes once; second nil is a no-op.
	if err := m.Reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	loads := f.count("--load-all")
	if err := m.Reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if f.count("--load-all") != loads {
		t.Error("second nil reconcile reloaded")
	}
	if _, err := os.Stat(filepath.Join(m.SwanctlDir, "conf.d", "x-ui-ikev2.conf")); !os.IsNotExist(err) {
		t.Errorf("fragment still exists: %v", err)
	}
}

func TestCollectTrafficDeltas(t *testing.T) {
	f := &fakeRunner{sessions: sas("alice1234567:100:200", "bob123456789:50:60")}
	m := testManager(t, f)
	ctx := context.Background()
	if err := m.Reconcile(ctx, testInstance()); err != nil {
		t.Fatal(err)
	}
	// First sight: baseline only, but both online.
	traffic, online, err := m.CollectTraffic(ctx)
	if err != nil || len(traffic) != 0 || len(online) != 2 {
		t.Fatalf("first collect traffic=%v online=%v err=%v", traffic, online, err)
	}
	f.sessions = sas("alice1234567:350:700", "bob123456789:50:60")
	traffic, _, err = m.CollectTraffic(ctx)
	if err != nil || len(traffic) != 1 || traffic[0].Email != "alice" || traffic[0].Up != 250 || traffic[0].Down != 500 {
		t.Fatalf("delta traffic=%v err=%v", traffic, err)
	}
	// Counter reset (rekey): new smaller value counts in full.
	f.sessions = sas("alice1234567:40:30")
	traffic, online, err = m.CollectTraffic(ctx)
	if err != nil || len(traffic) != 1 || traffic[0].Up != 40 || traffic[0].Down != 30 || len(online) != 1 {
		t.Fatalf("reset traffic=%v online=%v err=%v", traffic, online, err)
	}
}

func TestEnsureNetworkIdempotentAndMissingIptables(t *testing.T) {
	f := &fakeRunner{}
	m := testManager(t, f)
	ctx := context.Background()
	s := Settings{ServerAddress: "vpn.example.com"}
	if err := m.EnsureNetwork(ctx, s); err != nil {
		t.Fatal(err)
	}
	adds := f.count("iptables -t")
	if err := m.EnsureNetwork(ctx, s); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, " -A ") && f.count(c) > 1 {
			t.Errorf("rule added twice: %s", c)
		}
	}
	_ = adds
	if data, _ := os.ReadFile(m.ProcIPForward); string(data) != "1\n" {
		t.Errorf("ip_forward=%q", data)
	}
	f.noIpt = true
	if err := m.EnsureNetwork(ctx, s); err == nil || !strings.Contains(err.Error(), "iptables") {
		t.Errorf("missing iptables err=%v", err)
	}
	// Reconcile still applies config when iptables is missing.
	m2 := testManager(t, f)
	if err := m2.Reconcile(ctx, testInstance()); err != nil {
		t.Fatalf("reconcile failed on network error: %v", err)
	}
	if m2.LastNetworkError() == nil {
		t.Error("network error not recorded")
	}
}
