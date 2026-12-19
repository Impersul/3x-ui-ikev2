package eztunnel

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeyRoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if parsed != key {
		t.Fatalf("round trip %q != %q", parsed, key)
	}
	// Typo must fail checksum.
	bad := []byte(key)
	bad[0] = 'z'
	if string(bad) == key {
		bad[0] = '0'
	}
	if _, err := ParseKey(string(bad)); err == nil {
		t.Fatal("typo key accepted")
	}
	// o/i/l aliases normalize.
	if _, err := ParseKey(strings.ReplaceAll(key, "0", "o")); err != nil {
		t.Fatalf("alias key rejected: %v", err)
	}
}

func entrySpec(transport string) *Spec {
	c := Carrier{Transport: transport, Port: 8443, Enabled: true}
	switch transport {
	case "fec-raw", "raw-tun":
		c.RawProfile = "tcp"
		c.RawPeerIP = "198.51.100.20"
	case "mirage":
		c.RawProfile = "tcp"
		c.RawPeerIP = "198.51.100.20"
		c.SpoofSrcIP = "203.0.113.99"
	case "game":
		c.GameMode = true
		c.GamePort = 8444
		c.GameCopies = 3
	case "xhttps", "xhttp":
		c.CdnHost = "cdn.example.com"
	}
	spec := &Spec{
		Name: "test-tunnel", Role: RoleEntry, Direction: DirectionReverse,
		Carry: CarryPorts, Carriers: []Carrier{c},
		Forwards:      []Forward{{Listen: 443, Target: "127.0.0.1:8443", Protocol: "tcp"}},
		PublicAddress: "entry.example.com",
	}
	if transport == "raw-tun" {
		spec.Carry = CarryTun
		spec.Tun = TunSettings{Name: "ez0", Address: "10.99.0.1", PeerAddress: "10.99.0.2", MTU: 1400}
		spec.Forwards = nil
	}
	return spec
}

func exitSpec(transport string) *Spec {
	spec := entrySpec(transport)
	spec.Role = RoleExit
	spec.Forwards = nil
	spec.Allowed = []string{"127.0.0.1:*"}
	spec.Carriers[0].PeerHost = "entry.example.com"
	if transport == "ipv6" {
		spec.Carriers[0].PeerHost = "2001:db8::1"
	}
	if transport == "game" {
		spec.Carriers[0].GamePeerIP = "203.0.113.10"
	}
	if transport == "raw-tun" {
		spec.Tun.Address, spec.Tun.PeerAddress = "10.99.0.2", "10.99.0.1"
	}
	return spec
}

func TestConfigPerTransport(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, transport := range Transports {
		for _, spec := range []*Spec{entrySpec(transport), exitSpec(transport)} {
			config, err := spec.ConfigJSON(key)
			if err != nil {
				t.Errorf("%s %s: %v", transport, spec.Role, err)
				continue
			}
			var root map[string]any
			if err := json.Unmarshal(config, &root); err != nil {
				t.Errorf("%s %s: bad json: %v", transport, spec.Role, err)
			}
			if root["tunnel_key"] != key {
				t.Errorf("%s %s: key missing", transport, spec.Role)
			}
		}
	}
}

// TestConfigCheckWithBinary runs upstream --check when the pinned
// binary is available (EZTUNNEL_BINARY or /usr/local/bin/eztunnel).
func TestConfigCheckWithBinary(t *testing.T) {
	binary := os.Getenv("EZTUNNEL_BINARY")
	if binary == "" {
		binary = BinaryPath
	}
	if _, err := os.Stat(binary); err != nil {
		t.Skipf("eztunnel binary not present at %s", binary)
	}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, transport := range Transports {
		for _, spec := range []*Spec{entrySpec(transport), exitSpec(transport)} {
			config, err := spec.ConfigJSON(key)
			if err != nil {
				t.Errorf("%s %s gen: %v", transport, spec.Role, err)
				continue
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, config, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(binary, "--config", path, "--check").CombinedOutput()
			if err != nil {
				t.Errorf("%s %s --check failed: %s", transport, spec.Role, strings.TrimSpace(string(out)))
			}
		}
	}
}

func TestFailoverConfigShape(t *testing.T) {
	key, _ := GenerateKey()
	spec := entrySpec("xhttps")
	spec.Carriers = []Carrier{
		{Transport: "xhttps", Port: 8443, Enabled: true, CdnHost: "cdn.example.com"},
		{Transport: "fec-udp", Port: 9000, Enabled: true},
		{Transport: "game", Port: 9001, Enabled: false}, // disabled: excluded
	}
	spec.Failover = Failover{Enabled: true, ReturnAfterSec: 300, DownAfterSec: 10, Spread: true}
	config, err := spec.ConfigJSON(key)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(config, &root); err != nil {
		t.Fatal(err)
	}
	listeners, _ := root["listeners"].([]any)
	if len(listeners) != 2 {
		t.Fatalf("want 2 listeners, got %d", len(listeners))
	}
	first, _ := listeners[0].(map[string]any)
	if _, ok := first["maps"]; !ok {
		t.Fatal("maps must be on first listener")
	}
	second, _ := listeners[1].(map[string]any)
	if _, ok := second["maps"]; ok {
		t.Fatal("maps must not repeat on backups")
	}
	fo, _ := root["failover"].(map[string]any)
	if fo["enabled"] != true || fo["spread"] != true {
		t.Fatalf("failover shape wrong: %v", fo)
	}
}

func TestPairingRoundTrip(t *testing.T) {
	key, _ := GenerateKey()
	spec := entrySpec("xhttps")
	spec.Carriers = append(spec.Carriers, Carrier{Transport: "fec-udp", Port: 9000, Enabled: true})
	spec.Failover.Enabled = true
	p, err := PairingFromSpec(spec, key)
	if err != nil {
		t.Fatal(err)
	}
	code, err := EncodePairing(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, "ezt1-") {
		t.Fatalf("code prefix wrong: %s", code[:8])
	}
	decoded, err := DecodePairing(code)
	if err != nil {
		t.Fatal(err)
	}
	imported, importedKey, err := SpecFromPairing(decoded, "imported")
	if err != nil {
		t.Fatal(err)
	}
	if importedKey != key {
		t.Fatal("key mismatch after import")
	}
	if imported.Role != RoleExit || imported.Direction != DirectionReverse {
		t.Fatalf("role/direction wrong: %s %s", imported.Role, imported.Direction)
	}
	if len(imported.Carriers) != 2 || !imported.Failover.Enabled {
		t.Fatal("failover backups lost in pairing")
	}
	// Regression (live vless-main setup): a CDN host on the main
	// carrier must not swallow the peer address, and must not
	// leak into backups — FEC-UDP ended up dialing the CDN
	// domain on port 80 and clearing the CDN host left an empty
	// peerHost that failed validation.
	main, backup := imported.Carriers[0], imported.Carriers[1]
	if main.PeerHost != "entry.example.com" || main.CdnHost != "cdn.example.com" {
		t.Fatalf("main carrier peer/cdn wrong: %+v", main)
	}
	if backup.PeerHost != "entry.example.com" || backup.CdnHost != "" {
		t.Fatalf("backup carrier peer/cdn wrong: %+v", backup)
	}
	config, err := imported.ConfigJSON(importedKey)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(config, &root); err != nil {
		t.Fatal(err)
	}
	paths, _ := root["paths"].([]any)
	if len(paths) != 2 {
		t.Fatalf("want 2 paths, got %d", len(paths))
	}
	if got := paths[0].(map[string]any)["addr"]; got != "cdn.example.com:443" {
		t.Fatalf("main path addr = %v, want cdn.example.com:443", got)
	}
	if got := paths[1].(map[string]any)["addr"]; got != "entry.example.com:9000" {
		t.Fatalf("backup path addr = %v, want entry.example.com:9000", got)
	}
	if len(imported.Allowed) != 1 || imported.Allowed[0] != "127.0.0.1:*" {
		t.Fatalf("allowed targets wrong: %v", imported.Allowed)
	}
	// Tampered code must fail checksum.
	bad := []byte(code)
	bad[len(bad)-1] = 'A'
	if string(bad) == code {
		bad[len(bad)-1] = 'B'
	}
	if _, err := DecodePairing(string(bad)); err == nil {
		t.Fatal("tampered code accepted")
	}
}

func TestStatusParsing(t *testing.T) {
	spec := entrySpec("xhttps")
	spec.Carriers = append(spec.Carriers, Carrier{Transport: "fec-udp", Port: 9000, Enabled: true})
	spec.Failover.Enabled = true
	reply := []byte(`{"sessions":2,"rtt_ms":[82.5,95],"failover":{"active":2,"switches":3,"spread":false,"carriers":[{"state":"down","reason":"no answer"},{"state":"healthy"}]}}`)
	st := ParseStatus(spec, "active", true, reply)
	if !st.Connected || st.Sessions != 2 || st.Switches != 3 {
		t.Fatalf("status wrong: %+v", st)
	}
	if st.RTTMs != 82.5 {
		t.Fatalf("rtt wrong: %v", st.RTTMs)
	}
	if st.Carriers[0].State != "down" || st.Carriers[0].Active {
		t.Fatalf("carrier 1 wrong: %+v", st.Carriers[0])
	}
	if st.Carriers[1].State != "healthy" || !st.Carriers[1].Active {
		t.Fatalf("carrier 2 wrong: %+v", st.Carriers[1])
	}
}

func TestValidationRejects(t *testing.T) {
	spec := entrySpec("tcp")
	spec.Name = "bad name!"
	if err := spec.Validate(); err == nil {
		t.Fatal("bad name accepted")
	}
	spec = entrySpec("mirage")
	spec.Carriers[0].SpoofSrcIP = ""
	if err := spec.Validate(); err == nil {
		t.Fatal("mirage without spoof source accepted")
	}
	spec = entrySpec("fec-raw")
	spec.Carriers = append(spec.Carriers, Carrier{Transport: "tcp", Port: 9000, Enabled: true})
	spec.Failover.Enabled = true
	if err := spec.Validate(); err == nil {
		t.Fatal("raw carrier in failover accepted")
	}
}
