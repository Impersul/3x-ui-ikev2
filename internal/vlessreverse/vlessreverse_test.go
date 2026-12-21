package vlessreverse

import (
	"strings"
	"testing"
)

func testSpec() *Spec {
	s := &Spec{
		Name: "vless-rev", Role: RoleEntry, EntryHost: "entry.example.com",
		CertFile: "/etc/x-ui/cert.pem", KeyFile: "/etc/x-ui/key.pem",
		UserAddress: "edge.example.com",
	}
	s.Defaults()
	return s
}

func TestPairingRoundTripPorts(t *testing.T) {
	s := testSpec()
	s.ReversePort, s.UserPort = 18443, 10443
	sec, _ := NewSecret()
	code, err := EncodePairing(s, sec)
	if err != nil {
		t.Fatal(err)
	}
	exit, sec2, err := DecodePairing(code, "")
	if err != nil {
		t.Fatal(err)
	}
	if exit.Role != RoleExit || exit.ReversePort != 18443 || exit.UserPort != 10443 {
		t.Fatalf("exit spec %+v", exit)
	}
	if sec2.ReverseUUID != sec.ReverseUUID || exit.CertFile != "" {
		t.Fatal("secret/cert mismatch")
	}
	if _, _, err := DecodePairing(code+"x", ""); err == nil {
		t.Fatal("tampered code accepted")
	}
}

func TestValidatePorts(t *testing.T) {
	s := testSpec()
	s.ReversePort = s.UserPort
	if err := s.Validate(); err == nil {
		t.Fatal("equal ports accepted")
	}
	s = testSpec()
	s.Transport = "grpc"
	if err := s.Validate(); err == nil {
		t.Fatal("grpc accepted")
	}
}

func TestClientLinkArvan(t *testing.T) {
	s := testSpec()
	s.Transport = "xhttp"
	sec, _ := NewSecret()
	link := s.ClientLink(sec)
	if !strings.Contains(link, "@edge.example.com:443") ||
		!strings.Contains(link, "sni=entry.example.com") ||
		!strings.Contains(link, "mode=packet-up") {
		t.Fatal(link)
	}
}

func TestRoutingUpsertIdempotent(t *testing.T) {
	s := testSpec()
	tpl := map[string]any{"routing": map[string]any{"rules": []any{
		map[string]any{"type": "field", "outboundTag": "direct"},
	}}}
	tpl = UpsertRoutingRule(tpl, s.RoutingRule())
	tpl = UpsertRoutingRule(tpl, s.RoutingRule())
	rules := tpl["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules %d", len(rules))
	}
	tpl = RemoveRoutingRule(tpl, s.UserInboundTag())
	rules = tpl["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("after remove %d", len(rules))
	}
}

func TestOutboundUpsertIdempotent(t *testing.T) {
	s := testSpec()
	sec, _ := NewSecret()
	tpl := map[string]any{"outbounds": []any{
		map[string]any{"tag": "direct", "protocol": "freedom"},
	}}
	tpl = UpsertOutbound(tpl, s.OutboundJSON(sec))
	tpl = UpsertOutbound(tpl, s.OutboundJSON(sec))
	if len(tpl["outbounds"].([]any)) != 2 {
		t.Fatal("duplicate outbound")
	}
}
