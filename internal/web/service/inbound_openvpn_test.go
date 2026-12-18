package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestOpenvpnNormalizeSettingsDefaultsAndHealsClients(t *testing.T) {
	setupConflictDB(t)
	svc := &InboundService{}
	ib := &model.Inbound{
		Protocol: model.OpenVPN, Enable: true,
		Settings: `{"serverAddress":"vpn.example.com","clients":[{"email":"user1","enable":true}]}`,
	}
	if err := svc.normalizeOpenvpnSettings(ib); err != nil {
		t.Fatal(err)
	}
	if ib.Port != 443 {
		t.Errorf("port=%d want 443", ib.Port)
	}
	var parsed struct {
		Transport string         `json:"transport"`
		PoolCIDR  string         `json:"poolCIDR"`
		Cipher    string         `json:"cipher"`
		Clients   []model.Client `json:"clients"`
	}
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Transport != "tcp" || parsed.PoolCIDR != "10.8.0.0/24" || parsed.Cipher != "AES-256-GCM" {
		t.Errorf("defaults=%+v", parsed)
	}
	if len(parsed.Clients) != 1 || len(parsed.Clients[0].ID) != 12 || len(parsed.Clients[0].Password) != 24 {
		t.Errorf("client not healed: %+v", parsed.Clients)
	}
	// Second enabled local openvpn inbound is rejected.
	seedInboundConflict(t, "openvpn-first", "", 443, model.OpenVPN, "",
		`{"serverAddress":"vpn.example.com","clients":[]}`)
	second := &model.Inbound{
		Protocol: model.OpenVPN, Enable: true, Port: 1194,
		Settings: `{"serverAddress":"vpn2.example.com","clients":[]}`,
	}
	err := svc.normalizeOpenvpnSettings(second)
	if err == nil || !strings.Contains(err.Error(), "only one enabled OpenVPN inbound") {
		t.Errorf("second enabled openvpn err=%v", err)
	}
	// Disabled second inbound is fine; missing server address is a clear error.
	second.Enable = false
	if err := svc.normalizeOpenvpnSettings(second); err != nil {
		t.Errorf("disabled second openvpn: %v", err)
	}
	noAddr := &model.Inbound{Protocol: model.OpenVPN, Settings: `{"clients":[]}`}
	if err := svc.normalizeOpenvpnSettings(noAddr); err == nil ||
		!strings.Contains(err.Error(), "server address is required") {
		t.Errorf("missing server address err=%v", err)
	}
	badTransport := &model.Inbound{Protocol: model.OpenVPN,
		Settings: `{"serverAddress":"vpn.example.com","transport":"sctp","clients":[]}`}
	if err := svc.normalizeOpenvpnSettings(badTransport); err == nil ||
		!strings.Contains(err.Error(), "invalid transport") {
		t.Errorf("bad transport err=%v", err)
	}
}

func TestOpenvpnDesiredInstanceFiltersDepleted(t *testing.T) {
	setupConflictDB(t)
	svc := &InboundService{}
	seedInboundConflict(t, "openvpn-desired", "", 443, model.OpenVPN, "",
		`{"serverAddress":"vpn.example.com","clients":[`+
			`{"id":"user1","password":"password1","email":"user1","enable":true},`+
			`{"id":"user2","password":"password2","email":"user2","enable":true},`+
			`{"id":"user3","password":"password3","email":"user3","enable":false}]}`)
	served := loadInboundByTag(t, "openvpn-desired")
	seedClientTraffic(t, served.Id, "user1", true)
	seedClientTraffic(t, served.Id, "user2", false)
	seedClientTraffic(t, served.Id, "user3", true)

	inst, err := svc.DesiredOpenvpnInstance()
	if err != nil {
		t.Fatal(err)
	}
	if inst == nil || len(inst.Clients) != 1 || inst.Clients[0].Email != "user1" || inst.Port != 443 {
		t.Fatalf("desired=%+v", inst)
	}
}

func TestOpenvpnValidateClientCredentials(t *testing.T) {
	good := model.Client{ID: "user1", Password: "password1", Email: "user1"}
	if err := validateClientProtocolCredentials(model.OpenVPN, good); err != nil {
		t.Error(err)
	}
	for name, client := range map[string]model.Client{
		"noPassword": {ID: "user1", Email: "user1"},
		"badUser":    {ID: "a b", Password: "password1", Email: "user1"},
		"shortPass":  {ID: "user1", Password: "short", Email: "user1"},
	} {
		if err := validateClientProtocolCredentials(model.OpenVPN, client); err == nil {
			t.Errorf("%s accepted", name)
		}
		if err := validateUpdatedInboundClients(model.OpenVPN, []model.Client{client}, nil); err == nil {
			t.Errorf("%s accepted by validateUpdatedInboundClients", name)
		}
	}
}

func TestOpenvpnPortConflictTransport(t *testing.T) {
	if got := inboundTransports(model.OpenVPN, "", `{"transport":"udp"}`); got != transportUDP {
		t.Errorf("udp openvpn transports=%v want udp", got)
	}
	if got := inboundTransports(model.OpenVPN, "", `{"transport":"tcp"}`); got != transportTCP {
		t.Errorf("tcp openvpn transports=%v want tcp", got)
	}
	if got := inboundTransports(model.OpenVPN, "", `{}`); got != transportTCP {
		t.Errorf("default openvpn transports=%v want tcp", got)
	}
}
