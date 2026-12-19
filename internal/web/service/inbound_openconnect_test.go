package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestOpenconnectNormalizeSettingsDefaultsAndHealsClients(t *testing.T) {
	setupConflictDB(t)
	svc := &InboundService{}
	ib := &model.Inbound{
		Protocol: model.OpenConnect, Enable: true,
		Settings: `{"serverAddress":"vpn.example.com","clients":[{"email":"user1","enable":true}]}`,
	}
	if err := svc.normalizeOpenconnectSettings(ib); err != nil {
		t.Fatal(err)
	}
	if ib.Port != 8447 {
		t.Errorf("port=%d want 8447", ib.Port)
	}
	var parsed struct {
		PoolCIDR string         `json:"poolCIDR"`
		DTLS     *bool          `json:"dtls"`
		CertMode string         `json:"certMode"`
		Clients  []model.Client `json:"clients"`
	}
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.PoolCIDR != "10.9.0.0/24" || parsed.CertMode != "auto" ||
		parsed.DTLS == nil || !*parsed.DTLS {
		t.Errorf("defaults=%+v", parsed)
	}
	if len(parsed.Clients) != 1 || len(parsed.Clients[0].ID) != 12 || len(parsed.Clients[0].Password) != 24 {
		t.Errorf("client not healed: %+v", parsed.Clients)
	}
	seedInboundConflict(t, "openconnect-first", "", 8447, model.OpenConnect, "",
		`{"serverAddress":"vpn.example.com","clients":[]}`)
	second := &model.Inbound{
		Protocol: model.OpenConnect, Enable: true, Port: 8448,
		Settings: `{"serverAddress":"vpn2.example.com","clients":[]}`,
	}
	err := svc.normalizeOpenconnectSettings(second)
	if err == nil || !strings.Contains(err.Error(), "only one enabled OpenConnect inbound") {
		t.Errorf("second enabled openconnect err=%v", err)
	}
	second.Enable = false
	if err := svc.normalizeOpenconnectSettings(second); err != nil {
		t.Errorf("disabled second openconnect: %v", err)
	}
	noAddr := &model.Inbound{Protocol: model.OpenConnect, Settings: `{"clients":[]}`}
	if err := svc.normalizeOpenconnectSettings(noAddr); err == nil ||
		!strings.Contains(err.Error(), "server address is required") {
		t.Errorf("missing server address err=%v", err)
	}
}

func TestOpenconnectDesiredInstanceFiltersDepleted(t *testing.T) {
	setupConflictDB(t)
	svc := &InboundService{}
	seedInboundConflict(t, "openconnect-desired", "", 8447, model.OpenConnect, "",
		`{"serverAddress":"vpn.example.com","clients":[`+
			`{"id":"user1","password":"password1","email":"user1","enable":true},`+
			`{"id":"user2","password":"password2","email":"user2","enable":true},`+
			`{"id":"user3","password":"password3","email":"user3","enable":false}]}`)
	served := loadInboundByTag(t, "openconnect-desired")
	seedClientTraffic(t, served.Id, "user1", true)
	seedClientTraffic(t, served.Id, "user2", false)
	seedClientTraffic(t, served.Id, "user3", true)

	inst, err := svc.DesiredOpenconnectInstance()
	if err != nil {
		t.Fatal(err)
	}
	if inst == nil || len(inst.Clients) != 1 || inst.Clients[0].Email != "user1" || inst.Port != 8447 {
		t.Fatalf("desired=%+v", inst)
	}
}

func TestOpenconnectValidateClientCredentials(t *testing.T) {
	good := model.Client{ID: "user1", Password: "password1", Email: "user1"}
	if err := validateClientProtocolCredentials(model.OpenConnect, good); err != nil {
		t.Error(err)
	}
	for name, client := range map[string]model.Client{
		"noPassword": {ID: "user1", Email: "user1"},
		"badUser":    {ID: "a b", Password: "password1", Email: "user1"},
		"shortPass":  {ID: "user1", Password: "short", Email: "user1"},
	} {
		if err := validateClientProtocolCredentials(model.OpenConnect, client); err == nil {
			t.Errorf("%s accepted", name)
		}
		if err := validateUpdatedInboundClients(model.OpenConnect, []model.Client{client}, nil); err == nil {
			t.Errorf("%s accepted by validateUpdatedInboundClients", name)
		}
	}
}

func TestOpenconnectPortConflictTransport(t *testing.T) {
	if got := inboundTransports(model.OpenConnect, "", `{}`); got != transportTCP|transportUDP {
		t.Errorf("default openconnect transports=%v want tcp+udp", got)
	}
	if got := inboundTransports(model.OpenConnect, "", `{"dtls":true}`); got != transportTCP|transportUDP {
		t.Errorf("dtls openconnect transports=%v want tcp+udp", got)
	}
	if got := inboundTransports(model.OpenConnect, "", `{"dtls":false}`); got != transportTCP {
		t.Errorf("no-dtls openconnect transports=%v want tcp", got)
	}
}
