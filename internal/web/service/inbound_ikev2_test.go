package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestNormalizeIkev2SettingsDefaultsAndHealsClients(t *testing.T) {
	setupConflictDB(t)
	svc := &InboundService{}
	ib := &model.Inbound{
		Protocol: model.IKEv2, Enable: true,
		Settings: `{"serverAddress":"vpn.example.com","clients":[{"email":"alice","enable":true}]}`,
	}
	if err := svc.normalizeIkev2Settings(ib); err != nil {
		t.Fatal(err)
	}
	if ib.Port != 4500 {
		t.Errorf("port=%d want 4500", ib.Port)
	}
	var parsed struct {
		PoolCIDR string         `json:"poolCIDR"`
		Clients  []model.Client `json:"clients"`
	}
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.PoolCIDR != "10.10.10.0/24" {
		t.Errorf("pool=%q", parsed.PoolCIDR)
	}
	if len(parsed.Clients) != 1 || len(parsed.Clients[0].ID) != 12 || len(parsed.Clients[0].Password) != 24 {
		t.Errorf("client not healed: %+v", parsed.Clients)
	}
	// Second enabled local ikev2 inbound is rejected.
	seedInboundConflict(t, "ikev2-first", "", 4500, model.IKEv2, "",
		`{"serverAddress":"vpn.example.com","clients":[]}`)
	second := &model.Inbound{
		Protocol: model.IKEv2, Enable: true, Port: 4500,
		Settings: `{"serverAddress":"vpn2.example.com","clients":[]}`,
	}
	err := svc.normalizeIkev2Settings(second)
	if err == nil || !strings.Contains(err.Error(), "only one enabled IKEv2 inbound") {
		t.Errorf("second enabled ikev2 err=%v", err)
	}
	// Disabled second inbound is fine; missing server address is a clear error.
	second.Enable = false
	if err := svc.normalizeIkev2Settings(second); err != nil {
		t.Errorf("disabled second ikev2: %v", err)
	}
	noAddr := &model.Inbound{Protocol: model.IKEv2, Settings: `{"clients":[]}`}
	if err := svc.normalizeIkev2Settings(noAddr); err == nil ||
		!strings.Contains(err.Error(), "server address is required") {
		t.Errorf("missing server address err=%v", err)
	}
}

func TestDesiredIkev2InstanceFiltersDepleted(t *testing.T) {
	setupConflictDB(t)
	svc := &InboundService{}
	seedInboundConflict(t, "ikev2-desired", "", 4500, model.IKEv2, "",
		`{"serverAddress":"vpn.example.com","clients":[`+
			`{"id":"alice1234567","password":"password1","email":"alice","enable":true},`+
			`{"id":"bob123456789","password":"password2","email":"bob","enable":true},`+
			`{"id":"carol1234567","password":"password3","email":"carol","enable":false}]}`)
	served := loadInboundByTag(t, "ikev2-desired")
	seedClientTraffic(t, served.Id, "alice", true)
	seedClientTraffic(t, served.Id, "bob", false)
	seedClientTraffic(t, served.Id, "carol", true)

	inst, err := svc.DesiredIkev2Instance()
	if err != nil {
		t.Fatal(err)
	}
	if inst == nil || len(inst.Clients) != 1 || inst.Clients[0].Email != "alice" {
		t.Fatalf("desired=%+v", inst)
	}
}

func TestValidateIkev2ClientCredentials(t *testing.T) {
	good := model.Client{ID: "alice1234567", Password: "password1", Email: "alice"}
	if err := validateClientProtocolCredentials(model.IKEv2, good); err != nil {
		t.Error(err)
	}
	for name, client := range map[string]model.Client{
		"noPassword": {ID: "alice1234567", Email: "alice"},
		"badUser":    {ID: "a b", Password: "password1", Email: "alice"},
		"shortPass":  {ID: "alice1234567", Password: "short", Email: "alice"},
	} {
		if err := validateClientProtocolCredentials(model.IKEv2, client); err == nil {
			t.Errorf("%s accepted", name)
		}
		if err := validateUpdatedInboundClients(model.IKEv2, []model.Client{client}, nil); err == nil {
			t.Errorf("%s accepted by validateUpdatedInboundClients", name)
		}
	}
}
