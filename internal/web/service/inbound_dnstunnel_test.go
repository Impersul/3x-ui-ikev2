package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/dnstunnel"
)

func TestNormalizeDnstunnelSettingsDefaultsAndHealsClients(t *testing.T) {
	setupConflictDB(t)
	svc := &InboundService{}
	ib := &model.Inbound{
		Protocol: model.Dnstunnel, Enable: true,
		Settings: `{"baseZone":"soar.example.com","clients":[{"email":"user1","enable":true}]}`,
	}
	if err := svc.normalizeDnstunnelSettings(ib); err != nil {
		t.Fatal(err)
	}
	if ib.Port != 53 {
		t.Errorf("port=%d want 53", ib.Port)
	}
	var parsed struct {
		dnstunnel.Settings
		Clients []struct {
			model.Client
			DnstunnelRotate int               `json:"dnstunnelRotate"`
			Engines         dnstunnel.Engines `json:"engines"`
		} `json:"clients"`
	}
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.NameserverHost != "ns.soar.example.com" || len(parsed.Resolvers) != 2 ||
		parsed.CottenMaxSessions != 64 || parsed.MasterdnsMaxSessions != 64 ||
		!parsed.Engines.Enabled(dnstunnel.EngineCotten) {
		t.Errorf("defaults wrong: %+v", parsed.Settings)
	}
	if len(parsed.Clients) != 1 || len(parsed.Clients[0].ID) != 12 ||
		parsed.Clients[0].DnstunnelRotate != 0 ||
		!parsed.Clients[0].Engines.Enabled(dnstunnel.EngineMasterDNS) {
		t.Errorf("client not healed: %+v", parsed.Clients)
	}
	// Second enabled local dnstunnel inbound is rejected.
	seedInboundConflict(t, "dnstunnel-first", "", 53, model.Dnstunnel, "",
		`{"baseZone":"soar.example.com","clients":[]}`)
	second := &model.Inbound{
		Protocol: model.Dnstunnel, Enable: true, Port: 53,
		Settings: `{"baseZone":"other.example.com","clients":[]}`,
	}
	err := svc.normalizeDnstunnelSettings(second)
	if err == nil || !strings.Contains(err.Error(), "only one enabled DNS Tunnel inbound") {
		t.Errorf("second enabled dnstunnel err=%v", err)
	}
	second.Enable = false
	if err := svc.normalizeDnstunnelSettings(second); err != nil {
		t.Errorf("disabled second dnstunnel: %v", err)
	}
	// Invalid base zone / session caps are clear errors.
	for name, settings := range map[string]string{
		"badZone":    `{"baseZone":"not a zone","clients":[]}`,
		"masterCap":  `{"baseZone":"soar.example.com","masterdnsMaxSessions":256,"clients":[]}`,
		"badResolve": `{"baseZone":"soar.example.com","resolvers":["dns.example.com"],"clients":[]}`,
	} {
		bad := &model.Inbound{Protocol: model.Dnstunnel, Settings: settings}
		if err := svc.normalizeDnstunnelSettings(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDnstunnelDesiredInstanceFiltersDepleted(t *testing.T) {
	setupConflictDB(t)
	svc := &InboundService{}
	seedInboundConflict(t, "dnstunnel-desired", "", 53, model.Dnstunnel, "",
		`{"baseZone":"soar.example.com","clients":[`+
			`{"id":"user1id","password":"password1","email":"user1","enable":true},`+
			`{"id":"user2id","password":"password2","email":"user2","enable":true},`+
			`{"id":"user3id","password":"password3","email":"user3","enable":false,"engines":{"soar":true,"cotten":false,"masterdns":true}}]}`)
	served := loadInboundByTag(t, "dnstunnel-desired")
	seedClientTraffic(t, served.Id, "user1", true)
	seedClientTraffic(t, served.Id, "user2", false)
	seedClientTraffic(t, served.Id, "user3", true)

	inst, err := svc.DesiredDnstunnelInstance()
	if err != nil {
		t.Fatal(err)
	}
	if inst == nil || len(inst.Clients) != 1 || inst.Clients[0].Email != "user1" || inst.Port != 53 {
		t.Fatalf("desired=%+v", inst)
	}
	if inst.Authorize == nil {
		t.Error("desired instance must carry authorize callback")
	}
}

func TestDnstunnelPortConflictTransport(t *testing.T) {
	if got := inboundTransports(model.Dnstunnel, "", `{}`); got != transportTCP|transportUDP {
		t.Errorf("dnstunnel transports=%v want tcp+udp", got)
	}
}

func TestDnstunnelValidateClientCredentials(t *testing.T) {
	good := model.Client{ID: "user1id", Email: "user1"}
	if err := validateClientProtocolCredentials(model.Dnstunnel, good); err != nil {
		t.Error(err)
	}
	if err := validateClientProtocolCredentials(model.Dnstunnel, model.Client{Email: "user1"}); err == nil {
		t.Error("empty ID accepted")
	}
}
