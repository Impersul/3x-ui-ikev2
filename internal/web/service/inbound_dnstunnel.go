package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/dnstunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// DesiredDnstunnelInstance derives the Soar config this panel should be
// running: the one enabled local soar inbound, serving only clients
// that are enabled and not depletion-disabled, with a live authorize
// callback for quota/expiry enforcement in the meter. Nil means no
// listener should run. An enabled but unconfigured inbound (no base
// zone) still returns an instance so status can surface the error.
func (s *InboundService) DesiredDnstunnelInstance() (*dnstunnel.Instance, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).
		Where("protocol = ? AND enable = ? AND node_id IS NULL", model.Dnstunnel, true).
		Order("id ASC").Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	if len(inbounds) == 0 {
		return nil, nil
	}
	if len(inbounds) > 1 {
		logger.Warning("dnstunnel: multiple enabled soar inbounds, serving only inbound", inbounds[0].Id)
	}
	ib := inbounds[0]
	inst, ok := dnstunnel.InstanceFromInbound(ib)
	if !ok {
		settings, _, perr := dnstunnel.ParseSettingsClients(ib.Settings)
		if perr != nil {
			return nil, nil
		}
		port := ib.Port
		if port == 0 {
			port = dnstunnel.DefaultPort
		}
		return &dnstunnel.Instance{
			InboundID: ib.Id, Tag: ib.Tag, Port: port, Listen: ib.Listen,
			Settings: settings,
		}, nil
	}
	emails := make([]string, 0, len(inst.Clients))
	for _, c := range inst.Clients {
		emails = append(emails, c.Email)
	}
	disabled, err := trafficDisabledEmails(db, emails)
	if err != nil {
		return nil, err
	}
	// Enrich quota snapshots from the traffic rows.
	rows := map[string]xray.ClientTraffic{}
	if len(emails) > 0 {
		var found []xray.ClientTraffic
		if err := db.Model(xray.ClientTraffic{}).Where("email IN ?", emails).Find(&found).Error; err != nil {
			return nil, err
		}
		for _, r := range found {
			rows[r.Email] = r
		}
	}
	kept := inst.Clients[:0]
	for _, c := range inst.Clients {
		if _, off := disabled[c.Email]; off {
			continue
		}
		if row, ok := rows[c.Email]; ok {
			c.UsedBytes = row.Up + row.Down
			if row.Total > 0 {
				c.TotalBytes = row.Total
			}
			if row.ExpiryTime > 0 {
				c.ExpiryTime = row.ExpiryTime
			}
		}
		kept = append(kept, c)
	}
	inst.Clients = kept
	inst.Authorize = dnstunnelAuthorize
	return &inst, nil
}

// dnstunnelAuthorize is the meter's live account check: one indexed
// traffic-row lookup per chunk (DNS-tunnel throughput makes this
// cheap). Remaining quota is net of bytes the manager counted or
// reserved but the traffic job has not drained into the row yet.
func dnstunnelAuthorize(email string) (int64, bool) {
	var row xray.ClientTraffic
	err := database.GetDB().Model(xray.ClientTraffic{}).
		Select("enable", "total", "up", "down", "expiry_time").
		Where("email = ?", email).Take(&row).Error
	if err != nil {
		// No traffic row yet (brand-new client): allow, unlimited.
		return -1, true
	}
	if !row.Enable {
		return 0, false
	}
	if row.ExpiryTime > 0 && row.ExpiryTime <= time.Now().UnixMilli() {
		return 0, false
	}
	if row.Total <= 0 {
		return -1, true
	}
	remaining := row.Total - (row.Up + row.Down) - dnstunnel.GetManager().Pending(email)
	if remaining <= 0 {
		return 0, false
	}
	return remaining, true
}

// applyLocalDnstunnel reconciles Soar to the global desired instance after
// a client edit commits. The listener is a singleton, so the trigger
// inbound only gates that this is soar work.
func (s *InboundService) applyLocalDnstunnel(inboundId int) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil || inbound.Protocol != model.Dnstunnel || inbound.NodeID != nil {
		return
	}
	desired, err := s.DesiredDnstunnelInstance()
	if err != nil {
		logger.Debug("dnstunnel: desired instance failed:", err)
		return
	}
	if err := dnstunnel.GetManager().Reconcile(context.Background(), desired); err != nil &&
		!errors.Is(err, dnstunnel.ErrNotConfigured) {
		logger.Debug("dnstunnel: immediate apply failed for inbound", inboundId, ":", err)
	}
}

// normalizeDnstunnelSettings fills defaults, heals empty client IDs, and
// enforces the one-enabled-local-soar-inbound rule. No-op for other
// protocols. Client identity derives from the ID field, so healing
// only fills empties and never rewrites an existing ID.
func (s *InboundService) normalizeDnstunnelSettings(inbound *model.Inbound) error {
	if inbound.Protocol != model.Dnstunnel {
		return nil
	}
	if inbound.Port == 0 {
		inbound.Port = dnstunnel.DefaultPort
	}
	var root map[string]json.RawMessage
	if strings.TrimSpace(inbound.Settings) == "" {
		root = map[string]json.RawMessage{}
	} else if err := json.Unmarshal([]byte(inbound.Settings), &root); err != nil {
		return common.NewError("dnstunnel: invalid settings JSON:", err)
	}
	var parsed struct {
		dnstunnel.Settings
		Clients []struct {
			model.Client
			DnstunnelRotate int               `json:"dnstunnelRotate"`
			Engines         dnstunnel.Engines `json:"engines"`
		} `json:"clients"`
	}
	if strings.TrimSpace(inbound.Settings) != "" {
		if err := json.Unmarshal([]byte(inbound.Settings), &parsed); err != nil {
			return common.NewError("dnstunnel: invalid settings:", err)
		}
	}
	settings := parsed.WithDefaults()
	if err := settings.Validate(); err != nil {
		return err
	}
	seen := map[string]string{}
	for i := range parsed.Clients {
		c := &parsed.Clients[i]
		if c.ID == "" {
			c.ID = random.NumLower(12)
		}
		if c.Password == "" {
			c.Password = random.NumLower(24)
		}
		if c.DnstunnelRotate < 0 {
			return common.NewErrorf("dnstunnel: client %s has negative dnstunnelRotate", c.Email)
		}
		if prev, dup := seen[c.ID]; dup {
			return common.NewErrorf("dnstunnel: duplicate client ID %q (%s and %s); IDs derive the client zone/key and must be unique", c.ID, prev, c.Email)
		}
		seen[c.ID] = c.Email
	}
	if inbound.Enable && inbound.NodeID == nil {
		var count int64
		err := database.GetDB().Model(model.Inbound{}).
			Where("protocol = ? AND enable = ? AND node_id IS NULL AND id != ?", model.Dnstunnel, true, inbound.Id).
			Count(&count).Error
		if err != nil {
			return err
		}
		if count > 0 {
			return common.NewError("dnstunnel: only one enabled DNS Tunnel inbound is allowed per server (it owns UDP+TCP 53)")
		}
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return err
	}
	for key, value := range fields {
		root[key] = value
	}
	// Patch healed credentials into the raw client objects so unknown
	// client fields survive the round trip.
	var rawClients []map[string]json.RawMessage
	if raw, ok := root["clients"]; ok {
		_ = json.Unmarshal(raw, &rawClients)
	}
	if len(rawClients) != len(parsed.Clients) {
		rawClients = make([]map[string]json.RawMessage, len(parsed.Clients))
		for i := range rawClients {
			rawClients[i] = map[string]json.RawMessage{}
		}
	}
	for i, c := range parsed.Clients {
		idJSON, _ := json.Marshal(c.ID)
		passJSON, _ := json.Marshal(c.Password)
		rotateJSON, _ := json.Marshal(c.DnstunnelRotate)
		enginesJSON, _ := json.Marshal(c.Engines.WithDefaults())
		rawClients[i]["id"] = idJSON
		rawClients[i]["password"] = passJSON
		rawClients[i]["dnstunnelRotate"] = rotateJSON
		rawClients[i]["engines"] = enginesJSON
	}
	clientsJSON, err := json.Marshal(rawClients)
	if err != nil {
		return err
	}
	if parsed.Clients == nil {
		clientsJSON = []byte("[]")
	}
	root["clients"] = clientsJSON
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	inbound.Settings = string(out)
	return nil
}

// DnstunnelStatus is the Protocol-tab header payload.
func (s *InboundService) DnstunnelStatus() dnstunnel.Status {
	st := dnstunnel.GetManager().Status()
	if st.BaseZone == "" {
		// Listener not started yet (fresh boot / disabled): still
		// show the configured zone from the first local soar inbound.
		var inbounds []*model.Inbound
		if err := database.GetDB().Model(model.Inbound{}).
			Where("protocol = ? AND node_id IS NULL", model.Dnstunnel).
			Order("id ASC").Find(&inbounds).Error; err == nil && len(inbounds) > 0 {
			if settings, _, err := dnstunnel.ParseSettingsClients(inbounds[0].Settings); err == nil {
				st.BaseZone = settings.BaseZone
			}
			if st.ListenAddress == "" {
				port := inbounds[0].Port
				if port == 0 {
					port = dnstunnel.DefaultPort
				}
				resolution := dnstunnel.ResolveListenAddress(inbounds[0].Listen, port)
				listen := resolution.Address
				if listen == "" {
					listen = "0.0.0.0"
				}
				st.ListenAddress = net.JoinHostPort(listen, strconv.Itoa(port))
				st.AutoBind = resolution.Auto
				st.AutoBindKind = string(resolution.Kind)
				st.BindWarning = resolution.Warning
			}
		}
	}
	return st
}

var ErrDnstunnelProfileNotFound = errors.New("soar profile not found")

// dnstunnelClientForProfile resolves inbound + settings + client (with
// rotate counter) for profile issuance.
func (s *InboundService) dnstunnelClientForProfile(inboundId int, email string) (*model.Inbound, dnstunnel.Settings, dnstunnel.Client, int, error) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil {
		return nil, dnstunnel.Settings{}, dnstunnel.Client{}, http.StatusNotFound, ErrDnstunnelProfileNotFound
	}
	if inbound.Protocol != model.Dnstunnel || inbound.NodeID != nil {
		return nil, dnstunnel.Settings{}, dnstunnel.Client{}, http.StatusBadRequest, common.NewError("inbound is not a local dnstunnel inbound")
	}
	settings, meta, err := dnstunnel.ParseSettingsClients(inbound.Settings)
	if err != nil {
		return nil, dnstunnel.Settings{}, dnstunnel.Client{}, http.StatusBadRequest, common.NewError("dnstunnel: invalid settings:", err)
	}
	var client *model.Client
	if clients, err := s.ListClientsForInbound(inboundId); err == nil {
		for i := range clients {
			if clients[i].Email == email {
				client = &clients[i]
				break
			}
		}
	}
	if client == nil {
		if clients, err := s.GetClients(inbound); err == nil {
			for i := range clients {
				if clients[i].Email == email {
					client = &clients[i]
					break
				}
			}
		}
	}
	if client == nil || client.ID == "" {
		return nil, dnstunnel.Settings{}, dnstunnel.Client{}, http.StatusNotFound, ErrDnstunnelProfileNotFound
	}
	return inbound, settings, dnstunnel.Client{
		ID: client.ID, Email: client.Email, Rotate: meta[email].Rotate, Engines: meta[email].Engines,
	}, http.StatusOK, nil
}

// DnstunnelProfile renders one client's profile link for one engine
// (soar|cotten|masterdns).
func (s *InboundService) DnstunnelProfile(inboundId int, email, engine string) (string, int, error) {
	if !dnstunnel.ValidEngine(engine) {
		return "", http.StatusBadRequest, common.NewErrorf("dnstunnel: unknown engine %q", engine)
	}
	inbound, settings, client, status, err := s.dnstunnelClientForProfile(inboundId, email)
	if err != nil {
		return "", status, err
	}
	if !settings.Configured() {
		return "", http.StatusBadRequest, common.NewError("dnstunnel: set a base zone before issuing profiles")
	}
	if !settings.Engines.Enabled(engine) || !client.Engines.Enabled(engine) {
		return "", http.StatusBadRequest, common.NewErrorf("dnstunnel: engine %s is disabled for this client", engine)
	}
	link, err := dnstunnel.GetManager().ProfileLinkFor(
		dnstunnel.Instance{InboundID: inbound.Id, Settings: settings}, client, engine)
	if err != nil {
		return "", http.StatusInternalServerError, err
	}
	return link, http.StatusOK, nil
}

// DnstunnelRotate bumps one client's dnstunnelRotate counter, reconciles the
// runtime (old zone/keys stop answering on every engine), and
// returns the new links by engine. This is the revoke path for a
// leaked profile.
func (s *InboundService) DnstunnelRotate(inboundId int, email string) (map[string]string, int, error) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil {
		return nil, http.StatusNotFound, ErrDnstunnelProfileNotFound
	}
	if inbound.Protocol != model.Dnstunnel || inbound.NodeID != nil {
		return nil, http.StatusBadRequest, common.NewError("inbound is not a local dnstunnel inbound")
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(inbound.Settings), &root); err != nil {
		return nil, http.StatusBadRequest, common.NewError("dnstunnel: invalid settings:", err)
	}
	var rawClients []map[string]json.RawMessage
	if raw, ok := root["clients"]; ok {
		_ = json.Unmarshal(raw, &rawClients)
	}
	found := false
	for _, rc := range rawClients {
		var em string
		_ = json.Unmarshal(rc["email"], &em)
		if em != email {
			continue
		}
		rotate := 0
		_ = json.Unmarshal(rc["dnstunnelRotate"], &rotate)
		rotateJSON, _ := json.Marshal(rotate + 1)
		rc["dnstunnelRotate"] = rotateJSON
		found = true
		break
	}
	if !found {
		return nil, http.StatusNotFound, ErrDnstunnelProfileNotFound
	}
	clientsJSON, err := json.Marshal(rawClients)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	root["clients"] = clientsJSON
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if err := database.GetDB().Model(model.Inbound{}).Where("id = ?", inboundId).
		Update("settings", string(out)).Error; err != nil {
		return nil, http.StatusInternalServerError, err
	}
	InvalidateSubData()
	s.applyLocalDnstunnel(inboundId)
	links := map[string]string{}
	for _, engine := range dnstunnel.AllEngines {
		link, status, err := s.DnstunnelProfile(inboundId, email, engine)
		if err != nil {
			if status == http.StatusBadRequest {
				continue // engine disabled for this client/inbound
			}
			return nil, status, err
		}
		links[engine] = link
	}
	return links, http.StatusOK, nil
}

// DnstunnelService runs a Soar service action. Start/restart/reload force
// a listener restart from the desired instance; stop halts the
// listener and sticks until start or a config change.
func (s *InboundService) DnstunnelService(ctx context.Context, action string) error {
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		return common.NewErrorf("dnstunnel: unknown service action %q", action)
	}
	mgr := dnstunnel.GetManager()
	if action == "stop" {
		return mgr.Control(action)
	}
	desired, err := s.DesiredDnstunnelInstance()
	if err != nil {
		return err
	}
	if desired == nil {
		return mgr.Control(action)
	}
	return mgr.ReconcileForce(ctx, desired)
}
