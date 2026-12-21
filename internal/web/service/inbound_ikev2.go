package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/strongswan"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
)

// DesiredIkev2Instance derives the strongSwan config this panel should be
// running: the one enabled local ikev2 inbound, serving only clients that are
// enabled and not depletion-disabled. Nil means no config should be loaded.
func (s *InboundService) DesiredIkev2Instance() (*strongswan.Instance, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).
		Where("protocol = ? AND enable = ? AND node_id IS NULL", model.IKEv2, true).
		Order("id ASC").Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	if len(inbounds) == 0 {
		return nil, nil
	}
	if len(inbounds) > 1 {
		logger.Warning("ikev2: multiple enabled ikev2 inbounds, serving only inbound", inbounds[0].Id)
	}
	inst, ok := strongswan.InstanceFromInbound(inbounds[0])
	if !ok {
		return nil, nil
	}
	emails := make([]string, 0, len(inst.Clients))
	for _, c := range inst.Clients {
		emails = append(emails, c.Email)
	}
	disabled, err := trafficDisabledEmails(db, emails)
	if err != nil {
		return nil, err
	}
	kept := inst.Clients[:0]
	for _, c := range inst.Clients {
		if _, off := disabled[c.Email]; !off {
			kept = append(kept, c)
		}
	}
	inst.Clients = kept
	if len(kept) == 0 {
		return nil, nil
	}
	return &inst, nil
}

// applyLocalIkev2 reconciles strongSwan to the global desired instance after
// a client edit commits. Unlike per-inbound sidecars the daemon is a
// singleton, so the trigger inbound only gates that this is ikev2 work.
func (s *InboundService) applyLocalIkev2(inboundId int) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil || inbound.Protocol != model.IKEv2 || inbound.NodeID != nil {
		return
	}
	desired, err := s.DesiredIkev2Instance()
	if err != nil {
		logger.Debug("ikev2: desired instance failed:", err)
		return
	}
	if err := strongswan.GetManager().Reconcile(context.Background(), desired); err != nil {
		logger.Debug("ikev2: immediate apply failed for inbound", inboundId, ":", err)
	}
}

// normalizeIkev2Settings fills defaults, heals empty client credentials, and
// enforces the one-enabled-local-ikev2-inbound rule. No-op for other protocols.
func (s *InboundService) normalizeIkev2Settings(inbound *model.Inbound) error {
	if inbound.Protocol != model.IKEv2 {
		return nil
	}
	if inbound.Port == 0 {
		inbound.Port = 4500
	}
	var root map[string]json.RawMessage
	if strings.TrimSpace(inbound.Settings) == "" {
		root = map[string]json.RawMessage{}
	} else if err := json.Unmarshal([]byte(inbound.Settings), &root); err != nil {
		return common.NewError("ikev2: invalid settings JSON:", err)
	}
	var parsed struct {
		strongswan.Settings
		Clients []model.Client `json:"clients"`
	}
	if err := json.Unmarshal([]byte(inbound.Settings), &parsed); err != nil && strings.TrimSpace(inbound.Settings) != "" {
		return common.NewError("ikev2: invalid settings:", err)
	}
	settings := parsed.Settings
	if settings.ServerAddress == "" {
		settings.ServerAddress = strings.TrimSpace(inbound.ShareAddr)
	}
	if settings.ServerAddress == "" && inbound.Listen != "" &&
		inbound.Listen != "0.0.0.0" && inbound.Listen != "::" {
		settings.ServerAddress = inbound.Listen
	}
	settings = settings.WithDefaults()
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
		if err := strongswan.ValidateClient(strongswan.Client{
			Username: c.ID, Password: c.Password, Email: c.Email,
		}); err != nil {
			return err
		}
		if prev, dup := seen[c.ID]; dup {
			return common.NewErrorf("ikev2: duplicate client username %q (%s and %s)", c.ID, prev, c.Email)
		}
		seen[c.ID] = c.Email
	}
	if inbound.Enable && inbound.NodeID == nil {
		var count int64
		err := database.GetDB().Model(model.Inbound{}).
			Where("protocol = ? AND enable = ? AND node_id IS NULL AND id != ?", model.IKEv2, true, inbound.Id).
			Count(&count).Error
		if err != nil {
			return err
		}
		if count > 0 {
			return common.NewError("ikev2: only one enabled IKEv2 inbound is allowed per server (strongSwan listens on UDP 500/4500)")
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
		rawClients[i]["id"] = idJSON
		rawClients[i]["password"] = passJSON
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

// Ikev2Status is the Protocol-tab header payload.
type Ikev2Status struct {
	strongswan.Status
	Clients      int    `json:"clients"`
	NetworkError string `json:"networkError,omitempty"`
}

// Ikev2Status probes strongSwan and counts configured ikev2 clients.
func (s *InboundService) Ikev2Status(ctx context.Context) Ikev2Status {
	mgr := strongswan.GetManager()
	out := Ikev2Status{Status: mgr.Status(ctx)}
	if err := mgr.LastNetworkError(); err != nil {
		out.NetworkError = err.Error()
	}
	var inbounds []*model.Inbound
	if err := database.GetDB().Model(model.Inbound{}).
		Where("protocol = ? AND node_id IS NULL", model.IKEv2).Find(&inbounds).Error; err == nil {
		for _, ib := range inbounds {
			if inst, ok := strongswan.InstanceFromInbound(ib); ok {
				out.Clients += len(inst.Clients)
			}
		}
	}
	return out
}

var ErrIkev2ProfileNotFound = errors.New("ikev2 profile not found")

// ikev2DownloadContext is everything a per-client IKEv2 download renders from.
type ikev2DownloadContext struct {
	settings    strongswan.Settings
	cred        strongswan.Client
	displayName string
	caPEM       []byte
}

// ikev2InboundSettings loads one local ikev2 inbound's settings + CA.
func (s *InboundService) ikev2InboundSettings(inboundId int) (*model.Inbound, strongswan.Settings, []byte, int, error) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil {
		return nil, strongswan.Settings{}, nil, http.StatusNotFound, ErrIkev2ProfileNotFound
	}
	if inbound.Protocol != model.IKEv2 || inbound.NodeID != nil {
		return nil, strongswan.Settings{}, nil, http.StatusBadRequest,
			common.NewError("inbound is not a local ikev2 inbound")
	}
	var parsed struct {
		strongswan.Settings
	}
	if err := json.Unmarshal([]byte(inbound.Settings), &parsed); err != nil {
		return nil, strongswan.Settings{}, nil, http.StatusBadRequest,
			common.NewError("ikev2: invalid settings:", err)
	}
	settings := parsed.WithDefaults()
	if settings.ServerAddress == "" {
		settings.ServerAddress = strings.TrimSpace(inbound.ShareAddr)
	}
	caPEM, err := strongswan.GetManager().CAPEM(settings)
	if err != nil {
		return nil, strongswan.Settings{}, nil, http.StatusInternalServerError,
			fmt.Errorf("ikev2: CA unavailable: %w", err)
	}
	return inbound, settings, caPEM, http.StatusOK, nil
}

func (s *InboundService) ikev2ClientContext(inboundId int, email string) (*ikev2DownloadContext, int, error) {
	inbound, settings, caPEM, status, err := s.ikev2InboundSettings(inboundId)
	if err != nil {
		return nil, status, err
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
	if client == nil {
		return nil, http.StatusNotFound, ErrIkev2ProfileNotFound
	}
	cred := strongswan.Client{Username: client.ID, Password: client.Password, Email: client.Email}
	if err := strongswan.ValidateClient(cred); err != nil {
		return nil, http.StatusBadRequest, err
	}
	displayName := inbound.Remark
	if displayName == "" {
		displayName = "IKEv2"
	}
	return &ikev2DownloadContext{
		settings: settings, cred: cred, displayName: displayName, caPEM: caPEM,
	}, http.StatusOK, nil
}

// Ikev2Profile renders the .mobileconfig for one client of an ikev2 inbound.
func (s *InboundService) Ikev2Profile(inboundId int, email string) ([]byte, int, error) {
	ctx, status, err := s.ikev2ClientContext(inboundId, email)
	if err != nil {
		return nil, status, err
	}
	profile, err := strongswan.MobileConfig(ctx.displayName, ctx.settings, ctx.cred, ctx.caPEM)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	return profile, http.StatusOK, nil
}

// Ikev2AndroidProfile renders the strongSwan Android .sswan profile for one
// client. It embeds the CA and the cleartext password.
func (s *InboundService) Ikev2AndroidProfile(inboundId int, email string) ([]byte, int, error) {
	ctx, status, err := s.ikev2ClientContext(inboundId, email)
	if err != nil {
		return nil, status, err
	}
	profile, err := strongswan.AndroidProfile(
		ctx.displayName, fmt.Sprintf("inbound-%d", inboundId), ctx.settings, ctx.cred, ctx.caPEM)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	return profile, http.StatusOK, nil
}

// Ikev2MikrotikScript renders the RouterOS .rsc client script for one
// client. It embeds the cleartext password; the CA is a separate download.
func (s *InboundService) Ikev2MikrotikScript(inboundId int, email string) ([]byte, int, error) {
	ctx, status, err := s.ikev2ClientContext(inboundId, email)
	if err != nil {
		return nil, status, err
	}
	script, err := strongswan.MikrotikScript(ctx.displayName, ctx.settings, ctx.cred)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	return script, http.StatusOK, nil
}

// Ikev2WindowsScript renders the Windows built-in IKEv2 setup script
// (.ps1) for one client. It embeds the CA and the cleartext password
// (base64-encoded for PowerShell 5.1 safety, not encryption).
func (s *InboundService) Ikev2WindowsScript(inboundId int, email string) ([]byte, int, error) {
	ctx, status, err := s.ikev2ClientContext(inboundId, email)
	if err != nil {
		return nil, status, err
	}
	script, err := strongswan.WindowsScript(ctx.displayName, ctx.settings, ctx.cred, ctx.caPEM)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	return script, http.StatusOK, nil
}

// Ikev2CACert returns the panel CA certificate (PEM) for manual import on
// Android native VPN, MikroTik, or Windows.
func (s *InboundService) Ikev2CACert(inboundId int) ([]byte, int, error) {
	_, _, caPEM, status, err := s.ikev2InboundSettings(inboundId)
	if err != nil {
		return nil, status, err
	}
	cert, err := strongswan.CACertPEM(caPEM)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	return cert, http.StatusOK, nil
}

// Ikev2Service runs a strongSwan service action, then re-applies the desired
// config after start/restart/reload so a fresh daemon serves panel clients.
func (s *InboundService) Ikev2Service(ctx context.Context, action string) error {
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		return common.NewErrorf("ikev2: unknown service action %q", action)
	}
	mgr := strongswan.GetManager()
	if err := mgr.Control(ctx, action); err != nil {
		return err
	}
	if action == "stop" {
		return nil
	}
	desired, err := s.DesiredIkev2Instance()
	if err != nil {
		return err
	}
	return mgr.Reconcile(ctx, desired)
}
