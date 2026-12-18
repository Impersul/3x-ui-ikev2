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
	"github.com/mhsanaei/3x-ui/v3/internal/openvpnserver"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
)

// DesiredOpenvpnInstance derives the OpenVPN config this panel should be
// running: the one enabled local openvpn inbound, serving only clients that are
// enabled and not depletion-disabled. Nil means no config should be loaded.
func (s *InboundService) DesiredOpenvpnInstance() (*openvpnserver.Instance, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).
		Where("protocol = ? AND enable = ? AND node_id IS NULL", model.OpenVPN, true).
		Order("id ASC").Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	if len(inbounds) == 0 {
		return nil, nil
	}
	if len(inbounds) > 1 {
		logger.Warning("openvpn: multiple enabled openvpn inbounds, serving only inbound", inbounds[0].Id)
	}
	inst, ok := openvpnserver.InstanceFromInbound(inbounds[0])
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

// applyLocalOpenvpn reconciles OpenVPN to the global desired instance after
// a client edit commits. Unlike per-inbound sidecars the daemon is a
// singleton, so the trigger inbound only gates that this is openvpn work.
func (s *InboundService) applyLocalOpenvpn(inboundId int) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil || inbound.Protocol != model.OpenVPN || inbound.NodeID != nil {
		return
	}
	desired, err := s.DesiredOpenvpnInstance()
	if err != nil {
		logger.Debug("openvpn: desired instance failed:", err)
		return
	}
	if err := openvpnserver.GetManager().Reconcile(context.Background(), desired); err != nil {
		logger.Debug("openvpn: immediate apply failed for inbound", inboundId, ":", err)
	}
}

// normalizeOpenvpnSettings fills defaults, heals empty client credentials, and
// enforces the one-enabled-local-openvpn-inbound rule. No-op for other protocols.
func (s *InboundService) normalizeOpenvpnSettings(inbound *model.Inbound) error {
	if inbound.Protocol != model.OpenVPN {
		return nil
	}
	if inbound.Port == 0 {
		inbound.Port = openvpnserver.DefaultPort
	}
	var root map[string]json.RawMessage
	if strings.TrimSpace(inbound.Settings) == "" {
		root = map[string]json.RawMessage{}
	} else if err := json.Unmarshal([]byte(inbound.Settings), &root); err != nil {
		return common.NewError("openvpn: invalid settings JSON:", err)
	}
	var parsed struct {
		openvpnserver.Settings
		Clients []model.Client `json:"clients"`
	}
	if err := json.Unmarshal([]byte(inbound.Settings), &parsed); err != nil && strings.TrimSpace(inbound.Settings) != "" {
		return common.NewError("openvpn: invalid settings:", err)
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
		if err := openvpnserver.ValidateClient(openvpnserver.Client{
			Username: c.ID, Password: c.Password, Email: c.Email,
		}); err != nil {
			return err
		}
		if prev, dup := seen[c.ID]; dup {
			return common.NewErrorf("openvpn: duplicate client username %q (%s and %s)", c.ID, prev, c.Email)
		}
		seen[c.ID] = c.Email
	}
	if inbound.Enable && inbound.NodeID == nil {
		var count int64
		err := database.GetDB().Model(model.Inbound{}).
			Where("protocol = ? AND enable = ? AND node_id IS NULL AND id != ?", model.OpenVPN, true, inbound.Id).
			Count(&count).Error
		if err != nil {
			return err
		}
		if count > 0 {
			return common.NewError("openvpn: only one enabled OpenVPN inbound is allowed per server (one system OpenVPN daemon config)")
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

// OpenvpnStatus is the Protocol-tab header payload.
type OpenvpnStatus struct {
	openvpnserver.Status
	Clients      int    `json:"clients"`
	NetworkError string `json:"networkError,omitempty"`
}

// OpenvpnStatus probes OpenVPN and counts configured openvpn clients.
func (s *InboundService) OpenvpnStatus(ctx context.Context) OpenvpnStatus {
	mgr := openvpnserver.GetManager()
	out := OpenvpnStatus{Status: mgr.Status(ctx)}
	if err := mgr.LastNetworkError(); err != nil {
		out.NetworkError = err.Error()
	}
	var inbounds []*model.Inbound
	if err := database.GetDB().Model(model.Inbound{}).
		Where("protocol = ? AND node_id IS NULL", model.OpenVPN).Find(&inbounds).Error; err == nil {
		for _, ib := range inbounds {
			if inst, ok := openvpnserver.InstanceFromInbound(ib); ok {
				out.Clients += len(inst.Clients)
			}
		}
	}
	return out
}

var ErrOpenvpnProfileNotFound = errors.New("openvpn profile not found")

// OpenvpnProfile renders the .ovpn for one client of an openvpn inbound.
func (s *InboundService) OpenvpnProfile(inboundId int, email string) ([]byte, int, error) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil {
		return nil, http.StatusNotFound, ErrOpenvpnProfileNotFound
	}
	if inbound.Protocol != model.OpenVPN || inbound.NodeID != nil {
		return nil, http.StatusBadRequest, common.NewError("inbound is not a local openvpn inbound")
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
		return nil, http.StatusNotFound, ErrOpenvpnProfileNotFound
	}
	var parsed struct {
		openvpnserver.Settings
	}
	if err := json.Unmarshal([]byte(inbound.Settings), &parsed); err != nil {
		return nil, http.StatusBadRequest, common.NewError("openvpn: invalid settings:", err)
	}
	settings := parsed.WithDefaults()
	if settings.ServerAddress == "" {
		settings.ServerAddress = strings.TrimSpace(inbound.ShareAddr)
	}
	cred := openvpnserver.Client{Username: client.ID, Password: client.Password, Email: client.Email}
	if err := openvpnserver.ValidateClient(cred); err != nil {
		return nil, http.StatusBadRequest, err
	}
	mgr := openvpnserver.GetManager()
	caPEM, err := mgr.CAPEM(settings)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("openvpn: CA unavailable: %w", err)
	}
	tlsCrypt, err := mgr.TLSCryptKey()
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("openvpn: tls-crypt key unavailable: %w", err)
	}
	port := inbound.Port
	if port == 0 {
		port = openvpnserver.DefaultPort
	}
	profile, err := openvpnserver.Profile(settings, port, cred, caPEM, tlsCrypt)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	return profile, http.StatusOK, nil
}

// OpenvpnService runs an OpenVPN service action. Start/restart/reload
// force a re-apply of the desired config (which restarts the daemon);
// with no enabled inbound they fall through to the raw unit control.
func (s *InboundService) OpenvpnService(ctx context.Context, action string) error {
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		return common.NewErrorf("openvpn: unknown service action %q", action)
	}
	mgr := openvpnserver.GetManager()
	if action == "stop" {
		return mgr.Control(ctx, action)
	}
	desired, err := s.DesiredOpenvpnInstance()
	if err != nil {
		return err
	}
	if desired == nil {
		return mgr.Control(ctx, action)
	}
	return mgr.ReconcileForce(ctx, desired)
}
