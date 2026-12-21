package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/exttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/eztunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/goose"
	"github.com/mhsanaei/3x-ui/v3/internal/nipo"
	"github.com/mhsanaei/3x-ui/v3/internal/vlessreverse"
)

// NipoService manages NipoVPN profiles: DB rows, generated
// config/unit files, systemd service, entry fixed forward, health,
// pairing codes and PC/Android agent export. Tokens never leave
// via list views.
type NipoService struct {
	manager    *nipo.Manager
	settingSvc *SettingService

	mu         sync.Mutex
	forwarders map[string]*goose.Forwarder
}

var (
	nipoServiceOnce   sync.Once
	nipoServiceShared *NipoService
)

// NewNipoService returns the shared service (entry forwards live
// in this process, so there must be exactly one registry).
func NewNipoService() *NipoService {
	nipoServiceOnce.Do(func() {
		nipoServiceShared = &NipoService{
			manager:    nipo.NewManager(),
			settingSvc: &SettingService{},
			forwarders: map[string]*goose.Forwarder{},
		}
	})
	return nipoServiceShared
}

type NipoView struct {
	Id      int          `json:"id"`
	Name    string       `json:"name"`
	Enabled bool         `json:"enabled"`
	Spec    *nipo.Spec   `json:"spec"`
	Status  *nipo.Status `json:"status,omitempty"`
}

type NipoEnv struct {
	Installed bool   `json:"installed"`
	Pinned    string `json:"pinned"`
}

func (s *NipoService) Env() NipoEnv {
	return NipoEnv{Installed: s.manager.Installed(), Pinned: nipo.Version}
}

func (s *NipoService) rows() ([]model.NipoProfile, error) {
	var rows []model.NipoProfile
	err := database.GetDB().Order("id asc").Find(&rows).Error
	return rows, err
}

func (s *NipoService) row(id int) (*model.NipoProfile, *nipo.Spec, *nipo.Secret, error) {
	var row model.NipoProfile
	if err := database.GetDB().First(&row, id).Error; err != nil {
		return nil, nil, nil, fmt.Errorf("nipo profile not found")
	}
	var spec nipo.Spec
	var sec nipo.Secret
	if json.Unmarshal([]byte(row.Spec), &spec) != nil ||
		json.Unmarshal([]byte(row.Secret), &sec) != nil {
		return nil, nil, nil, fmt.Errorf("stored nipo profile is damaged")
	}
	spec.Defaults()
	return &row, &spec, &sec, nil
}

func (s *NipoService) view(ctx context.Context, row *model.NipoProfile, spec *nipo.Spec) *NipoView {
	status := s.manager.Status(ctx, spec)
	if spec.Role == nipo.RoleEntry && spec.ForwardListen > 0 {
		status.ForwardState = s.forwarder(spec.Name).State()
	}
	return &NipoView{
		Id: row.Id, Name: row.Name, Enabled: row.Enabled,
		Spec: spec, Status: status,
	}
}

func (s *NipoService) List(ctx context.Context) ([]NipoView, error) {
	rows, err := s.rows()
	if err != nil {
		return nil, err
	}
	views := []NipoView{}
	for i := range rows {
		var spec nipo.Spec
		if json.Unmarshal([]byte(rows[i].Spec), &spec) != nil {
			continue
		}
		spec.Defaults()
		views = append(views, *s.view(ctx, &rows[i], &spec))
	}
	return views, nil
}

func (s *NipoService) forwarder(name string) *goose.Forwarder {
	s.mu.Lock()
	defer s.mu.Unlock()
	fwd, ok := s.forwarders[name]
	if !ok {
		fwd = &goose.Forwarder{}
		s.forwarders[name] = fwd
	}
	return fwd
}

// syncForwarder starts/stops the entry fixed forward (2099 ->
// foreign 127.0.0.1:2095 by default) through the agent SOCKS5.
func (s *NipoService) syncForwarder(spec *nipo.Spec, enabled bool) error {
	fwd := s.forwarder(spec.Name)
	if !enabled || spec.Role != nipo.RoleEntry || spec.ForwardListen <= 0 ||
		spec.Protocol == "http" {
		fwd.Stop()
		return nil
	}
	return fwd.Start(spec.ForwardListen, spec.SocksPort, spec.ForwardTarget)
}

// Reconcile restarts entry forwards for enabled profiles after a
// panel restart. Safe to call repeatedly.
func (s *NipoService) Reconcile() {
	rows, err := s.rows()
	if err != nil {
		return
	}
	for i := range rows {
		var spec nipo.Spec
		if json.Unmarshal([]byte(rows[i].Spec), &spec) != nil {
			continue
		}
		spec.Defaults()
		_ = s.syncForwarder(&spec, rows[i].Enabled)
	}
}

// checkPorts rejects listen collisions vs panel, inbounds,
// EZTunnel, Goose, WatTunnel/Rakhsh, VLESS Reverse and other Nipo
// profiles. Forward target ports may be shared.
func (s *NipoService) checkPorts(spec *nipo.Spec, excludeID int) error {
	used := map[string]string{}
	add := func(proto string, port int, label string) {
		if port > 0 {
			if _, ok := used[proto+"/"+strconv.Itoa(port)]; !ok {
				used[proto+"/"+strconv.Itoa(port)] = label
			}
		}
	}
	if p, err := s.settingSvc.GetPort(); err == nil {
		add("tcp", p, "panel")
	}
	var inbounds []model.Inbound
	if database.GetDB().Where("enable = ?", true).Find(&inbounds).Error == nil {
		for _, in := range inbounds {
			add("tcp", in.Port, "inbound "+in.Remark)
			add("udp", in.Port, "inbound "+in.Remark)
		}
	}
	var ezRows []model.EzTunnel
	if database.GetDB().Find(&ezRows).Error == nil {
		for _, r := range ezRows {
			if !r.Enabled {
				continue
			}
			var ez eztunnel.Spec
			if json.Unmarshal([]byte(r.Spec), &ez) != nil {
				continue
			}
			for _, c := range ez.Carriers {
				if c.Enabled {
					add("tcp", c.Port, "eztunnel "+r.Name)
					add("udp", c.Port, "eztunnel "+r.Name)
				}
			}
			for _, f := range ez.Forwards {
				add("tcp", f.Listen, "eztunnel "+r.Name)
				add("udp", f.Listen, "eztunnel "+r.Name)
			}
		}
	}
	var gooseRows []model.GooseProfile
	if database.GetDB().Find(&gooseRows).Error == nil {
		for _, r := range gooseRows {
			if !r.Enabled {
				continue
			}
			var g goose.Spec
			if json.Unmarshal([]byte(r.Spec), &g) != nil {
				continue
			}
			add("tcp", g.ServerPort, "goose "+r.Name)
			add("tcp", g.SocksPort, "goose "+r.Name)
			add("tcp", g.ForwardListen, "goose "+r.Name)
		}
	}
	var extRows []model.ExtTunnelProfile
	if database.GetDB().Find(&extRows).Error == nil {
		for _, r := range extRows {
			if !r.Enabled {
				continue
			}
			var other exttunnel.Spec
			if json.Unmarshal([]byte(r.Spec), &other) != nil {
				continue
			}
			other.Defaults()
			for _, p := range other.ListenPorts() {
				port, _ := strconv.Atoi(p[1])
				add(p[0], port, r.Kind+" "+r.Name+" "+p[2])
			}
		}
	}
	var vrRows []model.VlessReverseProfile
	if database.GetDB().Find(&vrRows).Error == nil {
		for _, r := range vrRows {
			if !r.Enabled {
				continue
			}
			var other vlessreverse.Spec
			if json.Unmarshal([]byte(r.Spec), &other) != nil ||
				other.Role != vlessreverse.RoleEntry {
				continue
			}
			add("tcp", other.ReversePort, "vless reverse "+r.Name)
			add("tcp", other.UserPort, "vless reverse "+r.Name)
		}
	}
	var nipoRows []model.NipoProfile
	if database.GetDB().Find(&nipoRows).Error == nil {
		for _, r := range nipoRows {
			if r.Id == excludeID || !r.Enabled {
				continue
			}
			var other nipo.Spec
			if json.Unmarshal([]byte(r.Spec), &other) != nil {
				continue
			}
			other.Defaults()
			for _, p := range other.ListenPorts() {
				port, _ := strconv.Atoi(p[1])
				add(p[0], port, "nipo "+r.Name+" "+p[2])
			}
		}
	}
	// Own listens must not collide with each other either.
	own := map[string]bool{}
	for _, p := range spec.ListenPorts() {
		key := p[0] + "/" + p[1]
		if own[key] {
			return fmt.Errorf("port %s used twice in this profile", key)
		}
		own[key] = true
		if label, ok := used[key]; ok {
			return fmt.Errorf("port %s already used by %s; choose another listen port (forward target can be shared)", key, label)
		}
	}
	return nil
}

func (s *NipoService) Create(ctx context.Context, spec *nipo.Spec, sec *nipo.Secret) (*NipoView, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if sec == nil {
		sec = &nipo.Secret{}
	}
	if err := sec.EnsureTokens(spec); err != nil {
		return nil, err
	}
	if err := s.checkPorts(spec, 0); err != nil {
		return nil, err
	}
	specJSON, _ := json.Marshal(spec)
	secJSON, _ := json.Marshal(sec)
	now := time.Now().Unix()
	row := model.NipoProfile{
		Name: spec.Name, Spec: string(specJSON), Secret: string(secJSON),
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := database.GetDB().Create(&row).Error; err != nil {
		return nil, fmt.Errorf("save nipo profile: %w", err)
	}
	if err := s.manager.Apply(ctx, spec, sec, true); err != nil {
		return nil, err
	}
	if err := s.syncForwarder(spec, true); err != nil {
		return nil, err
	}
	return s.view(ctx, &row, spec), nil
}

// Update rewrites spec/config/unit and restarts when enabled.
// Empty secret fields keep stored tokens (per user name).
func (s *NipoService) Update(ctx context.Context, id int, spec *nipo.Spec, sec *nipo.Secret) (*NipoView, error) {
	row, _, oldSec, err := s.row(id)
	if err != nil {
		return nil, err
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if sec == nil {
		sec = &nipo.Secret{}
	}
	if sec.Token == "" {
		sec.Token = oldSec.Token
	}
	if sec.UserTokens == nil {
		sec.UserTokens = map[string]string{}
	}
	for name, tok := range oldSec.UserTokens {
		if sec.UserTokens[name] == "" {
			sec.UserTokens[name] = tok
		}
	}
	if err := sec.EnsureTokens(spec); err != nil {
		return nil, err
	}
	if err := s.checkPorts(spec, id); err != nil {
		return nil, err
	}
	oldName := row.Name
	specJSON, _ := json.Marshal(spec)
	secJSON, _ := json.Marshal(sec)
	row.Name, row.Spec, row.Secret = spec.Name, string(specJSON), string(secJSON)
	row.UpdatedAt = time.Now().Unix()
	if err := database.GetDB().Save(row).Error; err != nil {
		return nil, fmt.Errorf("save nipo profile: %w", err)
	}
	if oldName != spec.Name {
		s.forwarder(oldName).Stop()
		_ = s.manager.Remove(ctx, oldName)
	}
	if err := s.manager.Apply(ctx, spec, sec, row.Enabled); err != nil {
		return nil, err
	}
	if err := s.syncForwarder(spec, row.Enabled); err != nil {
		return nil, err
	}
	return s.view(ctx, row, spec), nil
}

func (s *NipoService) Delete(ctx context.Context, id int) error {
	row, _, _, err := s.row(id)
	if err != nil {
		return err
	}
	s.forwarder(row.Name).Stop()
	_ = s.manager.Remove(ctx, row.Name)
	return database.GetDB().Delete(&model.NipoProfile{}, id).Error
}

func (s *NipoService) ServiceAction(ctx context.Context, id int, action string) error {
	row, spec, sec, err := s.row(id)
	if err != nil {
		return err
	}
	if action == "start" || action == "restart" {
		if err := s.checkPorts(spec, id); err != nil {
			return err
		}
		if err := s.manager.Apply(ctx, spec, sec, true); err != nil {
			return err
		}
	} else if err := s.manager.ServiceAction(ctx, row.Name, action); err != nil {
		return err
	}
	row.Enabled = action != "stop"
	row.UpdatedAt = time.Now().Unix()
	if err := database.GetDB().Save(row).Error; err != nil {
		return err
	}
	return s.syncForwarder(spec, row.Enabled)
}

func (s *NipoService) Logs(ctx context.Context, id int) (string, error) {
	row, _, _, err := s.row(id)
	if err != nil {
		return "", err
	}
	return s.manager.Logs(ctx, row.Name, 100)
}

// PairingCode exports the xuinipo1- code for the entry panel.
// Secret: contains a user token; callers must not log it.
func (s *NipoService) PairingCode(id int, user string) (string, error) {
	_, spec, sec, err := s.row(id)
	if err != nil {
		return "", err
	}
	return nipo.EncodePairing(spec, sec, user)
}

// ImportPreview decodes a pairing code / nipovpn:// link into an
// entry spec for review.
func (s *NipoService) ImportPreview(code, name string) (*nipo.Spec, *nipo.Secret, error) {
	return nipo.DecodePairing(strings.TrimSpace(code), name)
}

// ExportAgent builds the PC config.yaml + Android nipovpn:// link.
// Secret response: explicit admin action only, no-store.
func (s *NipoService) ExportAgent(ctx context.Context, id int, user string, agentPort int) (*nipo.AgentExport, error) {
	_, spec, sec, err := s.row(id)
	if err != nil {
		return nil, err
	}
	ip, err := nipo.ResolveIPv4(ctx, spec.PeerHost)
	if err != nil {
		return nil, err
	}
	return nipo.ExportAgent(spec, sec, user, ip, agentPort)
}

func (s *NipoService) Test(ctx context.Context, id int) (string, error) {
	_, spec, _, err := s.row(id)
	if err != nil {
		return "", err
	}
	return s.manager.Test(ctx, spec)
}
