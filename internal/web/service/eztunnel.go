package service

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/eztunnel"
)

// EzTunnelService manages EZTunnel sidecar tunnels: DB rows,
// generated config/unit files, systemd service, health, pairing
// codes and transport checks. Keys never leave via list views.
type EzTunnelService struct {
	manager *eztunnel.Manager
	checker *eztunnel.Checker
}

func NewEzTunnelService() *EzTunnelService {
	manager := eztunnel.NewManager()
	return &EzTunnelService{manager: manager, checker: eztunnel.NewChecker(manager.Binary)}
}

// EzTunnelView is the API shape: spec + live status, no key.
type EzTunnelView struct {
	Id      int              `json:"id"`
	Name    string           `json:"name"`
	Enabled bool             `json:"enabled"`
	Spec    *eztunnel.Spec   `json:"spec"`
	Status  *eztunnel.Status `json:"status,omitempty"`
}

// EzTunnelEnv reports binary presence for the page banner.
type EzTunnelEnv struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
	Pinned    string `json:"pinned"`
}

func (s *EzTunnelService) Env(ctx context.Context) EzTunnelEnv {
	return EzTunnelEnv{
		Installed: s.manager.Installed(),
		Version:   s.manager.Version(ctx),
		Pinned:    eztunnel.Version,
	}
}

func (s *EzTunnelService) rows() ([]model.EzTunnel, error) {
	var rows []model.EzTunnel
	err := database.GetDB().Order("id asc").Find(&rows).Error
	return rows, err
}

func (s *EzTunnelService) row(id int) (*model.EzTunnel, *eztunnel.Spec, error) {
	var row model.EzTunnel
	if err := database.GetDB().First(&row, id).Error; err != nil {
		return nil, nil, fmt.Errorf("tunnel not found")
	}
	var spec eztunnel.Spec
	if err := json.Unmarshal([]byte(row.Spec), &spec); err != nil {
		return nil, nil, fmt.Errorf("stored tunnel spec is damaged")
	}
	return &row, &spec, nil
}

// List returns all tunnels with live status.
func (s *EzTunnelService) List(ctx context.Context) ([]EzTunnelView, error) {
	rows, err := s.rows()
	if err != nil {
		return nil, err
	}
	views := []EzTunnelView{}
	for _, row := range rows {
		var spec eztunnel.Spec
		if err := json.Unmarshal([]byte(row.Spec), &spec); err != nil {
			continue
		}
		views = append(views, EzTunnelView{
			Id: row.Id, Name: row.Name, Enabled: row.Enabled,
			Spec: &spec, Status: s.manager.Status(ctx, &spec),
		})
	}
	return views, nil
}

// Create validates, stores, writes config/unit and starts.
func (s *EzTunnelService) Create(ctx context.Context, spec *eztunnel.Spec, key string) (*EzTunnelView, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if key == "" {
		generated, err := eztunnel.GenerateKey()
		if err != nil {
			return nil, err
		}
		key = generated
	}
	canonical, err := eztunnel.ParseKey(key)
	if err != nil {
		return nil, err
	}
	if err := s.manager.CheckConfig(ctx, spec, canonical); err != nil {
		return nil, err
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	row := model.EzTunnel{
		Name: spec.Name, Spec: string(specJSON), Key: canonical,
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := database.GetDB().Create(&row).Error; err != nil {
		return nil, fmt.Errorf("save tunnel: %w", err)
	}
	if err := s.manager.Apply(ctx, spec, canonical, true); err != nil {
		return nil, err
	}
	return &EzTunnelView{
		Id: row.Id, Name: row.Name, Enabled: true, Spec: spec,
		Status: s.manager.Status(ctx, spec),
	}, nil
}

// Update rewrites spec/config/unit and restarts when enabled.
// Empty key keeps the stored key.
func (s *EzTunnelService) Update(ctx context.Context, id int, spec *eztunnel.Spec, key string) (*EzTunnelView, error) {
	row, _, err := s.row(id)
	if err != nil {
		return nil, err
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if key == "" {
		key = row.Key
	}
	canonical, err := eztunnel.ParseKey(key)
	if err != nil {
		return nil, err
	}
	if err := s.manager.CheckConfig(ctx, spec, canonical); err != nil {
		return nil, err
	}
	oldName := row.Name
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	row.Name = spec.Name
	row.Spec = string(specJSON)
	row.Key = canonical
	row.UpdatedAt = time.Now().Unix()
	if err := database.GetDB().Save(row).Error; err != nil {
		return nil, fmt.Errorf("save tunnel: %w", err)
	}
	if oldName != spec.Name {
		_ = s.manager.Remove(ctx, oldName)
	}
	if err := s.manager.Apply(ctx, spec, canonical, row.Enabled); err != nil {
		return nil, err
	}
	return &EzTunnelView{
		Id: row.Id, Name: row.Name, Enabled: row.Enabled, Spec: spec,
		Status: s.manager.Status(ctx, spec),
	}, nil
}

// Delete stops the tunnel and removes row, unit and config.
func (s *EzTunnelService) Delete(ctx context.Context, id int) error {
	row, _, err := s.row(id)
	if err != nil {
		return err
	}
	_ = s.manager.Remove(ctx, row.Name)
	return database.GetDB().Delete(&model.EzTunnel{}, id).Error
}

// ServiceAction runs start|stop|restart and tracks enabled.
func (s *EzTunnelService) ServiceAction(ctx context.Context, id int, action string) error {
	row, spec, err := s.row(id)
	if err != nil {
		return err
	}
	if action == "start" {
		if err := s.manager.Apply(ctx, spec, row.Key, true); err != nil {
			return err
		}
	} else if err := s.manager.ServiceAction(ctx, row.Name, action); err != nil {
		return err
	}
	row.Enabled = action != "stop"
	row.UpdatedAt = time.Now().Unix()
	return database.GetDB().Save(row).Error
}

// Logs returns recent journal lines.
func (s *EzTunnelService) Logs(ctx context.Context, id int) (string, error) {
	row, _, err := s.row(id)
	if err != nil {
		return "", err
	}
	return s.manager.Logs(ctx, row.Name, 100)
}

// PairingCode exports the ezt1- code for the other panel.
// Secret: contains the tunnel key; callers must not log it.
func (s *EzTunnelService) PairingCode(id int) (string, error) {
	row, spec, err := s.row(id)
	if err != nil {
		return "", err
	}
	pairing, err := eztunnel.PairingFromSpec(spec, row.Key)
	if err != nil {
		return "", err
	}
	return eztunnel.EncodePairing(pairing)
}

// ImportPreview decodes a pairing code into a spec for review;
// nothing is saved until Create is called with the returned key.
func (s *EzTunnelService) ImportPreview(code, name string) (*eztunnel.Spec, string, error) {
	pairing, err := eztunnel.DecodePairing(code)
	if err != nil {
		return nil, "", err
	}
	if name == "" {
		name = "tunnel"
	}
	return eztunnel.SpecFromPairing(pairing, name)
}

// CheckStart / CheckState / CheckStop drive the transport test.
func (s *EzTunnelService) CheckStart(req eztunnel.CheckRequest) error {
	return s.checker.Start(req)
}

func (s *EzTunnelService) CheckState() eztunnel.CheckState {
	return s.checker.State()
}

func (s *EzTunnelService) CheckStop() {
	s.checker.Stop()
}
