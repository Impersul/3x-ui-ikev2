package service

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/goose"
)

// GooseService manages GooseRelay profiles: DB rows, generated
// config/unit files, systemd service, entry fixed forward, health,
// pairing codes and Apps Script generation. Keys and deployment IDs
// never leave via list views.
type GooseService struct {
	manager *goose.Manager

	mu         sync.Mutex
	forwarders map[string]*goose.Forwarder
}

var (
	gooseServiceOnce   sync.Once
	gooseServiceShared *GooseService
)

// NewGooseService returns the shared service (forwarders live in
// this process, so there must be exactly one registry).
func NewGooseService() *GooseService {
	gooseServiceOnce.Do(func() {
		gooseServiceShared = &GooseService{
			manager:    goose.NewManager(),
			forwarders: map[string]*goose.Forwarder{},
		}
	})
	return gooseServiceShared
}

// GooseView is the API shape: spec with deployment IDs masked.
type GooseView struct {
	Id      int           `json:"id"`
	Name    string        `json:"name"`
	Enabled bool          `json:"enabled"`
	Spec    *goose.Spec   `json:"spec"`
	Status  *goose.Status `json:"status,omitempty"`
}

type GooseEnv struct {
	ClientInstalled bool   `json:"clientInstalled"`
	ServerInstalled bool   `json:"serverInstalled"`
	Version         string `json:"version,omitempty"`
	Pinned          string `json:"pinned"`
}

func (s *GooseService) Env(ctx context.Context) GooseEnv {
	client, server := s.manager.Installed()
	return GooseEnv{
		ClientInstalled: client, ServerInstalled: server,
		Version: s.manager.Version(ctx), Pinned: goose.Version,
	}
}

// maskedSpec hides deployment IDs in list views; account labels and
// count stay visible. Editing with empty deployments keeps stored ones.
func maskedSpec(spec *goose.Spec) *goose.Spec {
	cp := *spec
	if len(spec.Deployments) > 0 {
		cp.Deployments = make([]goose.Deployment, len(spec.Deployments))
		for i, d := range spec.Deployments {
			cp.Deployments[i] = goose.Deployment{ID: "", Account: d.Account}
		}
	}
	return &cp
}

func (s *GooseService) rows() ([]model.GooseProfile, error) {
	var rows []model.GooseProfile
	err := database.GetDB().Order("id asc").Find(&rows).Error
	return rows, err
}

func (s *GooseService) row(id int) (*model.GooseProfile, *goose.Spec, error) {
	var row model.GooseProfile
	if err := database.GetDB().First(&row, id).Error; err != nil {
		return nil, nil, fmt.Errorf("goose profile not found")
	}
	var spec goose.Spec
	if err := json.Unmarshal([]byte(row.Spec), &spec); err != nil {
		return nil, nil, fmt.Errorf("stored goose spec is damaged")
	}
	return &row, &spec, nil
}

func (s *GooseService) view(ctx context.Context, row *model.GooseProfile, spec *goose.Spec) *GooseView {
	status := s.manager.Status(ctx, spec)
	if spec.Role == goose.RoleEntry && spec.ForwardListen != 0 {
		status.ForwardState = s.forwarder(spec.Name).State()
	}
	return &GooseView{
		Id: row.Id, Name: row.Name, Enabled: row.Enabled,
		Spec: maskedSpec(spec), Status: status,
	}
}

func (s *GooseService) List(ctx context.Context) ([]GooseView, error) {
	rows, err := s.rows()
	if err != nil {
		return nil, err
	}
	views := []GooseView{}
	for i := range rows {
		var spec goose.Spec
		if err := json.Unmarshal([]byte(rows[i].Spec), &spec); err != nil {
			continue
		}
		views = append(views, *s.view(ctx, &rows[i], &spec))
	}
	return views, nil
}

func (s *GooseService) forwarder(name string) *goose.Forwarder {
	s.mu.Lock()
	defer s.mu.Unlock()
	fwd, ok := s.forwarders[name]
	if !ok {
		fwd = &goose.Forwarder{}
		s.forwarders[name] = fwd
	}
	return fwd
}

// syncForwarder starts/stops the entry fixed forward to match spec.
func (s *GooseService) syncForwarder(spec *goose.Spec, enabled bool) error {
	fwd := s.forwarder(spec.Name)
	if !enabled || spec.Role != goose.RoleEntry || spec.ForwardListen == 0 {
		fwd.Stop()
		return nil
	}
	return fwd.Start(spec.ForwardListen, spec.SocksPort, spec.ForwardTarget)
}

// Reconcile restarts entry forwards for enabled profiles after a
// panel restart. Safe to call repeatedly.
func (s *GooseService) Reconcile() {
	rows, err := s.rows()
	if err != nil {
		return
	}
	for i := range rows {
		var spec goose.Spec
		if err := json.Unmarshal([]byte(rows[i].Spec), &spec); err != nil {
			continue
		}
		_ = s.syncForwarder(&spec, rows[i].Enabled)
	}
}

func (s *GooseService) Create(ctx context.Context, spec *goose.Spec, key string) (*GooseView, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if key == "" {
		generated, err := goose.GenerateKey()
		if err != nil {
			return nil, err
		}
		key = generated
	}
	canonical, err := goose.ParseKey(key)
	if err != nil {
		return nil, err
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	row := model.GooseProfile{
		Name: spec.Name, Spec: string(specJSON), Key: canonical,
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := database.GetDB().Create(&row).Error; err != nil {
		return nil, fmt.Errorf("save goose profile: %w", err)
	}
	if err := s.manager.Apply(ctx, spec, canonical, true); err != nil {
		return nil, err
	}
	if err := s.syncForwarder(spec, true); err != nil {
		return nil, err
	}
	return s.view(ctx, &row, spec), nil
}

// Update rewrites spec/config/unit and restarts when enabled.
// Empty key keeps the stored key; empty deployments keep stored ones.
func (s *GooseService) Update(ctx context.Context, id int, spec *goose.Spec, key string) (*GooseView, error) {
	row, oldSpec, err := s.row(id)
	if err != nil {
		return nil, err
	}
	if len(spec.Deployments) == 0 {
		spec.Deployments = oldSpec.Deployments
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if key == "" {
		key = row.Key
	}
	canonical, err := goose.ParseKey(key)
	if err != nil {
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
		return nil, fmt.Errorf("save goose profile: %w", err)
	}
	if oldName != spec.Name {
		s.forwarder(oldName).Stop()
		_ = s.manager.Remove(ctx, oldName)
	}
	if err := s.manager.Apply(ctx, spec, canonical, row.Enabled); err != nil {
		return nil, err
	}
	if err := s.syncForwarder(spec, row.Enabled); err != nil {
		return nil, err
	}
	return s.view(ctx, row, spec), nil
}

func (s *GooseService) Delete(ctx context.Context, id int) error {
	row, _, err := s.row(id)
	if err != nil {
		return err
	}
	s.forwarder(row.Name).Stop()
	_ = s.manager.Remove(ctx, row.Name)
	return database.GetDB().Delete(&model.GooseProfile{}, id).Error
}

func (s *GooseService) ServiceAction(ctx context.Context, id int, action string) error {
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
	if err := database.GetDB().Save(row).Error; err != nil {
		return err
	}
	return s.syncForwarder(spec, row.Enabled)
}

func (s *GooseService) Logs(ctx context.Context, id int) (string, error) {
	row, _, err := s.row(id)
	if err != nil {
		return "", err
	}
	return s.manager.Logs(ctx, row.Name, 100)
}

// PairingCode exports the goose1- code for the entry panel.
// Secret: contains the tunnel key; callers must not log it.
func (s *GooseService) PairingCode(id int) (string, error) {
	row, spec, err := s.row(id)
	if err != nil {
		return "", err
	}
	pairing, err := goose.PairingFromSpec(spec, row.Key)
	if err != nil {
		return "", err
	}
	return goose.EncodePairing(pairing)
}

// AppsScript returns generated Code.gs for an exit profile.
func (s *GooseService) AppsScript(id int) (string, error) {
	_, spec, err := s.row(id)
	if err != nil {
		return "", err
	}
	if spec.Role != goose.RoleExit {
		return "", fmt.Errorf("Apps Script code is generated on the exit (foreign) profile")
	}
	return spec.AppsScript(), nil
}

// GoosePCConfig is an explicit admin export of a ready PC
// goose-client config. Secret: contains key + deployment IDs.
type GoosePCConfig struct {
	Filename  string `json:"filename"`
	Config    string `json:"config"`
	SocksPort int    `json:"socksPort"`
	Version   string `json:"version"`
}

// PCClientConfig exports client_config.json for a PC. Entry profiles
// use stored deployments/settings; exit profiles require deployments
// from the export dialog, which are used once and not persisted.
func (s *GooseService) PCClientConfig(id int, socksPort int, deployments []goose.Deployment) (*GoosePCConfig, error) {
	row, spec, err := s.row(id)
	if err != nil {
		return nil, err
	}
	if socksPort == 0 {
		socksPort = goose.DefaultPCSocksPort
	}
	raw, err := spec.PCClientConfigJSON(row.Key, socksPort, deployments)
	if err != nil {
		return nil, err
	}
	return &GoosePCConfig{
		Filename: goose.PCConfigFilename, Config: string(raw),
		SocksPort: socksPort, Version: goose.Version,
	}, nil
}

// ImportPreview decodes a pairing code into an entry spec for review.
func (s *GooseService) ImportPreview(code, name string) (*goose.Spec, string, error) {
	pairing, err := goose.DecodePairing(code)
	if err != nil {
		return nil, "", err
	}
	spec, key := goose.SpecFromPairing(pairing, name)
	return spec, key, nil
}

// Test runs a real check: exit healthz, or entry SOCKS CONNECT to
// the forward target through Goose (consumes a little quota).
func (s *GooseService) Test(ctx context.Context, id int) (string, error) {
	_, spec, err := s.row(id)
	if err != nil {
		return "", err
	}
	status := s.manager.Status(ctx, spec)
	if !status.Healthy {
		return "", fmt.Errorf("%s", status.Detail)
	}
	if spec.Role == goose.RoleExit {
		return status.Detail, nil
	}
	if spec.ForwardTarget == "" {
		return status.Detail + " (no forward target set for end-to-end test)", nil
	}
	start := time.Now()
	conn, err := goose.SocksDial(ctx, spec.SocksPort, spec.ForwardTarget)
	if err != nil {
		return "", fmt.Errorf("end-to-end through Goose to %s failed: %w", spec.ForwardTarget, err)
	}
	_ = conn.Close()
	return fmt.Sprintf("end-to-end OK: SOCKS -> Apps Script -> exit -> %s in %d ms",
		spec.ForwardTarget, time.Since(start).Milliseconds()), nil
}
