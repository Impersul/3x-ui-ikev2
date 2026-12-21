package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/exttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/eztunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/goose"
	"github.com/mhsanaei/3x-ui/v3/internal/nipo"
)

// ExtTunnelService manages WatTunnel + Rakhsh sidecar profiles.
type ExtTunnelService struct {
	manager *exttunnel.Manager
}

func NewExtTunnelService() *ExtTunnelService {
	return &ExtTunnelService{manager: exttunnel.NewManager()}
}

type ExtView struct {
	Id      int               `json:"id"`
	Kind    string            `json:"kind"`
	Name    string            `json:"name"`
	Enabled bool              `json:"enabled"`
	Spec    *exttunnel.Spec   `json:"spec"`
	Status  *exttunnel.Status `json:"status,omitempty"`
}

type ExtEnv struct {
	Installed  bool     `json:"installed"`
	Version    string   `json:"version,omitempty"`
	Pinned     string   `json:"pinned"`
	Transports []string `json:"transports"`
	RawNote    string   `json:"rawNote,omitempty"`
}

func (s *ExtTunnelService) Env(ctx context.Context, kind string) ExtEnv {
	pinned := exttunnel.WatVersion
	if kind == exttunnel.KindRakhsh {
		pinned = exttunnel.RakhshVersion
	}
	return ExtEnv{
		Installed:  s.manager.Installed(kind),
		Version:    s.manager.Version(ctx, kind),
		Pinned:     pinned,
		Transports: exttunnel.Transports(kind),
	}
}

func (s *ExtTunnelService) rows(kind string) ([]model.ExtTunnelProfile, error) {
	var rows []model.ExtTunnelProfile
	err := database.GetDB().Where("kind = ?", kind).Order("id asc").Find(&rows).Error
	return rows, err
}

func (s *ExtTunnelService) row(kind string, id int) (*model.ExtTunnelProfile, *exttunnel.Spec, *exttunnel.Secret, error) {
	var row model.ExtTunnelProfile
	if err := database.GetDB().Where("kind = ?", kind).First(&row, id).Error; err != nil {
		return nil, nil, nil, fmt.Errorf("%s profile not found", kind)
	}
	var spec exttunnel.Spec
	var sec exttunnel.Secret
	if json.Unmarshal([]byte(row.Spec), &spec) != nil ||
		json.Unmarshal([]byte(row.Secret), &sec) != nil {
		return nil, nil, nil, fmt.Errorf("stored %s profile is damaged", kind)
	}
	return &row, &spec, &sec, nil
}

func (s *ExtTunnelService) view(ctx context.Context, row *model.ExtTunnelProfile, spec *exttunnel.Spec) *ExtView {
	return &ExtView{
		Id: row.Id, Kind: row.Kind, Name: row.Name,
		Enabled: row.Enabled, Spec: spec, Status: s.manager.Status(ctx, spec),
	}
}

func (s *ExtTunnelService) List(ctx context.Context, kind string) ([]ExtView, error) {
	rows, err := s.rows(kind)
	if err != nil {
		return nil, err
	}
	views := []ExtView{}
	for i := range rows {
		var spec exttunnel.Spec
		if json.Unmarshal([]byte(rows[i].Spec), &spec) != nil {
			continue
		}
		views = append(views, *s.view(ctx, &rows[i], &spec))
	}
	return views, nil
}

// checkPorts rejects listen collisions vs inbounds, EZTunnel, Goose
// and other Wat/Rakhsh profiles. Target ports may be shared.
func (s *ExtTunnelService) checkPorts(spec *exttunnel.Spec, excludeID int) error {
	used := map[string]string{}
	add := func(proto string, port int, label string) {
		if port > 0 {
			used[proto+"/"+strconv.Itoa(port)] = label
		}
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
				if !c.Enabled {
					continue
				}
				add("tcp", c.Port, "eztunnel "+r.Name)
				add("udp", c.Port, "eztunnel "+r.Name)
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
			if r.Id == excludeID || !r.Enabled {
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
	var nipoRows []model.NipoProfile
	if database.GetDB().Find(&nipoRows).Error == nil {
		for _, r := range nipoRows {
			if !r.Enabled {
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
	for _, p := range spec.ListenPorts() {
		if label, ok := used[p[0]+"/"+p[1]]; ok {
			return fmt.Errorf("port %s/%s already used by %s; choose another listen/carrier port (target port can be shared)", p[0], p[1], label)
		}
	}
	return nil
}

func (s *ExtTunnelService) Create(ctx context.Context, spec *exttunnel.Spec, sec *exttunnel.Secret) (*ExtView, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if sec == nil || (sec.Key == "" && sec.Token == "") {
		generated, err := exttunnel.GenerateSecret(spec.Kind)
		if err != nil {
			return nil, err
		}
		sec = generated
	}
	if err := sec.Validate(spec.Kind); err != nil {
		return nil, err
	}
	if err := s.checkPorts(spec, 0); err != nil {
		return nil, err
	}
	specJSON, _ := json.Marshal(spec)
	secJSON, _ := json.Marshal(sec)
	now := time.Now().Unix()
	row := model.ExtTunnelProfile{
		Kind: spec.Kind, Name: spec.Name,
		Spec: string(specJSON), Secret: string(secJSON),
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := database.GetDB().Create(&row).Error; err != nil {
		return nil, fmt.Errorf("save %s profile: %w", spec.Kind, err)
	}
	if err := s.manager.Apply(ctx, spec, sec, true); err != nil {
		return nil, err
	}
	return s.view(ctx, &row, spec), nil
}

func (s *ExtTunnelService) Update(ctx context.Context, kind string, id int, spec *exttunnel.Spec, sec *exttunnel.Secret) (*ExtView, error) {
	row, _, oldSec, err := s.row(kind, id)
	if err != nil {
		return nil, err
	}
	spec.Kind = kind
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if sec == nil || (sec.Key == "" && sec.Token == "") {
		sec = oldSec
	}
	if err := sec.Validate(kind); err != nil {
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
		return nil, fmt.Errorf("save %s profile: %w", kind, err)
	}
	if oldName != spec.Name {
		_ = s.manager.Remove(ctx, kind, oldName)
	}
	if err := s.manager.Apply(ctx, spec, sec, row.Enabled); err != nil {
		return nil, err
	}
	return s.view(ctx, row, spec), nil
}

func (s *ExtTunnelService) Delete(ctx context.Context, kind string, id int) error {
	row, _, _, err := s.row(kind, id)
	if err != nil {
		return err
	}
	_ = s.manager.Remove(ctx, kind, row.Name)
	return database.GetDB().Delete(&model.ExtTunnelProfile{}, id).Error
}

func (s *ExtTunnelService) ServiceAction(ctx context.Context, kind string, id int, action string) error {
	row, spec, sec, err := s.row(kind, id)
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
	} else if err := s.manager.ServiceAction(ctx, kind, row.Name, action); err != nil {
		return err
	}
	row.Enabled = action != "stop"
	row.UpdatedAt = time.Now().Unix()
	return database.GetDB().Save(row).Error
}

func (s *ExtTunnelService) Logs(ctx context.Context, kind string, id int) (string, error) {
	row, _, _, err := s.row(kind, id)
	if err != nil {
		return "", err
	}
	return s.manager.Logs(ctx, kind, row.Name, 100)
}

func (s *ExtTunnelService) PairingCode(kind string, id int) (string, error) {
	_, spec, sec, err := s.row(kind, id)
	if err != nil {
		return "", err
	}
	return exttunnel.EncodePairing(spec, sec)
}

func (s *ExtTunnelService) ImportPreview(kind, code, name string) (*exttunnel.Spec, *exttunnel.Secret, error) {
	return exttunnel.DecodePairing(kind, strings.TrimSpace(code), name)
}

func (s *ExtTunnelService) Test(ctx context.Context, kind string, id int) (string, error) {
	_, spec, _, err := s.row(kind, id)
	if err != nil {
		return "", err
	}
	return s.manager.Test(ctx, spec)
}
