package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/exttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/eztunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/goose"
	"github.com/mhsanaei/3x-ui/v3/internal/nipo"
	"github.com/mhsanaei/3x-ui/v3/internal/vlessreverse"
)

// VlessReverseService provisions VLESS Reverse 3x-ui profiles through
// panel inbounds + Xray template routing/outbounds. No sidecar.
type VlessReverseService struct {
	inboundSvc *InboundService
	xraySvc    *XrayService
	settingSvc *SettingService
}

func NewVlessReverseService() *VlessReverseService {
	return &VlessReverseService{
		inboundSvc: &InboundService{},
		xraySvc:    &XrayService{},
		settingSvc: &SettingService{},
	}
}

type VlessReverseStatus struct {
	Healthy bool   `json:"healthy"`
	Detail  string `json:"detail"`
	Service string `json:"service"`
}

type VlessReverseView struct {
	Id      int                 `json:"id"`
	Name    string              `json:"name"`
	Enabled bool                `json:"enabled"`
	Spec    *vlessreverse.Spec  `json:"spec"`
	Status  *VlessReverseStatus `json:"status,omitempty"`
}

type VlessReverseEnv struct {
	SuggestedReversePort int            `json:"suggestedReversePort"`
	SuggestedUserPort    int            `json:"suggestedUserPort"`
	UsedPorts            map[int]string `json:"usedPorts"`
}

func (s *VlessReverseService) row(id int) (*model.VlessReverseProfile, *vlessreverse.Spec, *vlessreverse.Secret, error) {
	var row model.VlessReverseProfile
	if err := database.GetDB().First(&row, id).Error; err != nil {
		return nil, nil, nil, fmt.Errorf("vless reverse profile not found")
	}
	var spec vlessreverse.Spec
	var sec vlessreverse.Secret
	if json.Unmarshal([]byte(row.Spec), &spec) != nil ||
		json.Unmarshal([]byte(row.Secret), &sec) != nil {
		return nil, nil, nil, fmt.Errorf("stored vless reverse profile is damaged")
	}
	spec.Defaults()
	return &row, &spec, &sec, nil
}

func (s *VlessReverseService) saveRow(row *model.VlessReverseProfile, spec *vlessreverse.Spec, sec *vlessreverse.Secret) error {
	specJSON, _ := json.Marshal(spec)
	secJSON, _ := json.Marshal(sec)
	row.Name, row.Spec, row.Secret = spec.Name, string(specJSON), string(secJSON)
	row.UpdatedAt = time.Now().Unix()
	if row.Id == 0 {
		row.CreatedAt = row.UpdatedAt
		return database.GetDB().Create(row).Error
	}
	return database.GetDB().Save(row).Error
}

// usedPorts maps tcp listen port -> owner label, excluding owned inbounds.
func (s *VlessReverseService) usedPorts(excludeProfileID int, ownedInboundIDs map[int]bool) map[int]string {
	used := map[int]string{}
	add := func(port int, label string) {
		if port > 0 {
			if _, ok := used[port]; !ok {
				used[port] = label
			}
		}
	}
	if p, err := s.settingSvc.GetPort(); err == nil {
		add(p, "panel")
	}
	var inbounds []model.Inbound
	if database.GetDB().Where("enable = ?", true).Find(&inbounds).Error == nil {
		for _, in := range inbounds {
			if ownedInboundIDs[in.Id] {
				continue
			}
			add(in.Port, "inbound "+in.Remark)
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
					add(c.Port, "eztunnel "+r.Name)
				}
			}
			for _, f := range ez.Forwards {
				add(f.Listen, "eztunnel "+r.Name)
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
			add(g.ServerPort, "goose "+r.Name)
			add(g.SocksPort, "goose "+r.Name)
			add(g.ForwardListen, "goose "+r.Name)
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
				if p[0] == "tcp" {
					port, _ := strconv.Atoi(p[1])
					add(port, r.Kind+" "+r.Name)
				}
			}
		}
	}
	var vrRows []model.VlessReverseProfile
	if database.GetDB().Find(&vrRows).Error == nil {
		for _, r := range vrRows {
			if r.Id == excludeProfileID || !r.Enabled {
				continue
			}
			var other vlessreverse.Spec
			if json.Unmarshal([]byte(r.Spec), &other) != nil || other.Role != vlessreverse.RoleEntry {
				continue
			}
			add(other.ReversePort, "vless reverse "+r.Name)
			add(other.UserPort, "vless reverse "+r.Name)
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
				add(port, "nipo "+r.Name)
			}
		}
	}
	return used
}

func suggestFree(used map[int]string, want int, taken map[int]bool) int {
	for p := want; p <= 65535; p++ {
		if _, ok := used[p]; !ok && !taken[p] {
			return p
		}
	}
	for p := 1024; p < want; p++ {
		if _, ok := used[p]; !ok && !taken[p] {
			return p
		}
	}
	return want
}

func (s *VlessReverseService) Env() VlessReverseEnv {
	used := s.usedPorts(0, nil)
	taken := map[int]bool{}
	rev := suggestFree(used, vlessreverse.DefaultReversePort, taken)
	taken[rev] = true
	user := suggestFree(used, vlessreverse.DefaultUserPort, taken)
	return VlessReverseEnv{SuggestedReversePort: rev, SuggestedUserPort: user, UsedPorts: used}
}

func (s *VlessReverseService) checkPorts(spec *vlessreverse.Spec, excludeProfileID int) error {
	if spec.Role != vlessreverse.RoleEntry {
		return nil
	}
	owned := map[int]bool{spec.ReverseInboundID: true, spec.UserInboundID: true}
	used := s.usedPorts(excludeProfileID, owned)
	for _, p := range []struct {
		label string
		port  int
	}{{"reversePort", spec.ReversePort}, {"userPort", spec.UserPort}} {
		if label, ok := used[p.port]; ok {
			return fmt.Errorf("%s %d already used by %s; choose another free port", p.label, p.port, label)
		}
	}
	return nil
}

func (s *VlessReverseService) status(row *model.VlessReverseProfile, spec *vlessreverse.Spec) *VlessReverseStatus {
	if !row.Enabled {
		return &VlessReverseStatus{Detail: "stopped", Service: "stopped"}
	}
	running := s.xraySvc.IsXrayRunning()
	if spec.Role == vlessreverse.RoleEntry {
		ok := running && spec.ReverseInboundID > 0 && spec.UserInboundID > 0
		detail := "waiting for exit bridge"
		if ok {
			detail = "entry ready, waiting for exit bridge"
		}
		if !running {
			detail = "xray not running"
		}
		return &VlessReverseStatus{Healthy: ok, Detail: detail, Service: "active"}
	}
	detail := "bridge outbound provisioned"
	if !running {
		detail = "xray not running"
	}
	return &VlessReverseStatus{Healthy: running, Detail: detail, Service: "active"}
}

func (s *VlessReverseService) view(row *model.VlessReverseProfile, spec *vlessreverse.Spec) *VlessReverseView {
	return &VlessReverseView{
		Id: row.Id, Name: row.Name, Enabled: row.Enabled,
		Spec: spec, Status: s.status(row, spec),
	}
}

func (s *VlessReverseService) List() ([]VlessReverseView, error) {
	var rows []model.VlessReverseProfile
	if err := database.GetDB().Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	views := []VlessReverseView{}
	for i := range rows {
		var spec vlessreverse.Spec
		if json.Unmarshal([]byte(rows[i].Spec), &spec) != nil {
			continue
		}
		spec.Defaults()
		views = append(views, *s.view(&rows[i], &spec))
	}
	return views, nil
}

func (s *VlessReverseService) mutateTemplate(fn func(map[string]any) map[string]any) error {
	raw, err := s.settingSvc.GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	var tpl map[string]any
	if json.Unmarshal([]byte(raw), &tpl) != nil {
		return fmt.Errorf("xray template config is damaged")
	}
	tpl = fn(tpl)
	out, err := json.Marshal(tpl)
	if err != nil {
		return err
	}
	return (&XraySettingService{}).SaveXraySetting(string(out))
}

func (s *VlessReverseService) restartXray() {
	if s.xraySvc.IsXrayRunning() {
		_ = s.xraySvc.RestartXray(false)
	} else {
		s.xraySvc.SetToNeedRestart()
	}
}

func (s *VlessReverseService) upsertInbound(existingID int, in *model.Inbound) (int, error) {
	if existingID > 0 {
		if _, err := s.inboundSvc.GetInbound(existingID); err == nil {
			in.Id = existingID
			updated, _, err := s.inboundSvc.UpdateInbound(in)
			if err != nil {
				return 0, err
			}
			if _, err := s.inboundSvc.SetInboundEnable(updated.Id, in.Enable); err != nil {
				return 0, err
			}
			return updated.Id, nil
		}
	}
	// Adopt by deterministic tag if profile row lost the ID.
	var found model.Inbound
	if database.GetDB().Where("tag = ?", in.Tag).First(&found).Error == nil {
		in.Id = found.Id
		updated, _, err := s.inboundSvc.UpdateInbound(in)
		if err != nil {
			return 0, err
		}
		if _, err := s.inboundSvc.SetInboundEnable(updated.Id, in.Enable); err != nil {
			return 0, err
		}
		return updated.Id, nil
	}
	created, _, err := s.inboundSvc.AddInbound(in)
	if err != nil {
		return 0, err
	}
	if created.Tag != in.Tag {
		return 0, fmt.Errorf("inbound tag %s already taken, panel assigned %s; rename profile", in.Tag, created.Tag)
	}
	return created.Id, nil
}

func (s *VlessReverseService) provision(spec *vlessreverse.Spec, sec *vlessreverse.Secret, enabled bool) error {
	if spec.Role == vlessreverse.RoleEntry {
		sniffing := `{"enabled":false}`
		revIn := &model.Inbound{
			Remark: "revers", Enable: enabled, Port: spec.ReversePort,
			Protocol: model.VLESS, Tag: spec.ReverseInboundTag(),
			Settings:       spec.ReverseInboundSettings(sec),
			StreamSettings: spec.StreamSettings(spec.ReverseSNI),
			Sniffing:       sniffing, ExcludeFromSub: true,
		}
		id, err := s.upsertInbound(spec.ReverseInboundID, revIn)
		if err != nil {
			return fmt.Errorf("reverse inbound: %w", err)
		}
		spec.ReverseInboundID = id
		userIn := &model.Inbound{
			Remark: "user", Enable: enabled, Port: spec.UserPort,
			Protocol: model.VLESS, Tag: spec.UserInboundTag(),
			Settings:       spec.UserInboundSettings(sec),
			StreamSettings: spec.StreamSettings(spec.UserSNI),
			Sniffing:       sniffing, ExcludeFromSub: true,
		}
		id, err = s.upsertInbound(spec.UserInboundID, userIn)
		if err != nil {
			return fmt.Errorf("user inbound: %w", err)
		}
		spec.UserInboundID = id
		if err := s.mutateTemplate(func(tpl map[string]any) map[string]any {
			if enabled {
				return vlessreverse.UpsertRoutingRule(tpl, spec.RoutingRule())
			}
			return vlessreverse.RemoveRoutingRule(tpl, spec.UserInboundTag())
		}); err != nil {
			return err
		}
	} else {
		if err := s.mutateTemplate(func(tpl map[string]any) map[string]any {
			if enabled {
				tpl = vlessreverse.UpsertOutbound(tpl, spec.OutboundJSON(sec))
				return vlessreverse.UpsertRoutingRule(tpl, spec.ExitRoutingRule())
			}
			tpl = vlessreverse.RemoveOutbound(tpl, spec.OutboundTag())
			return vlessreverse.RemoveRoutingRule(tpl, spec.ReverseTag)
		}); err != nil {
			return err
		}
	}
	s.restartXray()
	return nil
}

func (s *VlessReverseService) Create(spec *vlessreverse.Spec, sec *vlessreverse.Secret) (*VlessReverseView, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if sec == nil || sec.ReverseUUID == "" || sec.UserUUID == "" {
		generated, err := vlessreverse.NewSecret()
		if err != nil {
			return nil, err
		}
		sec = generated
	}
	if err := s.checkPorts(spec, 0); err != nil {
		return nil, err
	}
	s.adoptSSLFiles(spec, sec)
	row := &model.VlessReverseProfile{Enabled: true}
	if err := s.saveRow(row, spec, sec); err != nil {
		return nil, fmt.Errorf("save vless reverse profile: %w", err)
	}
	if err := s.provision(spec, sec, true); err != nil {
		_ = s.cleanup(spec)
		_ = database.GetDB().Delete(&model.VlessReverseProfile{}, row.Id).Error
		return nil, err
	}
	if err := s.saveRow(row, spec, sec); err != nil {
		return nil, err
	}
	return s.view(row, spec), nil
}

func (s *VlessReverseService) Update(id int, spec *vlessreverse.Spec, sec *vlessreverse.Secret) (*VlessReverseView, error) {
	row, oldSpec, oldSec, err := s.row(id)
	if err != nil {
		return nil, err
	}
	// Ownership IDs survive edits; name change would orphan pieces.
	spec.ReverseInboundID = oldSpec.ReverseInboundID
	spec.UserInboundID = oldSpec.UserInboundID
	if spec.Name != oldSpec.Name {
		return nil, fmt.Errorf("profile name cannot be changed; delete and recreate")
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if sec == nil || sec.ReverseUUID == "" || sec.UserUUID == "" {
		sec = oldSec
	}
	s.adoptSSLFiles(spec, sec)
	if err := s.checkPorts(spec, id); err != nil {
		return nil, err
	}
	if err := s.provision(spec, sec, row.Enabled); err != nil {
		return nil, err
	}
	if err := s.saveRow(row, spec, sec); err != nil {
		return nil, err
	}
	return s.view(row, spec), nil
}

func (s *VlessReverseService) cleanup(spec *vlessreverse.Spec) error {
	if spec.Role == vlessreverse.RoleEntry {
		_ = s.mutateTemplate(func(tpl map[string]any) map[string]any {
			return vlessreverse.RemoveRoutingRule(tpl, spec.UserInboundTag())
		})
		for _, id := range []int{spec.ReverseInboundID, spec.UserInboundID} {
			if id > 0 {
				_, _ = s.inboundSvc.DelInbound(id)
			}
		}
		// Adopt-by-tag leftovers.
		var rows []model.Inbound
		database.GetDB().Where("tag IN ?", []string{spec.ReverseInboundTag(), spec.UserInboundTag()}).Find(&rows)
		for _, in := range rows {
			_, _ = s.inboundSvc.DelInbound(in.Id)
		}
	} else {
		_ = s.mutateTemplate(func(tpl map[string]any) map[string]any {
			tpl = vlessreverse.RemoveOutbound(tpl, spec.OutboundTag())
			return vlessreverse.RemoveRoutingRule(tpl, spec.ReverseTag)
		})
	}
	s.restartXray()
	return nil
}

func (s *VlessReverseService) Delete(id int) error {
	row, spec, _, err := s.row(id)
	if err != nil {
		return err
	}
	_ = s.cleanup(spec)
	return database.GetDB().Delete(&model.VlessReverseProfile{}, row.Id).Error
}

func (s *VlessReverseService) ServiceAction(id int, action string) error {
	row, spec, sec, err := s.row(id)
	if err != nil {
		return err
	}
	switch action {
	case "start", "restart":
		if err := s.checkPorts(spec, id); err != nil {
			return err
		}
		if err := s.provision(spec, sec, true); err != nil {
			return err
		}
		row.Enabled = true
	case "stop":
		if err := s.provision(spec, sec, false); err != nil {
			return err
		}
		row.Enabled = false
	default:
		return fmt.Errorf("unknown action %s", action)
	}
	return s.saveRow(row, spec, sec)
}

func (s *VlessReverseService) Logs(id int) (string, error) {
	row, spec, _, err := s.row(id)
	if err != nil {
		return "", err
	}
	st := s.status(row, spec)
	lines := []string{
		fmt.Sprintf("profile %s role=%s enabled=%v", spec.Name, spec.Role, row.Enabled),
		fmt.Sprintf("reversePort=%d userPort=%d transport=%s reverseTag=%s",
			spec.ReversePort, spec.UserPort, spec.Transport, spec.ReverseTag),
		"status: " + st.Detail,
		"xray running: " + strconv.FormatBool(s.xraySvc.IsXrayRunning()),
	}
	if spec.Role == vlessreverse.RoleEntry {
		lines = append(lines, fmt.Sprintf("inbounds reversId=%d userId=%d",
			spec.ReverseInboundID, spec.UserInboundID))
	}
	return strings.Join(lines, "\n"), nil
}

func (s *VlessReverseService) PairingCode(id int) (string, error) {
	_, spec, sec, err := s.row(id)
	if err != nil {
		return "", err
	}
	return vlessreverse.EncodePairing(spec, sec)
}

func (s *VlessReverseService) ClientLink(id int) (string, error) {
	_, spec, sec, err := s.row(id)
	if err != nil {
		return "", err
	}
	if spec.Role != vlessreverse.RoleEntry {
		return "", fmt.Errorf("client link is generated on the entry (Iran) panel")
	}
	return spec.ClientLink(sec), nil
}

func (s *VlessReverseService) ImportPreview(code, name string) (*vlessreverse.Spec, *vlessreverse.Secret, error) {
	return vlessreverse.DecodePairing(strings.TrimSpace(code), name)
}

func (s *VlessReverseService) Test(ctx context.Context, id int) (string, error) {
	row, spec, _, err := s.row(id)
	if err != nil {
		return "", err
	}
	if !row.Enabled {
		return "", fmt.Errorf("profile is stopped")
	}
	if spec.Role == vlessreverse.RoleEntry {
		if spec.ReverseInboundID == 0 || spec.UserInboundID == 0 {
			return "", fmt.Errorf("entry inbounds not provisioned")
		}
		return fmt.Sprintf("entry ready: revers :%d, user :%d, waiting for exit bridge",
			spec.ReversePort, spec.UserPort), nil
	}
	addr := net.JoinHostPort(spec.ReverseAddress, strconv.Itoa(spec.ReversePort))
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("cannot reach entry reverse port %s: %w", addr, err)
	}
	_ = conn.Close()
	return "entry reverse port reachable: " + addr, nil
}

// Reconcile re-provisions enabled profiles on panel start (idempotent).
func (s *VlessReverseService) Reconcile() {
	var rows []model.VlessReverseProfile
	if database.GetDB().Find(&rows).Error != nil {
		return
	}
	for i := range rows {
		var spec vlessreverse.Spec
		var sec vlessreverse.Secret
		if json.Unmarshal([]byte(rows[i].Spec), &spec) != nil ||
			json.Unmarshal([]byte(rows[i].Secret), &sec) != nil {
			continue
		}
		spec.Defaults()
		if err := s.provision(&spec, &sec, rows[i].Enabled); err == nil {
			_ = s.saveRow(&rows[i], &spec, &sec)
		}
	}
	s.startSSLAutoRenew()
}
