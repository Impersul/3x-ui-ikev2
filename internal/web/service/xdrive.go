package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/exttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/eztunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/goose"
	"github.com/mhsanaei/3x-ui/v3/internal/nipo"
	"github.com/mhsanaei/3x-ui/v3/internal/vlessreverse"
	"github.com/mhsanaei/3x-ui/v3/internal/xdrive"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// XdriveService provisions XDRIVE (VLESS over Google Drive) profiles
// through panel inbounds + Xray template routing/outbounds. Exit owns
// a VLESS xdrive inbound + direct rule; entry owns a VLESS xdrive
// outbound and optionally a tunnel forward inbound routed to it.
// Secrets are AES-GCM encrypted at rest (xdrive.key beside the DB).
type XdriveService struct {
	inboundSvc *InboundService
	xraySvc    *XrayService
	settingSvc *SettingService
}

func NewXdriveService() *XdriveService {
	return &XdriveService{
		inboundSvc: &InboundService{},
		xraySvc:    &XrayService{},
		settingSvc: &SettingService{},
	}
}

type XdriveStatus struct {
	Healthy bool   `json:"healthy"`
	Detail  string `json:"detail"`
	Service string `json:"service"`
}

type XdriveView struct {
	Id          int           `json:"id"`
	Name        string        `json:"name"`
	Enabled     bool          `json:"enabled"`
	Spec        *xdrive.Spec  `json:"spec"`
	Status      *XdriveStatus `json:"status,omitempty"`
	HasSecrets  bool          `json:"hasSecrets"`
	XrayVersion string        `json:"xrayVersion"`
	XrayOk      bool          `json:"xrayOk"`
}

type XdriveEnv struct {
	SuggestedForwardPort int            `json:"suggestedForwardPort"`
	SuggestedExitPort    int            `json:"suggestedExitPort"`
	UsedPorts            map[int]string `json:"usedPorts"`
	XrayVersion          string         `json:"xrayVersion"`
	XrayOk               bool           `json:"xrayOk"`
	XrayDetail           string         `json:"xrayDetail"`
	MinXrayVersion       string         `json:"minXrayVersion"`
}

type XdriveTestCredentialsRequest struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	RefreshToken string `json:"refreshToken"`
	FolderID     string `json:"folderId"`
	ProfileID    int    `json:"profileId,omitempty"`
}

type XdriveTestCredentialsResult struct {
	Ok         bool   `json:"ok"`
	FolderName string `json:"folderName"`
	Detail     string `json:"detail"`
}

type XdrivePcConfig struct {
	FileName     string `json:"fileName"`
	Content      string `json:"content"`
	Instructions string `json:"instructions"`
}

// ---- secret encryption at rest ----

func xdriveKeyPath() string {
	return filepath.Join(config.GetDBFolderPath(), "xdrive.key")
}

func encryptXdriveSecret(key []byte, sec *xdrive.Secret) (string, error) {
	raw, err := json.Marshal(sec)
	if err != nil {
		return "", err
	}
	return vlessreverse.EncryptBlob(key, raw)
}

func decryptXdriveSecret(key []byte, blob string) (*xdrive.Secret, error) {
	raw, err := vlessreverse.DecryptBlob(key, blob)
	if err != nil {
		return nil, err
	}
	var sec xdrive.Secret
	if json.Unmarshal(raw, &sec) != nil {
		return nil, fmt.Errorf("stored xdrive secret is damaged")
	}
	return &sec, nil
}

func (s *XdriveService) secretKey() ([]byte, error) {
	return vlessreverse.LoadOrCreateSSLKey(xdriveKeyPath())
}

func (s *XdriveService) row(id int) (*model.XdriveProfile, *xdrive.Spec, *xdrive.Secret, error) {
	var row model.XdriveProfile
	if err := database.GetDB().First(&row, id).Error; err != nil {
		return nil, nil, nil, fmt.Errorf("xdrive profile not found")
	}
	var spec xdrive.Spec
	if json.Unmarshal([]byte(row.Spec), &spec) != nil {
		return nil, nil, nil, fmt.Errorf("stored xdrive profile is damaged")
	}
	key, err := s.secretKey()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("xdrive secret key unavailable")
	}
	sec, err := decryptXdriveSecret(key, row.Secret)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("stored xdrive secret could not be decrypted")
	}
	spec.Defaults()
	return &row, &spec, sec, nil
}

func (s *XdriveService) saveRow(row *model.XdriveProfile, spec *xdrive.Spec, sec *xdrive.Secret) error {
	key, err := s.secretKey()
	if err != nil {
		return fmt.Errorf("xdrive secret key unavailable")
	}
	blob, err := encryptXdriveSecret(key, sec)
	if err != nil {
		return err
	}
	specJSON, _ := json.Marshal(spec)
	row.Name, row.Spec, row.Secret = spec.Name, string(specJSON), blob
	row.UpdatedAt = time.Now().Unix()
	if row.Id == 0 {
		row.CreatedAt = row.UpdatedAt
		return database.GetDB().Create(row).Error
	}
	return database.GetDB().Save(row).Error
}

// ---- xray version ----

// xdriveXrayOK reports whether version meets the XDRIVE minimum.
// Unknown/empty versions are not ok.
func xdriveXrayOK(version string) (bool, string) {
	version = strings.TrimSpace(version)
	if version == "" || strings.EqualFold(version, "unknown") {
		return false, "xray version unknown (xray not running?); XDRIVE needs xray >= " + xdrive.MinXrayVersion
	}
	cmp, ok := compareXrayCoreVersions(version, xdrive.MinXrayVersion)
	if !ok {
		return false, "xray version " + version + " not recognized; XDRIVE needs xray >= " + xdrive.MinXrayVersion
	}
	if cmp < 0 {
		return false, "xray " + version + " is too old; XDRIVE needs xray >= " + xdrive.MinXrayVersion
	}
	return true, "xray " + version + " ok (>= " + xdrive.MinXrayVersion + ")"
}

func (s *XdriveService) xrayVersion() string {
	v := strings.TrimSpace(s.xraySvc.GetXrayVersion())
	if strings.EqualFold(v, "unknown") {
		return ""
	}
	return v
}

// ---- ports ----

// usedPorts maps tcp listen port -> owner label, excluding owned inbounds.
func (s *XdriveService) usedPorts(excludeProfileID int, ownedInboundIDs map[int]bool) map[int]string {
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
			if !r.Enabled {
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
	var xdRows []model.XdriveProfile
	if database.GetDB().Find(&xdRows).Error == nil {
		for _, r := range xdRows {
			if r.Id == excludeProfileID || !r.Enabled {
				continue
			}
			var other xdrive.Spec
			if json.Unmarshal([]byte(r.Spec), &other) != nil {
				continue
			}
			other.Defaults()
			if other.Role == xdrive.RoleEntry {
				add(other.ForwardListen, "xdrive "+r.Name)
			} else {
				add(other.ExitPort, "xdrive "+r.Name)
			}
		}
	}
	return used
}

func (s *XdriveService) Env() XdriveEnv {
	used := s.usedPorts(0, nil)
	taken := map[int]bool{}
	fwd := suggestFree(used, xdrive.DefaultForwardListen, taken)
	taken[fwd] = true
	exit := suggestFree(used, xdrive.DefaultExitPort, taken)
	version := s.xrayVersion()
	ok, detail := xdriveXrayOK(version)
	return XdriveEnv{
		SuggestedForwardPort: fwd,
		SuggestedExitPort:    exit,
		UsedPorts:            used,
		XrayVersion:          version,
		XrayOk:               ok,
		XrayDetail:           detail,
		MinXrayVersion:       xdrive.MinXrayVersion,
	}
}

func (s *XdriveService) checkPorts(spec *xdrive.Spec, excludeProfileID int) error {
	owned := map[int]bool{spec.ExitInboundID: true, spec.ForwardInboundID: true}
	used := s.usedPorts(excludeProfileID, owned)
	var checks []struct {
		label string
		port  int
	}
	if spec.Role == xdrive.RoleExit {
		checks = append(checks, struct {
			label string
			port  int
		}{"exitPort", spec.ExitPort})
	} else if spec.ForwardListen > 0 {
		checks = append(checks, struct {
			label string
			port  int
		}{"forwardListen", spec.ForwardListen})
	}
	for _, p := range checks {
		if label, ok := used[p.port]; ok {
			return fmt.Errorf("%s %d already used by %s; choose another free port", p.label, p.port, label)
		}
	}
	return nil
}

// ---- view / status ----

func (s *XdriveService) status(row *model.XdriveProfile, spec *xdrive.Spec) *XdriveStatus {
	if !row.Enabled {
		return &XdriveStatus{Detail: "stopped", Service: "stopped"}
	}
	running := s.xraySvc.IsXrayRunning()
	ok, detail := xdriveXrayOK(s.xrayVersion())
	provisioned := spec.ExitInboundID > 0
	ready := "exit inbound provisioned, polling Drive folder"
	if spec.Role == xdrive.RoleEntry {
		provisioned = spec.ForwardListen == 0 || spec.ForwardInboundID > 0
		ready = "entry outbound provisioned, polling Drive folder"
	}
	switch {
	case !running:
		return &XdriveStatus{Detail: "xray not running", Service: "active"}
	case !ok:
		return &XdriveStatus{Detail: detail, Service: "active"}
	case !provisioned:
		return &XdriveStatus{Detail: "not provisioned yet", Service: "active"}
	default:
		return &XdriveStatus{Healthy: true, Detail: ready, Service: "active"}
	}
}

func (s *XdriveService) view(row *model.XdriveProfile, spec *xdrive.Spec, sec *xdrive.Secret) *XdriveView {
	version := s.xrayVersion()
	ok, _ := xdriveXrayOK(version)
	return &XdriveView{
		Id: row.Id, Name: row.Name, Enabled: row.Enabled,
		Spec: spec, Status: s.status(row, spec),
		HasSecrets:  sec != nil && sec.Validate() == nil,
		XrayVersion: version, XrayOk: ok,
	}
}

func (s *XdriveService) List() ([]XdriveView, error) {
	var rows []model.XdriveProfile
	if err := database.GetDB().Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	key, _ := s.secretKey()
	views := []XdriveView{}
	for i := range rows {
		var spec xdrive.Spec
		if json.Unmarshal([]byte(rows[i].Spec), &spec) != nil {
			continue
		}
		spec.Defaults()
		var sec *xdrive.Secret
		if key != nil {
			sec, _ = decryptXdriveSecret(key, rows[i].Secret)
		}
		views = append(views, *s.view(&rows[i], &spec, sec))
	}
	return views, nil
}

// ---- provisioning ----

func (s *XdriveService) mutateTemplate(fn func(map[string]any) map[string]any) error {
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

func (s *XdriveService) restartXray() {
	if s.xraySvc.IsXrayRunning() {
		_ = s.xraySvc.RestartXray(false)
	} else {
		s.xraySvc.SetToNeedRestart()
	}
}

func (s *XdriveService) upsertInbound(existingID int, in *model.Inbound) (int, error) {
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

func (s *XdriveService) deleteInbound(id int, tag string) {
	if id > 0 {
		_, _ = s.inboundSvc.DelInbound(id)
	}
	var rows []model.Inbound
	database.GetDB().Where("tag = ?", tag).Find(&rows)
	for _, in := range rows {
		_, _ = s.inboundSvc.DelInbound(in.Id)
	}
}

func (s *XdriveService) provision(spec *xdrive.Spec, sec *xdrive.Secret, enabled bool) error {
	sniffing := `{"enabled":false}`
	if spec.Role == xdrive.RoleExit {
		exitIn := &model.Inbound{
			Remark: "xdrive-exit", Enable: enabled, Listen: "127.0.0.1",
			Port: spec.ExitPort, Protocol: model.VLESS, Tag: spec.ExitInboundTag(),
			Settings:       spec.ExitInboundSettings(sec),
			StreamSettings: spec.ExitStreamSettings(sec),
			Sniffing:       sniffing, ExcludeFromSub: true,
		}
		id, err := s.upsertInbound(spec.ExitInboundID, exitIn)
		if err != nil {
			return fmt.Errorf("exit inbound: %w", err)
		}
		spec.ExitInboundID = id
		if err := s.mutateTemplate(func(tpl map[string]any) map[string]any {
			if enabled {
				return vlessreverse.UpsertRoutingRule(tpl, spec.ExitRoutingRule())
			}
			return vlessreverse.RemoveRoutingRule(tpl, spec.ExitInboundTag())
		}); err != nil {
			return err
		}
	} else {
		if spec.ForwardListen > 0 {
			fwdIn := &model.Inbound{
				Remark: "xdrive-fwd", Enable: enabled, Listen: "",
				Port: spec.ForwardListen, Protocol: model.Tunnel, Tag: spec.ForwardInboundTag(),
				Settings:       spec.ForwardInboundSettings(),
				StreamSettings: spec.ForwardStreamSettings(),
				Sniffing:       sniffing, ExcludeFromSub: true,
			}
			id, err := s.upsertInbound(spec.ForwardInboundID, fwdIn)
			if err != nil {
				return fmt.Errorf("forward inbound: %w", err)
			}
			spec.ForwardInboundID = id
		} else if spec.ForwardInboundID > 0 {
			s.deleteInbound(spec.ForwardInboundID, spec.ForwardInboundTag())
			spec.ForwardInboundID = 0
		}
		if err := s.mutateTemplate(func(tpl map[string]any) map[string]any {
			if enabled {
				tpl = vlessreverse.UpsertOutbound(tpl, spec.EntryOutboundJSON(sec))
				if spec.ForwardListen > 0 {
					return vlessreverse.UpsertRoutingRule(tpl, spec.EntryRoutingRule())
				}
				return vlessreverse.RemoveRoutingRule(tpl, spec.ForwardInboundTag())
			}
			tpl = vlessreverse.RemoveOutbound(tpl, spec.OutboundTag())
			return vlessreverse.RemoveRoutingRule(tpl, spec.ForwardInboundTag())
		}); err != nil {
			return err
		}
	}
	s.restartXray()
	return nil
}

func (s *XdriveService) cleanup(spec *xdrive.Spec) error {
	if spec.Role == xdrive.RoleExit {
		_ = s.mutateTemplate(func(tpl map[string]any) map[string]any {
			return vlessreverse.RemoveRoutingRule(tpl, spec.ExitInboundTag())
		})
		s.deleteInbound(spec.ExitInboundID, spec.ExitInboundTag())
	} else {
		_ = s.mutateTemplate(func(tpl map[string]any) map[string]any {
			tpl = vlessreverse.RemoveOutbound(tpl, spec.OutboundTag())
			return vlessreverse.RemoveRoutingRule(tpl, spec.ForwardInboundTag())
		})
		s.deleteInbound(spec.ForwardInboundID, spec.ForwardInboundTag())
	}
	s.restartXray()
	return nil
}

// ---- vlessenc generation ----

// pickVlessEncAuth prefers the mlkem768 auth, else the first complete pair.
func pickVlessEncAuth(auths []map[string]string) (encryption, decryption string, ok bool) {
	var first map[string]string
	for _, a := range auths {
		if a["encryption"] == "" || a["decryption"] == "" {
			continue
		}
		if first == nil {
			first = a
		}
		if a["id"] == "mlkem768" {
			return a["encryption"], a["decryption"], true
		}
	}
	if first != nil {
		return first["encryption"], first["decryption"], true
	}
	return "", "", false
}

func generateVlessEncPair() (encryption, decryption string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, xray.GetBinaryPath(), "vlessenc")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", "", fmt.Errorf("could not generate VLESS encryption pair with `xray vlessenc` (xray binary missing or too old, need >= %s): %w", xdrive.MinXrayVersion, err)
	}
	encryption, decryption, ok := pickVlessEncAuth(parseVlessEncAuths(out.String()))
	if !ok {
		return "", "", fmt.Errorf("could not generate VLESS encryption pair: `xray vlessenc` returned no usable pair (need xray >= %s)", xdrive.MinXrayVersion)
	}
	return encryption, decryption, nil
}

// ---- CRUD ----

func (s *XdriveService) Create(spec *xdrive.Spec, sec *xdrive.Secret) (*XdriveView, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if sec == nil {
		sec = &xdrive.Secret{}
	}
	sec.Trim()
	if !sec.HasGoogle() {
		return nil, fmt.Errorf("google credentials required: clientId, clientSecret and refreshToken")
	}
	if spec.Role == xdrive.RoleExit {
		// Easy setup: exit auto-generates uuid + vlessenc pair.
		if sec.UUID == "" {
			sec.UUID = uuid.NewString()
		}
		if sec.Encryption == "" || sec.Encryption == "none" ||
			sec.Decryption == "" || sec.Decryption == "none" {
			enc, dec, err := generateVlessEncPair()
			if err != nil {
				return nil, err
			}
			sec.Encryption, sec.Decryption = enc, dec
		}
	}
	if err := sec.Validate(); err != nil {
		if spec.Role == xdrive.RoleEntry {
			return nil, fmt.Errorf("%w (entry needs the full secret from the exit pairing code)", err)
		}
		return nil, err
	}
	if err := s.checkPorts(spec, 0); err != nil {
		return nil, err
	}
	row := &model.XdriveProfile{Enabled: true}
	if err := s.saveRow(row, spec, sec); err != nil {
		return nil, fmt.Errorf("save xdrive profile: %w", err)
	}
	if err := s.provision(spec, sec, true); err != nil {
		_ = s.cleanup(spec)
		_ = database.GetDB().Delete(&model.XdriveProfile{}, row.Id).Error
		return nil, err
	}
	if err := s.saveRow(row, spec, sec); err != nil {
		return nil, err
	}
	return s.view(row, spec, sec), nil
}

// mergeXdriveSecret fills empty fields of next from stored, so the
// panel can save edits without re-typing secrets.
func mergeXdriveSecret(stored, next *xdrive.Secret) *xdrive.Secret {
	if next == nil {
		return stored
	}
	merged := *next
	merged.Trim()
	if merged.UUID == "" {
		merged.UUID = stored.UUID
	}
	if merged.Encryption == "" {
		merged.Encryption = stored.Encryption
	}
	if merged.Decryption == "" {
		merged.Decryption = stored.Decryption
	}
	if merged.ClientID == "" {
		merged.ClientID = stored.ClientID
	}
	if merged.ClientSecret == "" {
		merged.ClientSecret = stored.ClientSecret
	}
	if merged.RefreshToken == "" {
		merged.RefreshToken = stored.RefreshToken
	}
	return &merged
}

func (s *XdriveService) Update(id int, spec *xdrive.Spec, sec *xdrive.Secret) (*XdriveView, error) {
	row, oldSpec, oldSec, err := s.row(id)
	if err != nil {
		return nil, err
	}
	// Ownership IDs survive edits; name/role change would orphan pieces.
	spec.ExitInboundID = oldSpec.ExitInboundID
	spec.ForwardInboundID = oldSpec.ForwardInboundID
	if spec.Name != oldSpec.Name {
		return nil, fmt.Errorf("profile name cannot be changed; delete and recreate")
	}
	if spec.Role != "" && spec.Role != oldSpec.Role {
		return nil, fmt.Errorf("profile role cannot be changed; delete and recreate")
	}
	spec.Role = oldSpec.Role
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	sec = mergeXdriveSecret(oldSec, sec)
	if err := sec.Validate(); err != nil {
		return nil, err
	}
	if err := s.checkPorts(spec, id); err != nil {
		return nil, err
	}
	if err := s.provision(spec, sec, row.Enabled); err != nil {
		return nil, err
	}
	if err := s.saveRow(row, spec, sec); err != nil {
		return nil, err
	}
	return s.view(row, spec, sec), nil
}

func (s *XdriveService) Delete(id int) error {
	row, spec, _, err := s.row(id)
	if err != nil {
		return err
	}
	_ = s.cleanup(spec)
	return database.GetDB().Delete(&model.XdriveProfile{}, row.Id).Error
}

func (s *XdriveService) ServiceAction(id int, action string) error {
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

// ---- pairing / credentials / export / logs ----

func (s *XdriveService) PairingCode(id int) (string, error) {
	_, spec, sec, err := s.row(id)
	if err != nil {
		return "", err
	}
	return xdrive.EncodePairing(spec, sec)
}

func (s *XdriveService) ImportPreview(code, name string) (*xdrive.Spec, *xdrive.Secret, error) {
	return xdrive.DecodePairing(strings.TrimSpace(code), name)
}

// TestCredentials checks Google credentials; empty fields fall back to
// the stored profile when profileId > 0. Credential failures come
// back as ok=false, not as an error. Detail is redacted.
func (s *XdriveService) TestCredentials(ctx context.Context, req XdriveTestCredentialsRequest) (*XdriveTestCredentialsResult, error) {
	clientID := strings.TrimSpace(req.ClientID)
	clientSecret := strings.TrimSpace(req.ClientSecret)
	refreshToken := strings.TrimSpace(req.RefreshToken)
	folderID := strings.TrimSpace(req.FolderID)
	if req.ProfileID > 0 && (clientID == "" || clientSecret == "" || refreshToken == "" || folderID == "") {
		_, spec, sec, err := s.row(req.ProfileID)
		if err != nil {
			return nil, err
		}
		if clientID == "" {
			clientID = sec.ClientID
		}
		if clientSecret == "" {
			clientSecret = sec.ClientSecret
		}
		if refreshToken == "" {
			refreshToken = sec.RefreshToken
		}
		if folderID == "" {
			folderID = spec.FolderID
		}
	}
	name, err := xdrive.TestCredentials(ctx, clientID, clientSecret, refreshToken, folderID)
	if err != nil {
		return &XdriveTestCredentialsResult{Ok: false, Detail: err.Error()}, nil
	}
	return &XdriveTestCredentialsResult{
		Ok: true, FolderName: name,
		Detail: "google credentials ok, folder \"" + name + "\" reachable",
	}, nil
}

// Test checks stored credentials plus xray running/version. Detail
// never contains secrets.
func (s *XdriveService) Test(ctx context.Context, id int) (string, error) {
	row, spec, sec, err := s.row(id)
	if err != nil {
		return "", err
	}
	if !row.Enabled {
		return "", fmt.Errorf("profile is stopped")
	}
	name, err := xdrive.TestCredentials(ctx, sec.ClientID, sec.ClientSecret, sec.RefreshToken, spec.FolderID)
	if err != nil {
		return "", err
	}
	version := s.xrayVersion()
	ok, detail := xdriveXrayOK(version)
	running := s.xraySvc.IsXrayRunning()
	parts := []string{
		"google credentials ok, folder \"" + name + "\" reachable",
		detail,
		"xray running: " + strconv.FormatBool(running),
	}
	if spec.Role == xdrive.RoleExit {
		parts = append(parts, fmt.Sprintf("exit inbound id=%d listen 127.0.0.1:%d", spec.ExitInboundID, spec.ExitPort))
	} else {
		parts = append(parts, fmt.Sprintf("entry outbound %s, forwardListen=%d -> %s:%d",
			spec.OutboundTag(), spec.ForwardListen, spec.TargetHost, spec.TargetPort))
	}
	if !ok || !running {
		parts = append(parts, "warning: tunnel will not carry traffic until xray is running and >= "+xdrive.MinXrayVersion)
	}
	return strings.Join(parts, "; "), nil
}

// PcConfig exports the standalone client JSON (kind pc|android).
// Secret-bearing: caller must send no-store.
func (s *XdriveService) PcConfig(id int, kind string, socksPort int) (*XdrivePcConfig, error) {
	_, spec, sec, err := s.row(id)
	if err != nil {
		return nil, err
	}
	if kind == "" {
		kind = "pc"
	}
	if kind != "pc" && kind != "android" {
		return nil, fmt.Errorf("kind must be pc or android")
	}
	if socksPort == 0 {
		socksPort = xdrive.DefaultSocksPort
	}
	if socksPort < 1 || socksPort > 65535 {
		return nil, fmt.Errorf("socksPort must be 1-65535")
	}
	content, err := spec.ClientConfigJSON(sec, socksPort)
	if err != nil {
		return nil, err
	}
	instructions := fmt.Sprintf(
		"Save as xdrive-%s-%s.json and run with Xray >= %s: xray run -c xdrive-%s-%s.json, then use SOCKS5 127.0.0.1:%d. Keep this file secret: it contains the Google credentials.",
		spec.Name, kind, xdrive.MinXrayVersion, spec.Name, kind, socksPort)
	if kind == "android" {
		instructions = fmt.Sprintf(
			"Import as a custom/full Xray config (not a share link). Warning: the Android app core must support xdrive transport, VLESS encryption (vlessenc) and mux, Xray >= %s; older cores will refuse this config. SOCKS inbound is 127.0.0.1:%d. Keep this file secret: it contains the Google credentials.",
			xdrive.MinXrayVersion, socksPort)
	}
	return &XdrivePcConfig{
		FileName:     "xdrive-" + spec.Name + "-" + kind + ".json",
		Content:      content,
		Instructions: instructions,
	}, nil
}

func maskFolderID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) <= 4 {
		return "…"
	}
	return "…" + id[len(id)-4:]
}

// Logs returns redacted status lines. Never secrets.
func (s *XdriveService) Logs(id int) (string, error) {
	row, spec, _, err := s.row(id)
	if err != nil {
		return "", err
	}
	st := s.status(row, spec)
	version := s.xrayVersion()
	ok, _ := xdriveXrayOK(version)
	lines := []string{
		fmt.Sprintf("profile %s role=%s enabled=%v", spec.Name, spec.Role, row.Enabled),
		fmt.Sprintf("folderId=%s alpn=%s eagerWindowMs=%d address=%s serverName=%s",
			maskFolderID(spec.FolderID), spec.ALPN, spec.EagerWindowMs, spec.Address, spec.ServerName),
		fmt.Sprintf("exitPort=%d forwardListen=%d target=%s:%d",
			spec.ExitPort, spec.ForwardListen, spec.TargetHost, spec.TargetPort),
		fmt.Sprintf("provisioned exitInboundId=%d forwardInboundId=%d outboundTag=%s",
			spec.ExitInboundID, spec.ForwardInboundID, spec.OutboundTag()),
		"status: " + st.Detail,
		fmt.Sprintf("xray running=%v version=%q ok=%v (min %s)",
			s.xraySvc.IsXrayRunning(), version, ok, xdrive.MinXrayVersion),
	}
	return strings.Join(lines, "\n"), nil
}

// Reconcile re-provisions all profiles on panel start (idempotent).
func (s *XdriveService) Reconcile() {
	var rows []model.XdriveProfile
	if database.GetDB().Find(&rows).Error != nil {
		return
	}
	for i := range rows {
		_, spec, sec, err := s.row(rows[i].Id)
		if err != nil {
			continue
		}
		if err := s.provision(spec, sec, rows[i].Enabled); err == nil {
			_ = s.saveRow(&rows[i], spec, sec)
		}
	}
}
