package exttunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Runner abstracts systemctl/journalctl/binary exec for tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

type Manager struct {
	UnitDir string
	Runner  Runner
	// BinaryOverride for tests (kind -> path); empty = real paths.
	BinaryOverride map[string]string
	ConfigDirFn    func(kind string) string
}

func NewManager() *Manager {
	return &Manager{UnitDir: "/etc/systemd/system", Runner: execRunner{}}
}

func (m *Manager) binary(kind string) string {
	if m.BinaryOverride != nil && m.BinaryOverride[kind] != "" {
		return m.BinaryOverride[kind]
	}
	return Binary(kind)
}

func (m *Manager) configDir(kind string) string {
	if m.ConfigDirFn != nil {
		return m.ConfigDirFn(kind)
	}
	return ConfigDir(kind)
}

func (m *Manager) Installed(kind string) bool {
	_, err := os.Stat(m.binary(kind))
	return err == nil
}

func (m *Manager) Version(ctx context.Context, kind string) string {
	out, err := m.Runner.Run(ctx, m.binary(kind), "--version")
	if err != nil {
		out, err = m.Runner.Run(ctx, m.binary(kind), "-version")
		if err != nil {
			return ""
		}
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "v"))
}

func (m *Manager) cfgPath(spec *Spec) string {
	ext := ".toml"
	if spec.Kind == KindWat {
		ext = ".yml"
	}
	return filepath.Join(m.configDir(spec.Kind), spec.Name+ext)
}

// Apply writes config 0600 (+ wat key file), unit, reload, start.
func (m *Manager) Apply(ctx context.Context, spec *Spec, sec *Secret, start bool) error {
	if !m.Installed(spec.Kind) {
		menu := "36"
		env := "XUI_INSTALL_WATTUNNEL=true"
		if spec.Kind == KindRakhsh {
			menu = "37"
			env = "XUI_INSTALL_RAKHSH=true"
		}
		return fmt.Errorf("%s binary is not installed; run x-ui menu %s or reinstall with %s", spec.Kind, menu, env)
	}
	config, err := RenderConfig(spec, sec)
	if err != nil {
		return err
	}
	// Point wat key-file at panel config dir (tests may override).
	if spec.Kind == KindWat {
		config = strings.Replace(config, keyFile(spec.Name),
			filepath.Join(m.configDir(spec.Kind), spec.Name+".key"), 1)
	}
	dir := m.configDir(spec.Kind)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if spec.Kind == KindWat {
		kf := filepath.Join(dir, spec.Name+".key")
		if err := os.WriteFile(kf, []byte(sec.Key+"\n"), 0o600); err != nil {
			return err
		}
		_ = os.Chmod(kf, 0o600)
	}
	if err := os.WriteFile(m.cfgPath(spec), []byte(config), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(m.cfgPath(spec), 0o600)
	// Rakhsh has a real config checker; gate restart on it.
	if spec.Kind == KindRakhsh {
		if out, err := m.Runner.Run(ctx, m.binary(spec.Kind), "check", "-c", m.cfgPath(spec)); err != nil {
			return fmt.Errorf("rakhsh check failed: %s", strings.TrimSpace(RedactLogs(out)))
		}
	}
	if err := os.MkdirAll(m.UnitDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(m.UnitDir, UnitName(spec.Kind, spec.Name)),
		[]byte(m.unitText(spec)), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	if err := m.systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if start {
		if err := m.systemctl(ctx, "enable", UnitName(spec.Kind, spec.Name)); err != nil {
			return err
		}
		return m.systemctl(ctx, "restart", UnitName(spec.Kind, spec.Name))
	}
	return nil
}

func (m *Manager) unitText(spec *Spec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\nDescription=%s %s %s (managed by x-ui panel)\n", spec.Kind, spec.Role, spec.Name)
	b.WriteString("After=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n")
	if spec.Kind == KindWat {
		fmt.Fprintf(&b, "ExecStart=%s -config %s\n", m.binary(spec.Kind), m.cfgPath(spec))
	} else {
		fmt.Fprintf(&b, "ExecStart=%s run -c %s\n", m.binary(spec.Kind), m.cfgPath(spec))
	}
	b.WriteString("Restart=always\nRestartSec=3\nTimeoutStopSec=10\nUMask=0077\n")
	b.WriteString("LimitNOFILE=1048576\nLimitCORE=0\nMemoryMax=512M\n")
	b.WriteString("LogRateLimitIntervalSec=30s\nLogRateLimitBurst=200\n")
	b.WriteString("NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=read-only\n")
	fmt.Fprintf(&b, "ReadWritePaths=%s /run\n", m.configDir(spec.Kind))
	caps := "CAP_NET_BIND_SERVICE"
	raw := spec.FakeSNI != ""
	for _, t := range spec.Transports {
		if RawTransport(spec.Kind, t) {
			raw = true
		}
	}
	if raw {
		caps += " CAP_NET_RAW CAP_NET_ADMIN"
	}
	fmt.Fprintf(&b, "CapabilityBoundingSet=%s\nAmbientCapabilities=%s\n", caps, caps)
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

func (m *Manager) ServiceAction(ctx context.Context, kind, name, action string) error {
	switch action {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("unknown action %q", action)
	}
	if action == "start" {
		_ = m.systemctl(ctx, "enable", UnitName(kind, name))
	}
	return m.systemctl(ctx, action, UnitName(kind, name))
}

func (m *Manager) Remove(ctx context.Context, kind, name string) error {
	_ = m.systemctl(ctx, "disable", "--now", UnitName(kind, name))
	_ = os.Remove(filepath.Join(m.UnitDir, UnitName(kind, name)))
	ext := ".toml"
	if kind == KindWat {
		ext = ".yml"
	}
	_ = os.Remove(filepath.Join(m.configDir(kind), name+ext))
	_ = os.Remove(filepath.Join(m.configDir(kind), name+".key"))
	return m.systemctl(ctx, "daemon-reload")
}

func (m *Manager) systemctl(ctx context.Context, args ...string) error {
	out, err := m.Runner.Run(ctx, "systemctl", args...)
	if err != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

func (m *Manager) ServiceState(ctx context.Context, kind, name string) string {
	out, err := m.Runner.Run(ctx, "systemctl", "is-active", UnitName(kind, name))
	state := strings.TrimSpace(out)
	if state == "" {
		_ = err
		return "unknown"
	}
	return state
}

var secretLikeRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)

func RedactLogs(s string) string {
	return secretLikeRe.ReplaceAllString(s, "[redacted]")
}

func (m *Manager) Logs(ctx context.Context, kind, name string, lines int) (string, error) {
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	out, err := m.Runner.Run(ctx, "journalctl", "-u", UnitName(kind, name),
		"-n", fmt.Sprint(lines), "--no-pager", "-o", "short-iso")
	if err != nil {
		return "", fmt.Errorf("journalctl: %s", strings.TrimSpace(out))
	}
	return RedactLogs(out), nil
}

type Status struct {
	Service   string  `json:"service"`
	Installed bool    `json:"installed"`
	Healthy   bool    `json:"healthy"`
	Detail    string  `json:"detail,omitempty"`
	RAMMB     float64 `json:"ramMb,omitempty"`
	CPUPct    float64 `json:"cpuPct,omitempty"`
	LanesUp   int     `json:"lanesUp,omitempty"`
	LanesWant int     `json:"lanesWant,omitempty"`
}

func (m *Manager) Status(ctx context.Context, spec *Spec) *Status {
	st := &Status{
		Service:   m.ServiceState(ctx, spec.Kind, spec.Name),
		Installed: m.Installed(spec.Kind),
	}
	if !st.Installed {
		st.Detail = spec.Kind + " binary not installed"
		return st
	}
	if st.Service != "active" {
		st.Detail = "service " + st.Service
		return st
	}
	st.RAMMB, st.CPUPct = m.resourceUse(ctx, spec)
	if spec.Kind == KindWat {
		ok, detail := watStats(ctx, spec.MetricsPort)
		st.Healthy, st.Detail = ok, detail
	} else {
		ok, detail, up, want, ram, cpu := m.rakhshStatus(ctx, spec)
		st.Healthy, st.Detail, st.LanesUp, st.LanesWant = ok, detail, up, want
		if ram > 0 {
			st.RAMMB = ram
		}
		if cpu > 0 {
			st.CPUPct = cpu
		}
	}
	return st
}

func (m *Manager) resourceUse(ctx context.Context, spec *Spec) (ramMB, cpuPct float64) {
	out, err := m.Runner.Run(ctx, "systemctl", "show", UnitName(spec.Kind, spec.Name),
		"-p", "MemoryCurrent", "-p", "CPUUsageNSec")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if k == "MemoryCurrent" && n > 0 && n < 1e15 {
			ramMB = n / 1048576
		}
	}
	return ramMB, 0
}

func watStats(ctx context.Context, port int) (bool, string) {
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/stats", port), nil)
	if err != nil {
		return false, err.Error()
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, "metrics unreachable (starting or carrier down)"
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	var parsed struct {
		Alive       bool    `json:"alive"`
		LastRxAgeMs float64 `json:"last_rx_age_ms"`
		SrttMs      float64 `json:"srtt_ms"`
		LossPct     float64 `json:"loss_pct"`
		Streams     int     `json:"streams"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return resp.StatusCode == http.StatusOK, "metrics answering"
	}
	if parsed.Alive {
		return true, fmt.Sprintf("alive, rtt %.0fms loss %.1f%% streams %d",
			parsed.SrttMs, parsed.LossPct, parsed.Streams)
	}
	return false, "waiting for peer (no traffic yet)"
}

func (m *Manager) rakhshStatus(ctx context.Context, spec *Spec) (bool, string, int, int, float64, float64) {
	out, err := m.Runner.Run(ctx, m.binary(KindRakhsh), "status", "--json",
		"--socket", controlSocket(spec.Name))
	if err != nil {
		return false, "status socket unreachable (starting or carrier down)", 0, 0, 0, 0
	}
	var parsed struct {
		LanesUp     int     `json:"lanes_up"`
		TargetLanes int     `json:"target_lanes"`
		RssMB       float64 `json:"rss_mb"`
		CPUPct      float64 `json:"cpu_pct"`
		Carrier     string  `json:"carrier"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return false, "status parse failed", 0, 0, 0, 0
	}
	if parsed.LanesUp > 0 {
		return true, fmt.Sprintf("lanes %d/%d up", parsed.LanesUp, parsed.TargetLanes),
			parsed.LanesUp, parsed.TargetLanes, parsed.RssMB, parsed.CPUPct
	}
	return false, "waiting for peer (0 lanes up)", 0, parsed.TargetLanes, parsed.RssMB, parsed.CPUPct
}

// Test runs upstream speedtest on entry; exit reports status.
func (m *Manager) Test(ctx context.Context, spec *Spec) (string, error) {
	st := m.Status(ctx, spec)
	if !st.Installed || st.Service != "active" {
		return "", errors.New(st.Detail)
	}
	if spec.Role != RoleEntry {
		return st.Detail, nil
	}
	if spec.Kind == KindWat {
		reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet,
			fmt.Sprintf("http://127.0.0.1:%d/speedtest?dir=down&mb=5&streams=4", spec.MetricsPort), nil)
		if err != nil {
			return "", err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("wattunnel speedtest failed: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return "speedtest: " + strings.TrimSpace(RedactLogs(string(body))), nil
	}
	out, err := m.Runner.Run(ctx, m.binary(KindRakhsh), "speedtest", "--json",
		"--socket", controlSocket(spec.Name))
	if err != nil {
		return "", fmt.Errorf("rakhsh speedtest failed: %s", strings.TrimSpace(RedactLogs(out)))
	}
	return "speedtest: " + strings.TrimSpace(RedactLogs(out)), nil
}
