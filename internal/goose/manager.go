package goose

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Manager writes configs/units and drives systemd, mirroring the
// EZTunnel manager. Binaries are separate unmodified upstream builds.
type Manager struct {
	ConfigDir string // default /etc/goose/profiles
	UnitDir   string // default /etc/systemd/system
}

func NewManager() *Manager {
	return &Manager{ConfigDir: "/etc/goose/profiles", UnitDir: "/etc/systemd/system"}
}

func (m *Manager) binary(role string) string {
	if role == RoleExit {
		return ServerBinary
	}
	return ClientBinary
}

func (m *Manager) Installed() (client, server bool) {
	_, errC := os.Stat(ClientBinary)
	_, errS := os.Stat(ServerBinary)
	return errC == nil, errS == nil
}

// Version returns the installed binary version, if any.
func (m *Manager) Version(ctx context.Context) string {
	for _, bin := range []string{ServerBinary, ClientBinary} {
		out, err := exec.CommandContext(ctx, bin, "-version").Output()
		if err == nil {
			if v := strings.TrimSpace(string(out)); v != "" {
				return strings.TrimPrefix(v, "v")
			}
		}
	}
	return ""
}

func (m *Manager) configPath(name string) string {
	return filepath.Join(m.ConfigDir, name+".json")
}

func (m *Manager) unitName(name string) string { return "goose-" + name + ".service" }

// Apply writes config (0600) + unit, reloads systemd, optionally
// enables+restarts the profile.
func (m *Manager) Apply(ctx context.Context, spec *Spec, key string, start bool) error {
	if _, err := os.Stat(m.binary(spec.Role)); err != nil {
		return errors.New("goose binaries are not installed; run x-ui menu 34 or reinstall with XUI_INSTALL_GOOSE=true")
	}
	config, err := spec.ConfigJSON(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w (panel service needs write access; see x-ui menu 34)", m.ConfigDir, err)
	}
	if err := os.WriteFile(m.configPath(spec.Name), config, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(m.configPath(spec.Name), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(m.UnitDir, m.unitName(spec.Name)), []byte(m.unitText(spec)), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w (panel service needs write access; see x-ui menu 34)", err)
	}
	if err := m.systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if start {
		if err := m.systemctl(ctx, "enable", m.unitName(spec.Name)); err != nil {
			return err
		}
		return m.systemctl(ctx, "restart", m.unitName(spec.Name))
	}
	return nil
}

func (m *Manager) unitText(spec *Spec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\nDescription=GooseRelay %s %s (managed by x-ui panel)\n", spec.Role, spec.Name)
	b.WriteString("After=network-online.target\nWants=network-online.target\n\n")
	b.WriteString("[Service]\nType=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s -config %s\n", m.binary(spec.Role), m.configPath(spec.Name))
	b.WriteString("Restart=always\nRestartSec=3\nTimeoutStopSec=10\nUMask=0077\n")
	b.WriteString("LimitNOFILE=1048576\nLimitCORE=0\n")
	b.WriteString("NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=read-only\n")
	fmt.Fprintf(&b, "ReadOnlyPaths=%s\n", m.ConfigDir)
	b.WriteString("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n")
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

func (m *Manager) ServiceAction(ctx context.Context, name, action string) error {
	switch action {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("unknown action %q", action)
	}
	if action == "start" {
		_ = m.systemctl(ctx, "enable", m.unitName(name))
	}
	return m.systemctl(ctx, action, m.unitName(name))
}

func (m *Manager) Remove(ctx context.Context, name string) error {
	_ = m.systemctl(ctx, "disable", "--now", m.unitName(name))
	_ = os.Remove(filepath.Join(m.UnitDir, m.unitName(name)))
	_ = os.Remove(m.configPath(name))
	return m.systemctl(ctx, "daemon-reload")
}

func (m *Manager) systemctl(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

func (m *Manager) ServiceState(ctx context.Context, name string) string {
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", m.unitName(name)).Output()
	state := strings.TrimSpace(string(out))
	if err != nil && state == "" {
		return "unknown"
	}
	if state == "" {
		return "unknown"
	}
	return state
}

var secretLikeRe = regexp.MustCompile(`[A-Za-z0-9_-]{24,}`)

// RedactLogs strips long token-like strings (keys, deployment IDs)
// from journal output before it reaches the API.
func RedactLogs(s string) string {
	return secretLikeRe.ReplaceAllString(s, "[redacted]")
}

func (m *Manager) Logs(ctx context.Context, name string, lines int) (string, error) {
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	out, err := exec.CommandContext(ctx, "journalctl", "-u", m.unitName(name),
		"-n", fmt.Sprint(lines), "--no-pager", "-o", "short-iso").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("journalctl: %s", strings.TrimSpace(string(out)))
	}
	return RedactLogs(string(out)), nil
}

// Status is the live health view for one profile.
type Status struct {
	Service      string `json:"service"`
	Installed    bool   `json:"installed"`
	Healthy      bool   `json:"healthy"`
	Detail       string `json:"detail,omitempty"`
	ForwardState string `json:"forwardState,omitempty"` // entry fixed forward: listening|off|error
	StatsLine    string `json:"statsLine,omitempty"`    // last upstream [stats] line, redacted
}

func (m *Manager) Status(ctx context.Context, spec *Spec) *Status {
	client, server := m.Installed()
	installed := client
	if spec.Role == RoleExit {
		installed = server
	}
	st := &Status{Service: m.ServiceState(ctx, spec.Name), Installed: installed}
	if !installed {
		st.Detail = "goose binary not installed (x-ui menu 34)"
		return st
	}
	if st.Service != "active" {
		st.Detail = "service " + st.Service
		return st
	}
	if spec.Role == RoleExit {
		ok, detail := m.healthz(ctx, spec.ServerPort)
		st.Healthy, st.Detail = ok, detail
	} else {
		ok, detail := SocksReachable(ctx, spec.SocksPort)
		st.Healthy, st.Detail = ok, detail
	}
	if logs, err := m.Logs(ctx, spec.Name, 60); err == nil {
		st.StatsLine = lastStatsLine(logs)
	}
	return st
}

func lastStatsLine(logs string) string {
	lines := strings.Split(logs, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], "[stats]") {
			return strings.TrimSpace(lines[i])
		}
	}
	return ""
}

func (m *Manager) healthz(ctx context.Context, port int) (bool, string) {
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	url := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return false, err.Error()
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, "healthz unreachable: " + err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("healthz HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		OK       bool   `json:"ok"`
		Version  string `json:"version"`
		Protocol int    `json:"protocol"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && parsed.OK {
		return true, fmt.Sprintf("healthz ok, goose %s protocol %d", parsed.Version, parsed.Protocol)
	}
	return true, "healthz ok"
}

// SocksReachable does a SOCKS5 no-auth greeting against the entry
// client listener. It does not consume Apps Script quota.
func SocksReachable(ctx context.Context, port int) (bool, string) {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false, "SOCKS5 unreachable: " + err.Error()
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false, err.Error()
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return false, "SOCKS5 greeting failed"
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		return false, "SOCKS5 greeting rejected"
	}
	return true, fmt.Sprintf("SOCKS5 listening on 127.0.0.1:%d", port)
}
