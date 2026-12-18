package eztunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Manager writes configs/units and drives systemd. Paths follow
// upstream layout so upstream tooling still recognizes tunnels.
type Manager struct {
	ConfigDir string // default /etc/eztunnel/tunnels
	UnitDir   string // default /etc/systemd/system
	Binary    string // default BinaryPath
}

func NewManager() *Manager {
	return &Manager{
		ConfigDir: "/etc/eztunnel/tunnels",
		UnitDir:   "/etc/systemd/system",
		Binary:    BinaryPath,
	}
}

func (m *Manager) Installed() bool {
	_, err := os.Stat(m.Binary)
	return err == nil
}

// Version returns the installed binary version, if any.
func (m *Manager) Version(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, m.Binary, "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(string(out), "eztunnel "))
}

func (m *Manager) configPath(name string) string {
	return filepath.Join(m.ConfigDir, name+".json")
}

func (m *Manager) unitName(name string) string {
	return "eztunnel-" + name + ".service"
}

func (m *Manager) controlSocket(name string) string {
	return filepath.Join("/run", "eztunnel-"+name, "control.sock")
}

// Apply writes config (0600) + unit, reloads systemd, and
// optionally enables+restarts the tunnel.
func (m *Manager) Apply(ctx context.Context, spec *Spec, key string, start bool) error {
	config, err := spec.ConfigJSON(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w (panel service needs write access; see x-ui menu 33)", m.ConfigDir, err)
	}
	if err := os.WriteFile(m.configPath(spec.Name), config, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(m.configPath(spec.Name), 0o600); err != nil {
		return err
	}
	unit := m.unitText(spec)
	if err := os.WriteFile(filepath.Join(m.UnitDir, m.unitName(spec.Name)), []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w (panel service needs write access; see x-ui menu 33)", err)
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

// unitText mirrors the upstream unit (sandboxing, control socket),
// adapted: panel tunnels always run as root because raw/TUN
// carriers need it and the panel itself is root-managed.
func (m *Manager) unitText(spec *Spec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\nDescription=EZTunnel %s (managed by x-ui panel)\n", spec.Name)
	b.WriteString("After=network-online.target\nWants=network-online.target\n\n")
	b.WriteString("[Service]\nType=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s --config %s\n", m.Binary, m.configPath(spec.Name))
	b.WriteString("Restart=always\nRestartSec=3\nTimeoutStopSec=10\nUMask=0077\n")
	b.WriteString("LimitNOFILE=1048576\nLimitCORE=0\n")
	b.WriteString("Environment=RUST_LOG=info\n")
	fmt.Fprintf(&b, "Environment=EZTUNNEL_CONTROL=%s\n", m.controlSocket(spec.Name))
	fmt.Fprintf(&b, "RuntimeDirectory=eztunnel-%s\nRuntimeDirectoryMode=0700\n", spec.Name)
	b.WriteString("NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=read-only\n")
	// Config dir read-only; runtime dir writable by systemd.
	fmt.Fprintf(&b, "ReadOnlyPaths=%s\n", m.ConfigDir)
	carriers := spec.EnabledCarriers()
	raw := false
	for _, c := range carriers {
		if isRawTransport(c.Transport) {
			raw = true
		}
	}
	tun := spec.Carry == CarryTun || spec.Carry == CarryTunPorts || carriers[0].Transport == "raw-tun"
	if raw || tun {
		b.WriteString("CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n")
		b.WriteString("AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n")
	} else {
		b.WriteString("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n")
		b.WriteString("AmbientCapabilities=CAP_NET_BIND_SERVICE\n")
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

// ServiceAction runs start|stop|restart for a tunnel.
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

// Remove stops the tunnel and deletes unit + config.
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

// ServiceState returns active|inactive|failed|unknown.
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

// Logs returns recent journal lines for the tunnel unit.
func (m *Manager) Logs(ctx context.Context, name string, lines int) (string, error) {
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	out, err := exec.CommandContext(ctx, "journalctl", "-u", m.unitName(name),
		"-n", fmt.Sprint(lines), "--no-pager", "-o", "short-iso").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("journalctl: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Status queries systemd + the control socket.
func (m *Manager) Status(ctx context.Context, spec *Spec) *Status {
	service := m.ServiceState(ctx, spec.Name)
	var reply []byte
	if service == "active" {
		reply = m.controlStatus(ctx, spec.Name)
	}
	return ParseStatus(spec, service, m.Installed(), reply)
}

func (m *Manager) controlStatus(ctx context.Context, name string) []byte {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", m.controlSocket(name))
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req, _ := json.Marshal(map[string]string{"cmd": "status"})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		return nil
	}
	buf := make([]byte, 64*1024)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return nil
	}
	return buf[:n]
}

// CheckConfig runs upstream --check on a temp copy of the config.
func (m *Manager) CheckConfig(ctx context.Context, spec *Spec, key string) error {
	if !m.Installed() {
		return errors.New("eztunnel binary is not installed; run x-ui menu 33 or reinstall with XUI_INSTALL_EZTUNNEL=true")
	}
	config, err := spec.ConfigJSON(key)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "eztunnel-check-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(config); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, m.Binary, "--config", tmp.Name(), "--check").CombinedOutput()
	if err != nil {
		return fmt.Errorf("eztunnel --check: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
