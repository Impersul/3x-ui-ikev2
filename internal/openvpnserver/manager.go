package openvpnserver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ErrNotInstalled means the openvpn binary is absent; the panel shows
// install help.
var ErrNotInstalled = errors.New("openvpn: OpenVPN is not installed on this server")

// Runner runs one external command; tests substitute a fake.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

func execRunner(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// Manager owns the panel-generated OpenVPN files and service control.
type Manager struct {
	ServerDir string // default /etc/openvpn/server
	DataDir   string // panel-private dir holding the CA key + tls-crypt key
	Run       Runner
	// ProcIPForward overrides the ip_forward sysctl path in tests.
	ProcIPForward string
	// ManagementAddr overrides the management interface address in tests.
	ManagementAddr string
	// MgmtDial overrides management-interface dialing in tests.
	MgmtDial func(ctx context.Context, addr string) (net.Conn, error)

	mu         sync.Mutex
	state      reconcileState
	appliedFP  string
	desired    *Instance
	counters   map[counterKey]Session
	networkErr error
}

type reconcileState int

const (
	stateUnknown reconcileState = iota
	stateApplied
	stateRemoved
)

func (m *Manager) runner() Runner {
	if m.Run != nil {
		return m.Run
	}
	return execRunner
}

func (m *Manager) serverDir() string {
	if m.ServerDir != "" {
		return m.ServerDir
	}
	return "/etc/openvpn/server"
}

func (m *Manager) files() ServerFiles { return FilesIn(m.serverDir()) }

func (m *Manager) certPaths() CertPaths {
	return CertPaths{
		CACert:     filepath.Join(m.DataDir, "openvpn-ca.pem"),
		CAKey:      filepath.Join(m.DataDir, "openvpn-ca-key.pem"),
		ServerCert: filepath.Join(m.DataDir, "openvpn-server.pem"),
		ServerKey:  filepath.Join(m.DataDir, "openvpn-server-key.pem"),
		TLSCrypt:   filepath.Join(m.DataDir, "openvpn-tls-crypt.key"),
	}
}

func copyFile(src, dst string, perm os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	return os.WriteFile(dst, data, perm)
}

func writeManaged(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

// checkInstalled verifies the openvpn binary exists. `openvpn --version`
// prints the banner; some builds exit non-zero after printing, so the
// banner is what counts.
func (m *Manager) checkInstalled(ctx context.Context) (string, error) {
	out, err := m.runner()(ctx, "openvpn", "--version")
	if err != nil && isNotFound(err) {
		return "", ErrNotInstalled
	}
	version := ""
	if match := versionRe.FindStringSubmatch(out); match != nil {
		version = match[1]
	}
	if err != nil && version == "" && out == "" {
		return "", ErrNotInstalled
	}
	return version, nil
}

var versionRe = regexp.MustCompile(`OpenVPN ([0-9][^\s]*)`)

// unitCandidates in preference order. The Debian/Ubuntu template
// openvpn-server@ reads /etc/openvpn/server/<name>.conf; the older
// openvpn@ template and the plain openvpn unit read /etc/openvpn/<name>.conf,
// so Apply mirrors the config there when a fallback unit wins.
var unitCandidates = []string{"openvpn-server@x-ui-openvpn", "openvpn@x-ui-openvpn", "openvpn"}

func (m *Manager) detectUnit(ctx context.Context) string {
	for _, unit := range unitCandidates {
		if _, err := m.runner()(ctx, "systemctl", "cat", unit); err == nil {
			return unit
		}
	}
	return ""
}

// fallbackConfigPath is where the openvpn@ / openvpn units look, or ""
// for the preferred openvpn-server@ template.
func (m *Manager) fallbackConfigPath(unit string) string {
	if unit == "" || unit == unitCandidates[0] {
		return ""
	}
	return filepath.Join(filepath.Dir(m.serverDir()), "x-ui-openvpn.conf")
}

// Apply regenerates certs/config/users from the inbound and restarts the
// daemon. OpenVPN has no safe live-reload for auth/config changes, so a
// restart (dropping current sessions) is the honest reload.
func (m *Manager) Apply(ctx context.Context, s Settings, port int, clients []Client) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if _, err := m.checkInstalled(ctx); err != nil {
		return err
	}
	paths := m.certPaths()
	if _, err := EnsureCerts(paths, s.ServerAddress, ""); err != nil {
		return err
	}
	tlsCrypt, err := EnsureTLSCryptKey(paths.TLSCrypt)
	if err != nil {
		return err
	}
	files := m.files()
	if err := copyFile(paths.CACert, files.CACert, 0o644); err != nil {
		return err
	}
	if err := copyFile(paths.ServerCert, files.ServerCert, 0o644); err != nil {
		return err
	}
	if err := copyFile(paths.ServerKey, files.ServerKey, 0o600); err != nil {
		return err
	}
	if err := writeManaged(files.TLSCrypt, []byte(tlsCrypt), 0o600); err != nil {
		return err
	}
	users, err := RenderUsersFile(clients)
	if err != nil {
		return err
	}
	// Hashed credentials and the verify script stay root-only; the daemon
	// runs as root (see RenderServerConfig), so it can still read/exec them.
	if err := writeManaged(files.Users, []byte(users), 0o600); err != nil {
		return err
	}
	if err := writeManaged(files.AuthScript, []byte(AuthScript(files.Users)), 0o700); err != nil {
		return err
	}
	conf, err := RenderServerConfig(s, port, files)
	if err != nil {
		return err
	}
	if err := writeManaged(files.Config, []byte(conf), 0o600); err != nil {
		return err
	}
	unit := m.detectUnit(ctx)
	if unit == "" {
		return fmt.Errorf("openvpn: no systemd unit found (tried %s)", strings.Join(unitCandidates, ", "))
	}
	if fallback := m.fallbackConfigPath(unit); fallback != "" {
		if err := writeManaged(fallback, []byte(conf), 0o600); err != nil {
			return err
		}
	}
	return m.systemctl(ctx, "restart", unit)
}

// Remove deletes the generated config/users/script and stops the unit,
// dropping all clients. Certs and the tls-crypt key stay in the panel
// data dir so re-enabling does not invalidate issued profiles.
func (m *Manager) Remove(ctx context.Context) error {
	files := m.files()
	for _, path := range []string{files.Config, files.Users, files.AuthScript, files.Status, files.IPPool} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if fallback := m.fallbackConfigPath(unitCandidates[1]); fallback != "" {
		_ = os.Remove(fallback)
	}
	if _, err := m.checkInstalled(ctx); err != nil {
		return err
	}
	unit := m.detectUnit(ctx)
	if unit == "" {
		return nil
	}
	return m.systemctl(ctx, "stop", unit)
}

// CAPEM returns the CA certificate, creating it on first use.
func (m *Manager) CAPEM(s Settings) ([]byte, error) {
	return EnsureCerts(m.certPaths(), s.ServerAddress, "")
}

// TLSCryptKey returns the static key, creating it on first use.
func (m *Manager) TLSCryptKey() (string, error) {
	return EnsureTLSCryptKey(m.certPaths().TLSCrypt)
}

func (m *Manager) systemctl(ctx context.Context, action, unit string) error {
	out, err := m.runner()(ctx, "systemctl", action, unit)
	if err != nil {
		if isNotFound(err) {
			return ErrNotInstalled
		}
		return fmt.Errorf("systemctl %s %s: %w: %s", action, unit, err, strings.TrimSpace(out))
	}
	return nil
}

// Sessions lists connected clients from the status file. A missing file
// (daemon never started) means no sessions, not an error.
func (m *Manager) Sessions(_ context.Context) ([]Session, error) {
	data, err := os.ReadFile(m.files().Status)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return ParseStatus(string(data)), nil
}

// Kill drops sessions through the management interface: a username kills
// every session of that user, an ip:port kills just that one.
func (m *Manager) Kill(ctx context.Context, target string) error {
	if target == "" || strings.ContainsAny(target, " \r\n") {
		return fmt.Errorf("openvpn: invalid kill target %q", target)
	}
	addr := m.ManagementAddr
	if addr == "" {
		addr = fmt.Sprintf("127.0.0.1:%d", ManagementPort)
	}
	dial := m.MgmtDial
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	conn, err := dial(ctx, addr)
	if err != nil {
		return fmt.Errorf("openvpn: management interface %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)
	// Greeting line, e.g. ">INFO:OpenVPN Management Interface Version 5".
	if _, err := reader.ReadString('\n'); err != nil {
		return fmt.Errorf("openvpn: management greeting: %w", err)
	}
	if _, err := fmt.Fprintf(conn, "kill %s\n", target); err != nil {
		return err
	}
	resp, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("openvpn: management kill %s: %w", target, err)
	}
	resp = strings.TrimSpace(resp)
	if strings.HasPrefix(resp, "SUCCESS") || strings.Contains(resp, "not found") {
		// "not found" is fine: the session already ended (or the status
		// file was stale after a restart).
		return nil
	}
	return fmt.Errorf("openvpn: management kill %s: %s", target, resp)
}

// Status is what the Protocol tab header shows.
type Status struct {
	Installed     bool   `json:"installed"`
	Version       string `json:"version,omitempty"`
	ServiceActive bool   `json:"serviceActive"`
	Unit          string `json:"unit,omitempty"`
	Clients       int    `json:"clients"`
	Sessions      int    `json:"sessions"`
	Error         string `json:"error,omitempty"`
}

// Status probes the binary, the systemd unit, and live sessions.
func (m *Manager) Status(ctx context.Context) Status {
	version, err := m.checkInstalled(ctx)
	if err != nil {
		return Status{Installed: false, Error: err.Error()}
	}
	st := Status{Installed: true, Version: version}
	m.mu.Lock()
	if m.desired != nil {
		st.Clients = len(m.desired.Clients)
	}
	m.mu.Unlock()
	st.Unit = m.detectUnit(ctx)
	if st.Unit != "" {
		state, _ := m.runner()(ctx, "systemctl", "is-active", st.Unit)
		st.ServiceActive = strings.TrimSpace(state) == "active"
	}
	if sessions, err := m.Sessions(ctx); err == nil {
		st.Sessions = len(sessions)
	}
	return st
}

// Control runs start/stop/restart on the unit; reload is a restart,
// since OpenVPN cannot safely pick up auth/config changes live.
func (m *Manager) Control(ctx context.Context, action string) error {
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		return fmt.Errorf("openvpn: unknown service action %q", action)
	}
	if _, err := m.checkInstalled(ctx); err != nil {
		return err
	}
	unit := m.detectUnit(ctx)
	if unit == "" {
		return ErrNotInstalled
	}
	if action == "reload" {
		action = "restart"
	}
	return m.systemctl(ctx, action, unit)
}
