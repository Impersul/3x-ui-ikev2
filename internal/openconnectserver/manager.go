package openconnectserver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/openvpnserver"
)

// ErrNotInstalled means the ocserv binary is absent; the panel shows
// install help.
var ErrNotInstalled = errors.New("openconnect: ocserv is not installed on this server")

// Runner runs one external command; tests substitute a fake.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

func execRunner(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// Manager owns the panel-generated ocserv files and service control.
type Manager struct {
	ServerDir string // default /etc/ocserv
	UnitDir   string // default /etc/systemd/system (tests override)
	DataDir   string // panel-private dir holding the CA key
	Run       Runner
	// ProcIPForward overrides the ip_forward sysctl path in tests.
	ProcIPForward string
	// LookPath overrides binary lookup in tests.
	LookPath func(string) (string, error)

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
	return "/etc/ocserv"
}

func (m *Manager) files() ServerFiles {
	files := FilesIn(m.serverDir())
	if m.UnitDir != "" {
		files.UnitFile = filepath.Join(m.UnitDir, UnitName+".service")
	}
	return files
}

func (m *Manager) certPaths() openvpnserver.CertPaths {
	return openvpnserver.CertPaths{
		CACert:     filepath.Join(m.DataDir, "openconnect-ca.pem"),
		CAKey:      filepath.Join(m.DataDir, "openconnect-ca-key.pem"),
		ServerCert: filepath.Join(m.DataDir, "openconnect-server.pem"),
		ServerKey:  filepath.Join(m.DataDir, "openconnect-server-key.pem"),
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

var versionRe = regexp.MustCompile(`ocserv[^\d]*([0-9]+\.[0-9]+[0-9A-Za-z.\-]*)`)

// checkInstalled verifies ocserv + occtl exist and returns the version.
func (m *Manager) checkInstalled(ctx context.Context) (string, error) {
	look := m.LookPath
	if look == nil {
		look = exec.LookPath
	}
	if _, err := look("ocserv"); err != nil {
		// Tests inject a fake Runner without real binaries.
		if m.Run == nil {
			return "", ErrNotInstalled
		}
	}
	if _, err := look("occtl"); err != nil && m.Run == nil {
		return "", ErrNotInstalled
	}
	out, err := m.runner()(ctx, "ocserv", "--version")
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

func (m *Manager) ocservPath() string {
	look := m.LookPath
	if look == nil {
		look = exec.LookPath
	}
	if path, err := look("ocserv"); err == nil {
		return path
	}
	return "/usr/sbin/ocserv"
}

// resolveCerts returns cert/key/ca paths for the config, generating the
// panel CA + server cert in auto mode.
func (m *Manager) resolveCerts(s Settings, files ServerFiles) (cert, key, ca string, err error) {
	s = s.WithDefaults()
	if s.CertMode == "custom" {
		for _, p := range []string{s.CertFile, s.KeyFile, s.CACertFile} {
			if p == "" {
				continue
			}
			if _, err := os.Stat(p); err != nil {
				return "", "", "", fmt.Errorf("openconnect: certificate file %s: %w", p, err)
			}
		}
		return s.CertFile, s.KeyFile, s.CACertFile, nil
	}
	paths := m.certPaths()
	if _, err := openvpnserver.EnsureCerts(paths, s.ServerAddress, "3x-ui OpenConnect CA"); err != nil {
		return "", "", "", err
	}
	if err := copyFile(paths.CACert, files.CACert, 0o644); err != nil {
		return "", "", "", err
	}
	if err := copyFile(paths.ServerCert, files.ServerCert, 0o644); err != nil {
		return "", "", "", err
	}
	if err := copyFile(paths.ServerKey, files.ServerKey, 0o600); err != nil {
		return "", "", "", err
	}
	return files.ServerCert, files.ServerKey, "", nil
}

// Apply regenerates certs/config/passwd/unit from the inbound and
// restarts ocserv. A restart drops current sessions; that is the honest
// reload for config/auth changes in this MVP.
func (m *Manager) Apply(ctx context.Context, s Settings, port int, clients []Client) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if _, err := m.checkInstalled(ctx); err != nil {
		return err
	}
	files := m.files()
	cert, key, ca, err := m.resolveCerts(s, files)
	if err != nil {
		return err
	}
	passwd, err := RenderPasswdFile(clients)
	if err != nil {
		return err
	}
	// Hashed credentials stay root-only; ocserv's main process runs as
	// root and reads them before workers drop privileges.
	if err := writeManaged(files.Passwd, []byte(passwd), 0o600); err != nil {
		return err
	}
	conf, err := RenderServerConfig(s, port, files, cert, key, ca)
	if err != nil {
		return err
	}
	if err := writeManaged(files.Config, []byte(conf), 0o600); err != nil {
		return err
	}
	unit := RenderUnit(m.ocservPath(), files.Config)
	if err := writeManaged(files.UnitFile, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := m.systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	_ = m.systemctl(ctx, "enable", UnitName)
	return m.systemctl(ctx, "restart", UnitName)
}

// Remove deletes the generated config/passwd/unit and stops ocserv,
// dropping all clients. Certs stay in the panel data dir so re-enabling
// does not change the CA clients already accepted.
func (m *Manager) Remove(ctx context.Context) error {
	files := m.files()
	_ = m.systemctl(ctx, "stop", UnitName)
	_ = m.systemctl(ctx, "disable", UnitName)
	for _, path := range []string{files.Config, files.Passwd, files.UnitFile} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_ = m.systemctl(ctx, "daemon-reload")
	if _, err := m.checkInstalled(ctx); err != nil {
		return err
	}
	return nil
}

// CAPEM returns the auto CA certificate, creating it on first use. In
// custom cert mode it returns the operator's CA file when set.
func (m *Manager) CAPEM(s Settings) ([]byte, error) {
	s = s.WithDefaults()
	if s.CertMode == "custom" {
		if s.CACertFile == "" {
			return nil, nil
		}
		return os.ReadFile(s.CACertFile)
	}
	return openvpnserver.EnsureCerts(m.certPaths(), s.ServerAddress, "3x-ui OpenConnect CA")
}

func (m *Manager) systemctl(ctx context.Context, args ...string) error {
	out, err := m.runner()(ctx, "systemctl", args...)
	if err != nil {
		if isNotFound(err) {
			return ErrNotInstalled
		}
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

func (m *Manager) occtl(ctx context.Context, args ...string) (string, error) {
	full := append([]string{"-s", m.files().OcctlSocket, "--no-pager"}, args...)
	out, err := m.runner()(ctx, "occtl", full...)
	if err != nil && isNotFound(err) {
		return "", ErrNotInstalled
	}
	return out, err
}

// Sessions lists connected clients via occtl. A stopped daemon (socket
// missing) means no sessions, not an error.
func (m *Manager) Sessions(ctx context.Context) ([]Session, error) {
	out, err := m.occtl(ctx, "--json", "show", "users")
	if err == nil {
		if sessions, ok := ParseUsersJSON(out); ok {
			return m.enrichBytes(ctx, sessions), nil
		}
	}
	out, err = m.occtl(ctx, "show", "users")
	if err != nil {
		if errors.Is(err, ErrNotInstalled) {
			return nil, err
		}
		// Socket absent / daemon down: no sessions.
		return nil, nil
	}
	return m.enrichBytes(ctx, ParseUsersText(out)), nil
}

// enrichBytes fills RX/TX from `occtl show user` when the users list
// did not carry counters. Best-effort: failures leave HasBytes false
// and traffic collection simply records nothing for that session.
func (m *Manager) enrichBytes(ctx context.Context, sessions []Session) []Session {
	for i := range sessions {
		if sessions[i].HasBytes || i >= 200 {
			continue
		}
		out, err := m.occtl(ctx, "show", "user", sessions[i].Username)
		if err != nil {
			continue
		}
		ParseUserDetail(out, &sessions[i])
	}
	return sessions
}

// KillUser disconnects every session of one username.
func (m *Manager) KillUser(ctx context.Context, username string) error {
	if username == "" || strings.ContainsAny(username, " \r\n") {
		return fmt.Errorf("openconnect: invalid username %q", username)
	}
	// terminate also invalidates the reconnect cookie; disconnect
	// alone would let the client resume without re-authenticating.
	if _, err := m.occtl(ctx, "terminate", "user", username); err != nil {
		if errors.Is(err, ErrNotInstalled) {
			return err
		}
		_, _ = m.occtl(ctx, "disconnect", "user", username)
	}
	return nil
}

// KillID disconnects one session by occtl session id.
func (m *Manager) KillID(ctx context.Context, id string) error {
	if id == "" || strings.ContainsAny(id, " \r\n") {
		return fmt.Errorf("openconnect: invalid session id %q", id)
	}
	if _, err := m.occtl(ctx, "terminate", "id", id); err != nil {
		if errors.Is(err, ErrNotInstalled) {
			return err
		}
		_, _ = m.occtl(ctx, "disconnect", "id", id)
	}
	return nil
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
	st := Status{Installed: true, Version: version, Unit: UnitName}
	m.mu.Lock()
	if m.desired != nil {
		st.Clients = len(m.desired.Clients)
	}
	m.mu.Unlock()
	state, _ := m.runner()(ctx, "systemctl", "is-active", UnitName)
	st.ServiceActive = strings.TrimSpace(state) == "active"
	if sessions, err := m.Sessions(ctx); err == nil {
		st.Sessions = len(sessions)
	}
	return st
}

// Control runs start/stop/restart on the unit; reload is a restart.
func (m *Manager) Control(ctx context.Context, action string) error {
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		return fmt.Errorf("openconnect: unknown service action %q", action)
	}
	if _, err := m.checkInstalled(ctx); err != nil {
		return err
	}
	if action == "reload" {
		action = "restart"
	}
	return m.systemctl(ctx, action, UnitName)
}

var secretLikeRe = regexp.MustCompile(`[A-Za-z0-9_-]{24,}`)

// Logs returns recent journal lines for the unit, token-like strings
// redacted.
func (m *Manager) Logs(ctx context.Context, lines int) (string, error) {
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	out, err := m.runner()(ctx, "journalctl", "-u", UnitName,
		"-n", fmt.Sprint(lines), "--no-pager", "-o", "short-iso")
	if err != nil {
		return "", fmt.Errorf("journalctl: %s", strings.TrimSpace(out))
	}
	return secretLikeRe.ReplaceAllString(out, "[redacted]"), nil
}
