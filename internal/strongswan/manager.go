package strongswan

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
)

// ErrNotInstalled means swanctl is absent; the panel shows install help.
var ErrNotInstalled = errors.New("ikev2: strongSwan (swanctl) is not installed on this server")

// Runner runs one external command; tests substitute a fake.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

func execRunner(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// Manager owns the panel-generated strongSwan files and service control.
type Manager struct {
	SwanctlDir string // default /etc/swanctl
	DataDir    string // panel-private dir holding the CA key
	Run        Runner
	// ProcIPForward overrides the ip_forward sysctl path in tests.
	ProcIPForward string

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

func (m *Manager) swanctlDir() string {
	if m.SwanctlDir != "" {
		return m.SwanctlDir
	}
	return "/etc/swanctl"
}

func (m *Manager) certPaths() CertPaths {
	return CertPaths{
		CACert:     filepath.Join(m.DataDir, "ikev2-ca.pem"),
		CAKey:      filepath.Join(m.DataDir, "ikev2-ca-key.pem"),
		ServerCert: filepath.Join(m.DataDir, "ikev2-server.pem"),
		ServerKey:  filepath.Join(m.DataDir, "ikev2-server-key.pem"),
	}
}

func copyFile(src, dst string, perm os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.WriteFile(dst, data, perm)
}

// Apply regenerates certs/config from the inbound and reloads strongSwan.
func (m *Manager) Apply(ctx context.Context, s Settings, clients []Client) error {
	if err := s.Validate(); err != nil {
		return err
	}
	paths := m.certPaths()
	if _, err := EnsureCerts(paths, s.ServerAddress, ""); err != nil {
		return err
	}
	dir := m.swanctlDir()
	certs := CertFiles{
		ServerCert: "x-ui-ikev2-server.pem",
		ServerKey:  "x-ui-ikev2-server-key.pem",
		CACert:     "x-ui-ikev2-ca.pem",
	}
	if err := copyFile(paths.CACert, filepath.Join(dir, "x509ca", certs.CACert), 0o644); err != nil {
		return err
	}
	if err := copyFile(paths.ServerCert, filepath.Join(dir, "x509", certs.ServerCert), 0o644); err != nil {
		return err
	}
	if err := copyFile(paths.ServerKey, filepath.Join(dir, "private", certs.ServerKey), 0o600); err != nil {
		return err
	}
	conf, err := RenderSwanctl(s, clients, certs)
	if err != nil {
		return err
	}
	confPath := filepath.Join(dir, "conf.d", "x-ui-ikev2.conf")
	if err := os.MkdirAll(filepath.Dir(confPath), 0o700); err != nil {
		return err
	}
	// The fragment contains EAP secrets, so it stays root-only.
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		return err
	}
	return m.Reload(ctx)
}

// Remove deletes the generated fragment and reloads, dropping all clients.
func (m *Manager) Remove(ctx context.Context) error {
	confPath := filepath.Join(m.swanctlDir(), "conf.d", "x-ui-ikev2.conf")
	if err := os.Remove(confPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return m.Reload(ctx)
}

// CAPEM returns the CA certificate, creating it on first use.
func (m *Manager) CAPEM(s Settings) ([]byte, error) {
	return EnsureCerts(m.certPaths(), s.ServerAddress, "")
}

func (m *Manager) swanctl(ctx context.Context, args ...string) (string, error) {
	out, err := m.runner()(ctx, "swanctl", args...)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || strings.Contains(err.Error(), "executable file not found") {
			return out, ErrNotInstalled
		}
		return out, fmt.Errorf("swanctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return out, nil
}

// Reload loads all swanctl config, including the panel fragment.
func (m *Manager) Reload(ctx context.Context) error {
	_, err := m.swanctl(ctx, "--load-all")
	return err
}

// Terminate drops one IKE SA by its swanctl unique id.
func (m *Manager) Terminate(ctx context.Context, ikeID int) error {
	_, err := m.swanctl(ctx, "--terminate", "--ike-id", fmt.Sprint(ikeID))
	return err
}

// Sessions lists established IKEv2 sessions with traffic counters.
func (m *Manager) Sessions(ctx context.Context) ([]Session, error) {
	out, err := m.swanctl(ctx, "--list-sas")
	if err != nil {
		return nil, err
	}
	return ParseSessions(out), nil
}

var versionRe = regexp.MustCompile(`strongSwan swanctl (\S+)`)

// Status is what the Protocol tab header shows.
type Status struct {
	Installed     bool   `json:"installed"`
	Version       string `json:"version,omitempty"`
	ServiceActive bool   `json:"serviceActive"`
	Unit          string `json:"unit,omitempty"`
	Sessions      int    `json:"sessions"`
	Error         string `json:"error,omitempty"`
}

var unitCandidates = []string{"strongswan", "strongswan-swanctl", "ipsec"}

func (m *Manager) detectUnit(ctx context.Context) string {
	for _, unit := range unitCandidates {
		if _, err := m.runner()(ctx, "systemctl", "cat", unit); err == nil {
			return unit
		}
	}
	return ""
}

// Status probes swanctl, the systemd unit, and live sessions.
func (m *Manager) Status(ctx context.Context) Status {
	out, err := m.swanctl(ctx, "--version")
	if err != nil {
		return Status{Installed: false, Error: err.Error()}
	}
	st := Status{Installed: true}
	if match := versionRe.FindStringSubmatch(out); match != nil {
		st.Version = match[1]
	}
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

// Control runs start/stop/restart on the unit, or reloads config.
func (m *Manager) Control(ctx context.Context, action string) error {
	switch action {
	case "reload":
		return m.Reload(ctx)
	case "start", "stop", "restart":
		unit := m.detectUnit(ctx)
		if unit == "" {
			return ErrNotInstalled
		}
		out, err := m.runner()(ctx, "systemctl", action, unit)
		if err != nil {
			return fmt.Errorf("systemctl %s %s: %w: %s", action, unit, err, strings.TrimSpace(out))
		}
		if action != "stop" {
			// A freshly started daemon may not have loaded conf.d yet.
			return m.Reload(ctx)
		}
		return nil
	default:
		return fmt.Errorf("ikev2: unknown service action %q", action)
	}
}
