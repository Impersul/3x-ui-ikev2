package nipo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/goose"
)

// Runner abstracts systemctl/journalctl exec for tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// Manager writes configs/units and drives systemd. The binary is a
// separate unmodified upstream build; stopped profiles use no RAM.
type Manager struct {
	ConfigDir      string // default /etc/nipo/profiles
	UnitDir        string // default /etc/systemd/system
	Runner         Runner
	BinaryOverride string // tests
}

func NewManager() *Manager {
	return &Manager{
		ConfigDir: "/etc/nipo/profiles",
		UnitDir:   "/etc/systemd/system",
		Runner:    execRunner{},
	}
}

func (m *Manager) binary() string {
	if m.BinaryOverride != "" {
		return m.BinaryOverride
	}
	return Binary
}

func (m *Manager) Installed() bool {
	_, err := os.Stat(m.binary())
	return err == nil
}

func UnitName(name string) string { return "x-ui-nipo-" + name + ".service" }

func (m *Manager) cfgPath(name string) string {
	return filepath.Join(m.ConfigDir, name+".yaml")
}

// ensureCert returns cert/key paths for an exit with TLS on: the
// custom paths when set, otherwise a panel-generated self-signed
// pair kept beside the config (agent tlsVerifyPeer is off and
// AES-GCM authenticates the payload, so self-signed is enough).
func (m *Manager) ensureCert(spec *Spec) (string, string, error) {
	if !spec.Tls() {
		return "", "", nil
	}
	if spec.TlsCertFile != "" {
		for _, p := range []string{spec.TlsCertFile, spec.TlsKeyFile} {
			if _, err := os.Stat(p); err != nil {
				return "", "", fmt.Errorf("TLS file %s not readable: %w", p, err)
			}
		}
		return spec.TlsCertFile, spec.TlsKeyFile, nil
	}
	certPath := filepath.Join(m.ConfigDir, spec.Name+".crt")
	keyPath := filepath.Join(m.ConfigDir, spec.Name+".key")
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return certPath, keyPath, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	_ = os.Chmod(certPath, 0o600)
	_ = os.Chmod(keyPath, 0o600)
	return certPath, keyPath, nil
}

// Apply writes config 0600 (+ log/usage/cert files), unit, reload,
// and optionally enables+restarts the profile.
func (m *Manager) Apply(ctx context.Context, spec *Spec, sec *Secret, start bool) error {
	if !m.Installed() {
		return errors.New("nipovpn binary is not installed; run x-ui menu 38 or reinstall with XUI_INSTALL_NIPO=true")
	}
	if err := os.MkdirAll(m.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w (panel service needs write access; see x-ui menu 38)", m.ConfigDir, err)
	}
	opts := RenderOptions{
		LogFile:   filepath.Join(m.ConfigDir, spec.Name+".log"),
		UsageFile: filepath.Join(m.ConfigDir, spec.Name+"-usage.yaml"),
	}
	if spec.Role == RoleEntry {
		ip, err := ResolveIPv4(ctx, spec.PeerHost)
		if err != nil {
			return err
		}
		opts.ServerIP = ip
	} else {
		cert, key, err := m.ensureCert(spec)
		if err != nil {
			return err
		}
		opts.CertFile, opts.KeyFile = cert, key
	}
	config, err := RenderConfig(spec, sec, opts)
	if err != nil {
		return err
	}
	// Upstream opens the log file in append mode; create it 0600.
	if f, err := os.OpenFile(opts.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_ = f.Close()
		_ = os.Chmod(opts.LogFile, 0o600)
	}
	if err := os.WriteFile(m.cfgPath(spec.Name), []byte(config), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(m.cfgPath(spec.Name), 0o600)
	if err := os.MkdirAll(m.UnitDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(m.UnitDir, UnitName(spec.Name)),
		[]byte(m.unitText(spec)), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w (panel service needs write access; see x-ui menu 38)", err)
	}
	if err := m.systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if start {
		if err := m.systemctl(ctx, "enable", UnitName(spec.Name)); err != nil {
			return err
		}
		return m.systemctl(ctx, "restart", UnitName(spec.Name))
	}
	return nil
}

func (m *Manager) unitText(spec *Spec) string {
	mode := "server"
	if spec.Role == RoleEntry {
		mode = "agent"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\nDescription=NipoVPN %s %s (managed by x-ui panel)\n", spec.Role, spec.Name)
	b.WriteString("After=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s %s %s\n", m.binary(), mode, m.cfgPath(spec.Name))
	b.WriteString("ExecReload=/bin/kill -HUP $MAINPID\n")
	b.WriteString("Restart=always\nRestartSec=3\nTimeoutStopSec=10\nUMask=0077\n")
	b.WriteString("LimitNOFILE=1048576\nLimitCORE=0\nMemoryMax=512M\n")
	b.WriteString("LogRateLimitIntervalSec=30s\nLogRateLimitBurst=200\n")
	b.WriteString("NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=read-only\n")
	fmt.Fprintf(&b, "ReadWritePaths=%s\n", m.ConfigDir)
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
		_ = m.systemctl(ctx, "enable", UnitName(name))
	}
	return m.systemctl(ctx, action, UnitName(name))
}

func (m *Manager) Remove(ctx context.Context, name string) error {
	_ = m.systemctl(ctx, "disable", "--now", UnitName(name))
	_ = os.Remove(filepath.Join(m.UnitDir, UnitName(name)))
	for _, suffix := range []string{".yaml", ".log", "-usage.yaml", ".crt", ".key"} {
		_ = os.Remove(filepath.Join(m.ConfigDir, name+suffix))
	}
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

func (m *Manager) ServiceState(ctx context.Context, name string) string {
	out, err := m.Runner.Run(ctx, "systemctl", "is-active", UnitName(name))
	state := strings.TrimSpace(out)
	if state == "" {
		_ = err
		return "unknown"
	}
	return state
}

var secretLikeRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)

// RedactLogs strips long token-like strings from journal output.
func RedactLogs(s string) string {
	return secretLikeRe.ReplaceAllString(s, "[redacted]")
}

func (m *Manager) Logs(ctx context.Context, name string, lines int) (string, error) {
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	out, err := m.Runner.Run(ctx, "journalctl", "-u", UnitName(name),
		"-n", fmt.Sprint(lines), "--no-pager", "-o", "short-iso")
	if err != nil {
		return "", fmt.Errorf("journalctl: %s", strings.TrimSpace(out))
	}
	return RedactLogs(out), nil
}

// Status is the live health view for one profile.
type Status struct {
	Service      string  `json:"service"`
	Installed    bool    `json:"installed"`
	Healthy      bool    `json:"healthy"`
	Detail       string  `json:"detail,omitempty"`
	ForwardState string  `json:"forwardState,omitempty"`
	RAMMB        float64 `json:"ramMb,omitempty"`
}

func (m *Manager) Status(ctx context.Context, spec *Spec) *Status {
	st := &Status{
		Service:   m.ServiceState(ctx, spec.Name),
		Installed: m.Installed(),
	}
	if !st.Installed {
		st.Detail = "nipovpn binary not installed (x-ui menu 38)"
		return st
	}
	if st.Service != "active" {
		st.Detail = "service " + st.Service
		return st
	}
	st.RAMMB = m.ramMB(ctx, spec.Name)
	if spec.Role == RoleExit {
		if tcpReachable(ctx, spec.ServerPort) {
			st.Healthy = true
			st.Detail = fmt.Sprintf("server listening on TCP %d (open it in firewall/security group)", spec.ServerPort)
		} else {
			st.Detail = fmt.Sprintf("server port TCP %d not answering yet", spec.ServerPort)
		}
		return st
	}
	if spec.Protocol == "http" {
		if tcpReachable(ctx, spec.SocksPort) {
			st.Healthy = true
			st.Detail = fmt.Sprintf("agent HTTP proxy listening on 127.0.0.1:%d (peer not proven; use Test)", spec.SocksPort)
		} else {
			st.Detail = "agent proxy not answering yet"
		}
		return st
	}
	ok, detail := goose.SocksReachable(ctx, spec.SocksPort)
	st.Healthy = ok
	if ok {
		st.Detail = fmt.Sprintf("agent %s proxy listening on 127.0.0.1:%d (peer not proven; use Test)", spec.Protocol, spec.SocksPort)
	} else {
		st.Detail = detail
	}
	return st
}

func tcpReachable(ctx context.Context, port int) bool {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (m *Manager) ramMB(ctx context.Context, name string) float64 {
	out, err := m.Runner.Run(ctx, "systemctl", "show", UnitName(name), "-p", "MemoryCurrent")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && k == "MemoryCurrent" {
			n, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if n > 0 && n < 1e15 {
				return n / 1048576
			}
		}
	}
	return 0
}

// Test runs a real check: exit listen state, or entry SOCKS
// CONNECT to the forward target through the agent (proves the
// whole Iran -> foreign path when the target answers).
func (m *Manager) Test(ctx context.Context, spec *Spec) (string, error) {
	st := m.Status(ctx, spec)
	if !st.Installed || st.Service != "active" {
		return "", errors.New(st.Detail)
	}
	if spec.Role == RoleExit {
		return st.Detail, nil
	}
	if spec.Protocol == "http" {
		return st.Detail + " (end-to-end test needs socks5/mixed protocol)", nil
	}
	target := spec.ForwardTarget
	if target == "" {
		target = DefaultForwardTarget
	}
	start := time.Now()
	conn, err := goose.SocksDial(ctx, spec.SocksPort, target)
	if err != nil {
		return "", fmt.Errorf("end-to-end through NipoVPN to %s failed: %w (check foreign server running, TCP %d open, token/AES/TLS/tunnel settings match)", target, err, spec.ServerPort)
	}
	_ = conn.Close()
	return fmt.Sprintf("end-to-end OK: agent -> foreign server -> %s in %d ms", target, time.Since(start).Milliseconds()), nil
}
