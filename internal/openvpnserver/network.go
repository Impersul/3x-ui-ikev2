package openvpnserver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const iptablesComment = "x-ui-openvpn"

type iptablesRule struct {
	table string
	chain string
	args  []string
}

func networkRules(s Settings) []iptablesRule {
	s = s.WithDefaults()
	comment := []string{"-m", "comment", "--comment", iptablesComment}
	return []iptablesRule{
		{"nat", "POSTROUTING", append([]string{"-s", s.PoolCIDR, "-j", "MASQUERADE"}, comment...)},
		{"filter", "FORWARD", append([]string{"-s", s.PoolCIDR, "-j", "ACCEPT"}, comment...)},
		{"filter", "FORWARD", append([]string{"-d", s.PoolCIDR, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"}, comment...)},
	}
}

func isNotFound(err error) bool {
	return errors.Is(err, exec.ErrNotFound) || strings.Contains(err.Error(), "executable file not found")
}

// EnsureNetwork enables IPv4 forwarding (best-effort) and check-and-adds
// the NAT/forward rules the client pool needs. Missing iptables is an error.
func (m *Manager) EnsureNetwork(ctx context.Context, s Settings) error {
	proc := m.ProcIPForward
	if proc == "" {
		proc = "/proc/sys/net/ipv4/ip_forward"
	}
	_ = os.WriteFile(proc, []byte("1\n"), 0o644)
	for _, rule := range networkRules(s) {
		check := append([]string{"-t", rule.table, "-C", rule.chain}, rule.args...)
		if _, err := m.runner()(ctx, "iptables", check...); err == nil {
			continue
		} else if isNotFound(err) {
			return fmt.Errorf("openvpn: iptables is not installed: %w", err)
		}
		add := append([]string{"-t", rule.table, "-A", rule.chain}, rule.args...)
		out, err := m.runner()(ctx, "iptables", add...)
		if err != nil {
			if isNotFound(err) {
				return fmt.Errorf("openvpn: iptables is not installed: %w", err)
			}
			return fmt.Errorf("openvpn: iptables add %s/%s: %w: %s", rule.table, rule.chain, err, strings.TrimSpace(out))
		}
	}
	return nil
}

// removeNetwork best-effort deletes rules for a previous pool.
func (m *Manager) removeNetwork(ctx context.Context, s Settings) {
	for _, rule := range networkRules(s) {
		del := append([]string{"-t", rule.table, "-D", rule.chain}, rule.args...)
		_, _ = m.runner()(ctx, "iptables", del...)
	}
}
