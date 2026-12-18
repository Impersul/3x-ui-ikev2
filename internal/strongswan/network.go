package strongswan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const iptablesComment = "x-ui-ikev2"

type iptablesRule struct {
	table string
	chain string
	args  []string
}

func networkRules(s Settings) []iptablesRule {
	s = s.WithDefaults()
	comment := []string{"-m", "comment", "--comment", iptablesComment}
	mss := strconv.Itoa(s.MSSClamp)
	rules := []iptablesRule{
		{"nat", "POSTROUTING", append([]string{"-s", s.PoolCIDR, "-j", "MASQUERADE"}, comment...)},
		{"filter", "FORWARD", append([]string{"-s", s.PoolCIDR, "-j", "ACCEPT"}, comment...)},
		{"filter", "FORWARD", append([]string{"-d", s.PoolCIDR, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"}, comment...)},
		{"mangle", "FORWARD", append([]string{"-s", s.PoolCIDR, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", mss}, comment...)},
		{"mangle", "FORWARD", append([]string{"-d", s.PoolCIDR, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", mss}, comment...)},
	}
	return rules
}

func isNotFound(err error) bool {
	return errors.Is(err, exec.ErrNotFound) || strings.Contains(err.Error(), "executable file not found")
}

// EnsureNetwork enables IPv4 forwarding (best-effort) and check-and-adds the
// NAT/forward/MSS rules the client pool needs. Missing iptables is an error.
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
			return fmt.Errorf("ikev2: iptables is not installed: %w", err)
		}
		add := append([]string{"-t", rule.table, "-A", rule.chain}, rule.args...)
		out, err := m.runner()(ctx, "iptables", add...)
		if err != nil {
			if isNotFound(err) {
				return fmt.Errorf("ikev2: iptables is not installed: %w", err)
			}
			return fmt.Errorf("ikev2: iptables add %s/%s: %w: %s", rule.table, rule.chain, err, strings.TrimSpace(out))
		}
	}
	return nil
}

// removeNetwork best-effort deletes rules for a previous pool/clamp.
func (m *Manager) removeNetwork(ctx context.Context, s Settings) {
	for _, rule := range networkRules(s) {
		del := append([]string{"-t", rule.table, "-D", rule.chain}, rule.args...)
		_, _ = m.runner()(ctx, "iptables", del...)
	}
}
