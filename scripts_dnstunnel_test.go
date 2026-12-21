package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// runDNSTunnelFunctions runs the extracted DNS Tunnel host-setup functions from x-ui.sh
// with a stubbed port-53 listener list and a fake ufw on PATH, returning the
// combined output and the ufw invocations.
func runDNSTunnelFunctions(t *testing.T, listeners string, listenersRC int, ufwStatus, call string) (string, string) {
	t.Helper()
	bash := requireBash(t)
	dir := t.TempDir()
	ufwLog := filepath.Join(dir, "ufw.log")
	ufw := "#!/bin/bash\n" +
		"printf '%s\\n' \"$*\" >> \"$TEST_UFW_LOG\"\n" +
		"if [[ \"$1\" == \"status\" ]]; then echo \"Status: $TEST_UFW_STATUS\"; fi\n"
	if err := os.WriteFile(filepath.Join(dir, "ufw"), []byte(ufw), 0o700); err != nil {
		t.Fatal(err)
	}

	var script strings.Builder
	script.WriteString("green='' yellow='' red='' plain=''\n")
	for _, name := range []string{
		"dnstunnel_check_port53", "dnstunnel_ufw_open", "dnstunnel_print_dns_records",
		"setup_dnstunnel_for_lifecycle", "remove_dnstunnel_host_config",
	} {
		script.WriteString(scriptFunction(t, "x-ui.sh", name))
	}
	// Stub the ss probe after extraction so the classification logic under
	// test sees exactly the listener list the case describes.
	script.WriteString("dnstunnel_port53_listeners() {\n" +
		"    if [[ \"$TEST_LISTEN_RC\" != \"0\" ]]; then return \"$TEST_LISTEN_RC\"; fi\n" +
		"    printf '%s' \"$TEST_LISTENERS\"\n" +
		"}\n")
	script.WriteString(call + "\necho \"RC=$?\"\n")

	cmd := exec.Command(bash, "-c", script.String())
	cmd.Env = append(os.Environ(),
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TEST_LISTENERS="+listeners,
		"TEST_LISTEN_RC="+strconv.Itoa(listenersRC),
		"TEST_UFW_STATUS="+ufwStatus,
		"TEST_UFW_LOG="+ufwLog,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dnstunnel script failed: %v\n%s", err, out)
	}
	log, _ := os.ReadFile(ufwLog)
	return string(out), string(log)
}

func TestScriptsDNSTunnelHostSetup(t *testing.T) {
	cases := []struct {
		name        string
		listeners   string
		listenersRC int
		ufwStatus   string
		wantRC      string
		wantOut     []string
		wantUFW     []string
		notUFW      []string
	}{
		{
			name:      "port 53 free",
			ufwStatus: "active",
			wantRC:    "RC=0",
			wantOut: []string{
				"Port 53 is free",
				"ns-dns.example.com.",
				"NS  ns-dns.example.com.",
				"cloud firewall / security group",
				"DNS Tunnel host setup finished",
			},
			wantUFW: []string{"allow 53/udp", "allow 53/tcp"},
		},
		{
			name: "systemd-resolved stub warns but still opens UFW and prints records",
			listeners: "udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* users:((\"systemd-resolve\",pid=1,fd=1))\n" +
				"tcp LISTEN 0 0 127.0.0.53:53 0.0.0.0:* users:((\"systemd-resolve\",pid=1,fd=2))\n",
			ufwStatus: "active",
			wantRC:    "RC=1",
			wantOut: []string{
				"systemd-resolved stub listener",
				"never stops or reconfigures systemd-resolved",
				"ns-dns.example.com.",
				"menu 32",
			},
			wantUFW: []string{"allow 53/udp", "allow 53/tcp"},
		},
		{
			name:      "another DNS service on wildcard 53 conflicts",
			listeners: "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"named\",pid=2,fd=1))\n",
			ufwStatus: "active",
			wantRC:    "RC=1",
			wantOut:   []string{"Another service already listens on port 53", "never stops other DNS services"},
			wantUFW:   []string{"allow 53/udp", "allow 53/tcp"},
		},
		{
			name: "panel already listening on both protocols",
			listeners: "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"x-ui\",pid=3,fd=1))\n" +
				"tcp LISTEN 0 0 [::]:53 [::]:* users:((\"x-ui\",pid=3,fd=2))\n",
			ufwStatus: "active",
			wantRC:    "RC=0",
			wantOut:   []string{"panel is already listening on 53/udp and 53/tcp"},
			wantUFW:   []string{"allow 53/udp", "allow 53/tcp"},
		},
		{
			name:        "ss unavailable",
			listenersRC: 2,
			ufwStatus:   "active",
			wantRC:      "RC=1",
			wantOut:     []string{"Cannot check port 53"},
			wantUFW:     []string{"allow 53/udp", "allow 53/tcp"},
		},
		{
			name:      "ufw inactive is not touched",
			ufwStatus: "inactive",
			wantRC:    "RC=0",
			wantOut:   []string{"UFW is present but inactive"},
			notUFW:    []string{"allow 53/udp", "allow 53/tcp"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, ufwLog := runDNSTunnelFunctions(t, tc.listeners, tc.listenersRC, tc.ufwStatus, "setup_dnstunnel_for_lifecycle install")
			if !strings.Contains(out, tc.wantRC) {
				t.Errorf("output missing %s:\n%s", tc.wantRC, out)
			}
			for _, want := range tc.wantOut {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q:\n%s", want, out)
				}
			}
			for _, want := range tc.wantUFW {
				if !strings.Contains(ufwLog, want) {
					t.Errorf("ufw log missing %q:\n%s", want, ufwLog)
				}
			}
			for _, notWant := range tc.notUFW {
				if strings.Contains(ufwLog, notWant) {
					t.Errorf("ufw log unexpectedly contains %q:\n%s", notWant, ufwLog)
				}
			}
		})
	}

	t.Run("remove keeps the generic 53 firewall opening", func(t *testing.T) {
		out, ufwLog := runDNSTunnelFunctions(t, "", 0, "active", "remove_dnstunnel_host_config")
		if !strings.Contains(out, "firewall openings left in place") {
			t.Errorf("remove output should document keeping 53 open:\n%s", out)
		}
		if strings.Contains(ufwLog, "delete") {
			t.Errorf("remove must not delete UFW 53 rules, log:\n%s", ufwLog)
		}
	})
}

func TestScriptsDNSTunnelWiring(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	contains := func(file, content string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(content, want) {
				t.Errorf("%s missing %q", file, want)
			}
		}
	}

	contains("x-ui.sh", read("x-ui.sh"),
		"32.${plain} DNS Tunnel",
		"[0-38]",
		"x-ui setup-dnstunnel",
		`"setup-dnstunnel")`,
		"setup_dnstunnel_for_lifecycle()",
		"dnstunnel_menu",
	)
	for _, name := range []string{"install.sh", "update.sh"} {
		contains(name, read(name),
			"XUI_INSTALL_DNSTUNNEL",
			"setup_dnstunnel()",
			"/usr/bin/x-ui setup-dnstunnel",
			"menu 32",
		)
	}
	contains("Dockerfile", read("Dockerfile"),
		`ENV XUI_ENABLE_DNSTUNNEL="false"`,
		"EXPOSE 53/udp 53/tcp",
	)
	contains("DockerEntrypoint.sh", read("DockerEntrypoint.sh"), "XUI_ENABLE_DNSTUNNEL")
	contains("docker-compose.yml", read("docker-compose.yml"),
		`XUI_ENABLE_DNSTUNNEL: "false"`,
		`# - "53:53/udp"`,
		`# - "53:53/tcp"`,
	)
	for _, name := range []string{"x-ui.service.debian", "x-ui.service.arch", "x-ui.service.rhel"} {
		unit := read(name)
		contains(name, unit, "CAP_NET_BIND_SERVICE")
		// The panel stays root, so no ambient-capability directive is set
		// (the word only appears in the explanatory comment).
		if strings.Contains(unit, "\nAmbientCapabilities=") || strings.Contains(unit, "\nUser=") {
			t.Errorf("%s unexpectedly drops privileges or sets AmbientCapabilities", name)
		}
	}

	// Clean rename (pre-release): no Soar-era names may remain in the
	// shell/Docker wiring. Soar survives only as an engine name in README.
	for _, name := range []string{
		"x-ui.sh", "install.sh", "update.sh", "Dockerfile",
		"DockerEntrypoint.sh", "docker-compose.yml",
		"x-ui.service.debian", "x-ui.service.arch", "x-ui.service.rhel",
	} {
		content := read(name)
		for _, old := range []string{
			"setup-soar", "XUI_INSTALL_SOAR", "XUI_ENABLE_SOAR",
			"soar_menu", "setup_soar", "Soar (DNS tunnel)",
		} {
			if strings.Contains(content, old) {
				t.Errorf("%s still contains old name %q", name, old)
			}
		}
	}
	readme := read("README.md")
	contains("README.md", readme,
		"DNS Tunnel inbound",
		"XUI_INSTALL_DNSTUNNEL=true",
		"ns-dns.example.com.",
		"dns.example.com.",
		"WhiteDNS",
		"Hiddify",
		"SlipNet",
		"CottenDNS",
		"MasterDNS",
		"shared quota",
		"protocol `dnstunnel`",
		"payload-only",
		"item **32**",
	)
	if !strings.HasSuffix(strings.TrimSpace(readme),
		"Fork of [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui) · GPL-3.0, see [LICENSE](LICENSE).") {
		t.Errorf("README must end with only the fork credit + license line")
	}
}
