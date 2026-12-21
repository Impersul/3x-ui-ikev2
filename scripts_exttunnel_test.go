package main

import (
	"os"
	"strings"
	"testing"
)

func TestScriptsExtTunnelWiring(t *testing.T) {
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
		"36.${plain} WatTunnel",
		"37.${plain} Rakhsh",
		"[0-38]",
		"x-ui setup-wattunnel",
		"x-ui setup-rakhsh",
		`"setup-wattunnel")`,
		`"setup-rakhsh")`,
		"setup_exttunnel_for_lifecycle()",
		"wattunnel_menu",
		"rakhsh_menu",
		`WATTUNNEL_VERSION="4.6.4"`,
		`RAKHSH_VERSION="0.2.0"`,
		"command install -m 0755",
		"/usr/local/bin/wattun",
		"/usr/local/bin/rakhsh",
		"/etc/wattunnel/profiles",
		"/etc/rakhsh/profiles",
	)
	for _, name := range []string{"install.sh", "update.sh"} {
		contains(name, read(name),
			"XUI_INSTALL_WATTUNNEL",
			"XUI_INSTALL_RAKHSH",
			"setup_exttunnel()",
			"setup_exttunnel wattunnel",
			"setup_exttunnel rakhsh",
		)
	}
	contains("Dockerfile", read("Dockerfile"),
		`ENV XUI_ENABLE_WATTUNNEL="false"`,
		`ENV XUI_ENABLE_RAKHSH="false"`,
	)
	contains("DockerEntrypoint.sh", read("DockerEntrypoint.sh"),
		"XUI_ENABLE_WATTUNNEL", "XUI_ENABLE_RAKHSH")
	contains("docker-compose.yml", read("docker-compose.yml"),
		`XUI_ENABLE_WATTUNNEL: "false"`, `XUI_ENABLE_RAKHSH: "false"`)
	for _, name := range []string{"x-ui.service.debian", "x-ui.service.arch", "x-ui.service.rhel"} {
		contains(name, read(name), "-/etc/wattunnel", "-/etc/rakhsh")
	}
	contains("licenses/wattunnel-LICENSE.txt", read("licenses/wattunnel-LICENSE.txt"), "MIT License")
	contains("licenses/rakhsh-LICENSE.txt", read("licenses/rakhsh-LICENSE.txt"), "GNU AFFERO GENERAL PUBLIC LICENSE")
	contains("NOTICE", read("NOTICE"), "WatTunnel v4.6.4", "Rakhsh v0.2.0")
}
