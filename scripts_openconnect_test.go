package main

import (
	"os"
	"strings"
	"testing"
)

func TestScriptsOpenconnectWiring(t *testing.T) {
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
		"35.${plain} OpenConnect",
		"[0-35]",
		"x-ui setup-openconnect",
		`"setup-openconnect")`,
		"setup_openconnect_for_lifecycle()",
		"openconnect_menu",
		"apt-get install -y ocserv",
		"ufw allow 8447/tcp",
		"ufw allow 8447/udp",
		"/etc/ocserv/x-ui-ocserv.conf",
		"systemctl disable --now ocserv",
	)
	for _, name := range []string{"install.sh", "update.sh"} {
		contains(name, read(name),
			"XUI_INSTALL_OPENCONNECT",
			"setup_openconnect()",
			"/usr/bin/x-ui setup-openconnect",
			"menu 35",
			`"/etc/ocserv"`,
		)
	}
	contains("Dockerfile", read("Dockerfile"),
		`ENV XUI_ENABLE_OPENCONNECT="false"`,
		"EXPOSE 8447/tcp 8447/udp",
		"ocserv",
	)
	contains("DockerEntrypoint.sh", read("DockerEntrypoint.sh"), "XUI_ENABLE_OPENCONNECT")
	contains("docker-compose.yml", read("docker-compose.yml"), `XUI_ENABLE_OPENCONNECT: "false"`)
	for _, name := range []string{"x-ui.service.debian", "x-ui.service.arch", "x-ui.service.rhel"} {
		contains(name, read(name), "-/etc/ocserv")
	}
}
