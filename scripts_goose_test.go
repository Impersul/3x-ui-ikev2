package main

import (
	"os"
	"strings"
	"testing"
)

func TestScriptsGooseWiring(t *testing.T) {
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
		"34.${plain} GooseRelay",
		"[0-35]",
		"x-ui setup-goose",
		`"setup-goose")`,
		"setup_goose_for_lifecycle()",
		"goose_menu",
		`GOOSE_VERSION="1.7.1"`,
		"command install -m 0755",
		"/usr/local/bin/goose-client",
		"/usr/local/bin/goose-server",
		"/etc/goose/profiles",
	)
	for _, name := range []string{"install.sh", "update.sh"} {
		contains(name, read(name),
			"XUI_INSTALL_GOOSE",
			"setup_goose()",
			"/usr/bin/x-ui setup-goose",
			"menu 34",
		)
	}
	contains("Dockerfile", read("Dockerfile"),
		`ENV XUI_ENABLE_GOOSE="false"`,
		"EXPOSE 8446/tcp",
	)
	contains("DockerEntrypoint.sh", read("DockerEntrypoint.sh"), "XUI_ENABLE_GOOSE")
	contains("docker-compose.yml", read("docker-compose.yml"), `XUI_ENABLE_GOOSE: "false"`)
	for _, name := range []string{"x-ui.service.debian", "x-ui.service.arch", "x-ui.service.rhel"} {
		contains(name, read(name), "-/etc/goose")
	}
	contains("licenses/goose-LICENSE.txt", read("licenses/goose-LICENSE.txt"), "MIT License")
	contains("NOTICE", read("NOTICE"), "GooseRelayVPN v1.7.1")
}
