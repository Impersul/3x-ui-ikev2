package main

import (
	"os"
	"strings"
	"testing"
)

func TestScriptsNipoWiring(t *testing.T) {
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
		"38.${plain} NipoVPN",
		"[0-38]",
		"x-ui setup-nipo",
		`"setup-nipo")`,
		"setup_nipo_for_lifecycle()",
		"nipo_menu",
		`NIPO_VERSION="3.2.0"`,
		`NIPO_SHA256_AMD64="1111dd6ccda9475e9ca0d4925fb62b7754cd1037cc0a24ad5a3e1d3e138459ab"`,
		`NIPO_SHA256_ARM64="4c3d20ab53fa156c64a70743d789c9a2c76677da0274e7bd56953ce932886b3e"`,
		"nipovpn_${NIPO_VERSION}_amd64.deb",
		"nipovpn_${NIPO_VERSION}_arm64.deb",
		"dpkg-deb -x",
		"libyaml-cpp0.8",
		"libyaml-cpp0.7",
		"/usr/local/bin/nipovpn",
		"/etc/nipo/profiles",
		"x-ui-nipo-",
	)
	for _, name := range []string{"install.sh", "update.sh"} {
		contains(name, read(name),
			"XUI_INSTALL_NIPO",
			"setup_nipo()",
			"setup_nipo ",
			"menu 38",
		)
	}
	contains("Dockerfile", read("Dockerfile"), `ENV XUI_ENABLE_NIPO="false"`)
	contains("DockerEntrypoint.sh", read("DockerEntrypoint.sh"), "XUI_ENABLE_NIPO")
	contains("docker-compose.yml", read("docker-compose.yml"), `XUI_ENABLE_NIPO: "false"`)
	for _, name := range []string{"x-ui.service.debian", "x-ui.service.arch", "x-ui.service.rhel"} {
		contains(name, read(name), "-/etc/nipo")
	}
	contains("licenses/nipovpn-LICENSE.txt", read("licenses/nipovpn-LICENSE.txt"),
		"GNU GENERAL PUBLIC LICENSE")
	contains("NOTICE", read("NOTICE"), "NipoVPN v3.2.0")
}
