package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// x-ui.sh defines an install() shell function that reruns the panel
// installer. A bare `install -m ...` coreutils call inside x-ui.sh
// therefore recurses into the installer instead of copying a file
// (the EZTunnel setup loop fixed in v3.12.8). Coreutils invocations
// must go through `command install` in every lifecycle script.
func TestScriptsNoBareCoreutilsInstall(t *testing.T) {
	bare := regexp.MustCompile(`(?m)^[ \t]*install[ \t]+-`)
	for _, name := range []string{"x-ui.sh", "install.sh", "update.sh"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if loc := bare.FindIndex(b); loc != nil {
			line := 1 + strings.Count(string(b[:loc[0]]), "\n")
			t.Errorf("%s:%d: bare coreutils install call; use `command install` (install() function shadows it in x-ui.sh)", name, line)
		}
	}
	xui, err := os.ReadFile("x-ui.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(xui), `command install -m 0755 "${tmpdir}/eztunnel-linux/bin/eztunnel" /usr/local/bin/eztunnel`) {
		t.Error("x-ui.sh missing command install for eztunnel binary")
	}
}
