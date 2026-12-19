//go:build linux

package main

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/cli/clitest"
)

// bunkhouse status shows the policy where there is one, and is the host
// agent's report anywhere else: here, with no policy and no settings.
func TestStatusOutsideAPolicyIsTheHostsReport(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Chdir(dir)
	// The host's report needs root, and an enrolled host.
	got := clitest.RunProgram(t, program(), "status")
	if got.Code != 1 || got.Stdout != "" || !strings.Contains(got.Stderr, "the agent's records are root's") && !strings.Contains(got.Stderr, "this host is not enrolled") {
		t.Errorf("bunkhouse status outside a policy: %+v, want the host agent's", got)
	}
	got = clitest.RunProgram(t, program(), "status", "--dir", dir)
	if got.Code != 1 || !strings.Contains(got.Stderr, "is not a policy directory") {
		t.Errorf("bunkhouse status --dir: %+v", got)
	}
}
