//go:build !linux

package main

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/cli/clitest"
)

// Where the agent does not run, bunkhouse status outside a policy says where
// the host's report is to be had.
func TestStatusOutsideAPolicySaysWhereTheHostsReportRuns(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Chdir(dir)
	for _, args := range [][]string{{"status"}, {"status", "--host"}} {
		got := clitest.RunProgram(t, program(), args...)
		if got.Code != 1 || got.Stdout != "" || !strings.Contains(got.Stderr, "runs on an enrolled machine") {
			t.Errorf("bunkhouse %q: %+v, want the pointer to an enrolled machine", args, got)
		}
	}
}
