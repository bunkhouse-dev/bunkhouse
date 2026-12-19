//go:build linux

package packaging_test

import (
	"path"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/sshdrop"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/packaging"
)

// unitSettings returns the values of each setting of the [Service] section
// of the unit, in order.
func unitSettings(t *testing.T) map[string][]string {
	t.Helper()
	settings := map[string][]string{}
	section := ""
	for line := range strings.SplitSeq(string(packaging.Unit), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			section = line
		case section == "[Service]":
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("a line of [Service] with no =: %q", line)
			}
			settings[key] = append(settings[key], value)
		}
	}
	return settings
}

// TestUnitLetsTheAgentWrite checks that the agent's sandbox leaves writable
// every directory the agent writes in while it runs as the service, and
// nothing above them that it does not need: ProtectSystem=strict makes the
// rest read-only. A file replaced through a new file beside it, or under a
// lock beside it, needs its directory, not only itself.
func TestUnitLetsTheAgentWrite(t *testing.T) {
	s := unitSettings(t)
	if got := s["ProtectSystem"]; !slices.Equal(got, []string{"strict"}) {
		t.Errorf("ProtectSystem is %q, want strict", got)
	}
	var writable []string
	for _, v := range s["ReadWritePaths"] {
		for _, p := range strings.Fields(v) {
			writable = append(writable, strings.TrimPrefix(p, "-"))
		}
	}
	under := func(p string) bool {
		return slices.ContainsFunc(writable, func(w string) bool { return p == w || strings.HasPrefix(p, w+"/") })
	}
	dirs := map[string]string{
		path.Dir(apply.SubUIDFile):            "sub-IDs, replaced under a lock",
		path.Dir(apply.SubGIDFile):            "sub-IDs, replaced under a lock",
		path.Dir(apply.GroupFile):             "local group members, which gpasswd writes",
		path.Dir(apply.GShadowFile):           "local group members, which gpasswd writes",
		system.SudoersDir:                     "sudo drop-ins",
		path.Dir(sshdrop.Path):                "the sshd drop-in",
		"/run/sshd":                           "sshd's directory, which sshd -t needs",
		system.SecretsDir:                     "secrets",
		accountview.Dir:                       "account views",
		system.DropInDir:                      "secrets' drop-ins for services",
		keyfile.Dir:                           "the published keys",
		table.Dir:                             "the NSS table",
		system.AdminHomesDir:                  "admin homes",
		strings.TrimSuffix(core.HomeDir, "/"): "homes",
		system.CronDir:                        "crontabs ended at a teardown",
		system.AtDir:                          "at jobs ended at a teardown",
		system.StagingDir:                     "content staged for a transient unit",
		system.OutsideDir:                     "what a transient unit's program prints",
	}
	for _, root := range names.SharedFolderRoots {
		dirs[root] = "a root of shared folders"
	}
	for dir, what := range dirs {
		if !under(dir) {
			t.Errorf("%s (%s) is not writable: ReadWritePaths are %q", dir, what, writable)
		}
	}
	for _, kept := range []string{"/usr", "/boot", "/opt", "/root", "/var", "/var/lib"} {
		if under(kept) {
			t.Errorf("%s is writable, and the agent writes nothing there", kept)
		}
	}
	// ProtectSystem=strict leaves /root to ProtectHome=, which would take
	// /home with it.
	var readOnly []string
	for _, v := range s["ReadOnlyPaths"] {
		for _, p := range strings.Fields(v) {
			readOnly = append(readOnly, strings.TrimPrefix(p, "-"))
		}
	}
	if !slices.Contains(readOnly, "/root") {
		t.Errorf("/root is writable: ReadOnlyPaths are %q", readOnly)
	}
	for _, v := range s["RestrictSUIDSGID"] {
		if v != "no" && v != "false" && v != "0" && v != "off" {
			t.Errorf("RestrictSUIDSGID=%s refuses the setgid bit of a shared folder", v)
		}
	}
}
