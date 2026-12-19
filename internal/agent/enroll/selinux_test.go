package enroll_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/enroll"
)

// On the RHEL family with SELinux enabled, enrollment needs the package's
// policy module, and gives the agent's directories their labels.
func TestEnrollSELinux(t *testing.T) {
	w, a := rhelWorld(t, "minimal", minimalNsswitch)
	w.fake.SELinux = true
	_, err := w.rhelEnroller(a).Enroll(t.Context(), w.options())
	if err == nil || !strings.Contains(err.Error(), "its policy has no bunkhouse module") {
		t.Fatalf("without the module: %v", err)
	}
	if _, there := w.fake.Files[enroll.AuthselectRecordPath]; there || len(a.calls) != 0 {
		t.Errorf("changed the host before refusing: %q", a.calls)
	}

	w.fake.SELinuxModules = []string{"bunkhouse"}
	if _, err := w.rhelEnroller(a).Enroll(t.Context(), w.options()); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if !slices.Contains(w.fake.Relabeled, "-R "+enroll.VarDir) {
		t.Errorf("relabelled %q", w.fake.Relabeled)
	}
}
