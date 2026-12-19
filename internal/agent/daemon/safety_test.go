package daemon_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/sshdrop"
	"bunkhouse.io/internal/authkeys/keyfile"
)

// TestSSHDCheckedWhenItsConfigurationChanges is C3, condition 7, after
// enrollment: the agent checks sshd's effective configuration again when a
// file sshd reads changes, not only when it rewrites its drop-in, and
// publishes no keys while it fails.
func TestSSHDCheckedWhenItsConfigurationChanges(t *testing.T) {
	w := newWorld(t)
	w.agent.SSHD = w.fake
	w.fake.Files[sshdrop.ConfigPath] = []byte("Include /etc/ssh/sshd_config.d/*.conf\n")
	dropIn, err := sshdrop.Content([]string{"root", "lou"})
	if err != nil {
		t.Fatal(err)
	}
	w.fake.Files[sshdrop.Path] = dropIn
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; !ok {
		t.Fatal("no keys for sarah")
	}

	// A file read before the drop-in opens a way around the key lookup.
	early := "/etc/ssh/sshd_config.d/00-aaa.conf"
	w.fake.Files[early] = []byte("Match User sarah\n\tAuthorizedKeysFile .ssh/authorized_keys\n")
	w.log.Reset()
	if err := w.agent.Reconcile(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	for _, name := range []string{"sarah", "tim", "priya"} {
		if _, ok := w.fake.Files[keyfile.Dir+"/"+name]; ok {
			t.Errorf("%s has keys while condition 7 fails", name)
		}
	}
	if a, ok := w.account("sarah"); !ok || a.Shell == core.LockedShell {
		t.Errorf("sarah is not served: %+v", a)
	}
	if !strings.Contains(w.log.String(), "condition 7") || !strings.Contains(w.log.String(), "Fix:") {
		t.Errorf("not reported\n%s", w.log.String())
	}
	if string(w.fake.Files[sshdrop.Path]) != string(dropIn) {
		t.Error("the drop-in was rewritten")
	}

	// Closed again: the keys come back.
	delete(w.fake.Files, early)
	if err := w.agent.Reconcile(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; !ok {
		t.Error("no keys for sarah once sshd holds her to the key lookup again")
	}
}

// TestSudoCondition is C3, condition 3, after enrollment: an account that
// a sudo rule of the host's own empowers is not served, from its first
// reconcile, and stays so until the sudo rules change.
func TestSudoCondition(t *testing.T) {
	w := newWorld(t)
	w.fake.SudoRules = map[string][]string{"sarah": {"(ALL) NOPASSWD: ALL"}}
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; ok {
		t.Error("sarah has keys")
	}
	if a, ok := w.account("sarah"); ok && a.Shell != core.LockedShell {
		t.Errorf("sarah is served as %+v", a)
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/tim"]; !ok {
		t.Error("tim lost his keys")
	}
	if !strings.Contains(w.log.String(), "condition 3") {
		t.Errorf("not reported\n%s", w.log.String())
	}

	// Locked, she is in no group a rule might name, and sudo answers for
	// her as the agent wrote. She stays unserved all the same.
	w.fake.SudoRules = nil
	if err := w.agent.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; ok {
		t.Error("sarah is served again while the sudo rules are unchanged")
	}

	// The host's sudo rules change: she is asked about again, and served.
	w.fake.Files["/etc/sudoers"] = []byte("Defaults env_reset\n")
	if err := w.agent.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; !ok {
		t.Errorf("sarah is not served once the rules changed\n%s", w.log.String())
	}
}

// A sudo that cannot answer for an account fails it closed for that
// reconcile only: it is no answer that a rule grants something, so it is
// not kept, and the account is served once sudo answers again.
func TestSudoCannotAnswer(t *testing.T) {
	w := newWorld(t)
	w.fake.SudoFails = map[string]int{"sarah": 1}
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; ok {
		t.Error("sarah has keys while sudo cannot answer for her")
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/tim"]; !ok {
		t.Error("tim lost his keys")
	}
	w.fake.SudoFails = nil
	if err := w.agent.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; !ok {
		t.Errorf("sarah is not served once sudo answers\n%s", w.log.String())
	}
}
