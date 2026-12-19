package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
)

// bunkhouse service-account, with local Git: add, keys, remove and restore
// are each one unsigned commit on main; show and list read them back; and
// group takes the account as a member.
func TestServiceAccountLocalGit(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	ciPub, _ := w.key("ci", "id_ed25519", sshsig.KeyTypeEd25519)
	newPub, _ := w.key("ci", "id_ed25519_2", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor"))
	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub))
	signed := w.git(dir, "rev-parse", "HEAD:privileged.sig.json")

	r := w.must(w.command(dir, "", "service-account", "add", "ansible", "Ansible", "--key", ciPub, "--group", "deployers"))
	for _, want := range []string{"ansible has UID 10002 and no sub-ID block", "Nothing logs in as ansible until a tag lets it: bunkhouse tag set TAG --add-login user:ansible.", "No signature is needed", "Committed on main"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("add: no %q in:\n%s", want, r)
		}
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Add the service account ansible" {
		t.Errorf("commit %q", log)
	}
	services := filepath.Join(dir, "people", "service-accounts.yaml")
	if got := string(mustRead(t, services)); got != "schema: 1\nservice_accounts:\n  ansible:\n    uid: 10002\n    name: \"Ansible\"\n    status: active\n" {
		t.Errorf("service-accounts.yaml:\n%s", got)
	}
	if !strings.HasSuffix(w.git(dir, "show", "HEAD:retired-ids"), "uid 10002 ansible 2026-12-17\ngid 40100 deployers 2026-12-17") {
		t.Errorf("retired-ids:\n%s", w.git(dir, "show", "HEAD:retired-ids"))
	}
	r = w.must(w.command(dir, "", "service-account", "add", "batch-runner", "Batch runner", "--subids"))
	if !strings.Contains(r.stdout, "batch-runner has UID 10003 and the sub-ID block from 1879179264.") {
		t.Errorf("add --subids:\n%s", r)
	}
	// People and service accounts share one namespace.
	if r := w.command(dir, "", "service-account", "add", "sarah", "Sarah's robot"); r.code == 0 || !strings.Contains(r.stderr, "sarah is a person already") {
		t.Errorf("a person's name: %s", r)
	}
	if r := w.command(dir, "", "person", "add", "ansible", "Ansible", "--key", sarahPub); r.code == 0 || !strings.Contains(r.stderr, "ansible is a service account already") {
		t.Errorf("a person with a service account's name: %s", r)
	}

	// group takes it as a member, as it takes a person.
	w.must(w.command(dir, "", "group", "set", "deployers", "--add-member", "user:batch-runner"))
	if g := string(mustRead(t, filepath.Join(dir, "groups.yaml"))); !strings.Contains(g, "members: [user:ansible, user:batch-runner]") {
		t.Errorf("groups.yaml:\n%s", g)
	}

	// keys replaces its keys.
	w.must(w.command(dir, "", "service-account", "keys", "ansible", "--key", newPub))
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Set the keys of the service account ansible" {
		t.Errorf("commit %q", log)
	}
	keys := string(mustRead(t, filepath.Join(dir, "people", "keys", "ansible.pub")))
	if strings.Contains(keys, firstField(t, ciPub, 1)) || !strings.Contains(keys, firstField(t, newPub, 1)) {
		t.Errorf("ansible.pub:\n%s", keys)
	}
	if r := w.must(w.command(dir, "", "service-account", "keys", "ansible", "--key", newPub)); !strings.Contains(r.stdout, "nothing to change") {
		t.Errorf("the same keys:\n%s", r)
	}

	// show and list, for people and for scripts.
	r = w.must(w.command(dir, "", "service-account", "show", "ansible"))
	if !strings.Contains(r.stdout, "user:ansible (service account)\n  Name      Ansible\n  UID       10002\n  Sub-IDs   none\n  Status    active\n  Keys      ssh-ed25519 SHA256:") ||
		!strings.Contains(r.stdout, "  Named in  a member of the group deployers\n") {
		t.Errorf("show:\n%s", r)
	}
	r = w.must(w.command(dir, "", "service-account", "show", "batch-runner", "--json"))
	var info serviceInfo
	if err := json.Unmarshal([]byte(r.stdout), &info); err != nil || info.SubIDs == nil || *info.SubIDs != 1879179264 || len(info.Keys) != 0 || info.Status != "active" {
		t.Errorf("show --json: %v\n%s", err, r)
	}
	r = w.must(w.command(dir, "", "service-account", "list"))
	if r.stdout != "user:ansible                   uid 10002  active   1 key(s)  Ansible\nuser:batch-runner              uid 10003  active   0 key(s)  Batch runner\n" {
		t.Errorf("list:\n%q", r.stdout)
	}
	if r := w.command(dir, "", "service-account", "show", "ansibel"); r.code == 0 || !strings.Contains(r.stderr, `(did you mean "ansible"?)`) {
		t.Errorf("show a typo: %s", r)
	}

	// remove and restore change the status and no other byte.
	os.WriteFile(services, []byte(strings.Replace(string(mustRead(t, services)), "service_accounts:\n", "service_accounts:\n  # robots\n", 1)), 0o644)
	w.git(dir, "commit", "-qam", "a comment")
	before := string(mustRead(t, services))
	w.must(w.command(dir, "", "service-account", "remove", "ansible"))
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Remove the service account ansible" {
		t.Errorf("commit %q", log)
	}
	if got := string(mustRead(t, services)); got != strings.Replace(before, "status: active", "status: removed", 1) {
		t.Errorf("removed:\n%s", got)
	}
	if r := w.command(dir, "", "service-account", "remove", "ansible"); r.code == 0 || !strings.Contains(r.stderr, "ansible is removed already") {
		t.Errorf("removed twice: %s", r)
	}
	w.must(w.command(dir, "", "service-account", "restore", "ansible"))
	if got := string(mustRead(t, services)); got != before {
		t.Errorf("restored:\n%s", got)
	}
	if r := w.command(dir, "", "service-account", "remove", "sarah"); r.code == 0 || !strings.Contains(r.stderr, "bunkhouse person remove") {
		t.Errorf("a person: %s", r)
	}

	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}
	if w.git(dir, "rev-parse", "HEAD:privileged.sig.json") != signed {
		t.Error("a service-account change touched the signed snapshot")
	}
}

// firstField is field i of the first line of a key file.
func firstField(t *testing.T, path string, i int) string {
	t.Helper()
	return strings.Fields(string(mustRead(t, path)))[i]
}
