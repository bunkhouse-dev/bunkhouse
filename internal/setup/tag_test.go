package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing/sshsig"
)

// bunkhouse tag, with local Git: a new tag and a change to a signed key
// are signed in the same commit, through bunkhouse sign; a change to who
// logs in is not. The kind never changes.
func TestTagLocalGit(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, account := w.key("tim", "id_admin", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor"))
	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub))
	w.must(w.command(dir, "", "group", "add", "eng", "--member", "user:sarah", "--member", "user:tim"))
	sig := func() string { return w.git(dir, "rev-parse", "HEAD:privileged.sig.json") }

	// A delegated tag: signed and committed in one change.
	before := sig()
	r := w.must(w.command(dir, "", "tag", "add", "dev", "--delegated", "--login", "group:eng", "--sudo", "group:eng", "--local-group", "docker=group:eng", "--yes"))
	if !strings.Contains(r.stdout, "Committed on main") || !strings.Contains(r.stdout, "The change is signed") {
		t.Errorf("tag add:\n%s", r)
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Add the delegated tag dev" {
		t.Errorf("commit %q", log)
	}
	if files := w.git(dir, "show", "--name-only", "--format=", "HEAD"); !strings.Contains(files, "machines/dev.yaml") || !strings.Contains(files, "privileged.sig.json") || !strings.Contains(files, "retired-ids") {
		t.Errorf("the commit has %s", files)
	}
	if got := string(mustRead(t, filepath.Join(dir, "machines/dev.yaml"))); got != "schema: 1\nkind: delegated\nlogin: [group:eng]\nsudo: [group:eng]\nlocal_groups:\n  docker: [group:eng]\n" {
		t.Errorf("dev.yaml:\n%s", got)
	}
	if !strings.Contains(w.git(dir, "show", "HEAD:retired-ids"), "\ntag dev delegated ") {
		t.Error("no tag line in retired-ids")
	}
	if sig() == before {
		t.Error("the snapshot did not change")
	}

	// Who logs in is not signed.
	before = sig()
	r = w.must(w.command(dir, "", "tag", "set", "dev", "--remove-sudo", "group:eng", "--add-sudo", "user:tim"))
	if !strings.Contains(r.stdout, "No signature is needed") || sig() != before {
		t.Errorf("tag set, unsigned:\n%s", r)
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Change the tag dev: take group:eng out of sudo, add user:tim to sudo" {
		t.Errorf("commit %q", log)
	}

	// The kind never changes, and a key on the wrong kind is refused.
	if r := w.command(dir, "", "tag", "set", "dev", "--protected", "--add-login", "user:tim"); r.code == 0 || !strings.Contains(r.stderr, "a tag's kind never changes: tag:dev is delegated") || !strings.Contains(r.stderr, "bunkhouse tag add NAME --protected") {
		t.Errorf("a change of kind: %s", r)
	}
	if r := w.command(dir, "", "tag", "set", "dev", "--allow-local-group", "render"); r.code == 0 || !strings.Contains(r.stderr, "a key on the wrong kind of tag is an error, not ignored") {
		t.Errorf("wrong kind: %s", r)
	}

	// machine add now knows the kind.
	r = w.must(w.command(dir, "", "machine", "add", "--tags", "dev", "--bundle", "/srv/bundle"))
	if !strings.Contains(r.stdout, "-tags tag:dev -kind delegated") {
		t.Errorf("machine add:\n%s", r)
	}

	// A protected tag, its allowed groups signed, then a standing admin.
	w.must(w.command(dir, "", "tag", "add", "gpu", "--protected", "--login", "group:eng", "--allow-local-group", "render", "--local-group", "render=group:eng", "--yes"))
	if r := w.command(dir, "", "tag", "set", "gpu", "--add-sudo", "user:tim"); r.code == 0 || !strings.Contains(r.stderr, "sudo is allowed only on a delegated tag") {
		t.Errorf("sudo on protected: %s", r)
	}
	if r := w.command(dir, "", "tag", "set", "gpu", "--disallow-local-group", "render", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "still gives render") {
		t.Errorf("disallow in use: %s", r)
	}
	if r := w.command(dir, "", "tag", "set", "gpu", "--add-standing-admin", "user:tim", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "no file people/admin-keys/tim.pub") {
		t.Errorf("a standing admin without an admin account: %s", r)
	}
	os.MkdirAll(filepath.Join(dir, "people/admin-keys"), 0o755)
	os.WriteFile(filepath.Join(dir, "people/admin-keys/tim.pub"), []byte(keyLine(account, "tim@laptop")+"\n"), 0o644)
	w.must(w.command(dir, "", "sign", "--yes"))
	before = sig()
	r = w.must(w.command(dir, "", "tag", "set", "gpu", "--add-standing-admin", "user:tim", "--yes"))
	if !strings.Contains(r.stdout, "+ tag gpu: standing admin tim-admin") || sig() == before {
		t.Errorf("a standing admin, signed:\n%s", r)
	}
	if got := string(mustRead(t, filepath.Join(dir, "machines/gpu.yaml"))); got != "schema: 1\nkind: protected\nlogin: [group:eng]\nallowed_local_groups: [render]\nlocal_groups:\n  render: [group:eng]\nstanding_admins: [user:tim]\n" {
		t.Errorf("gpu.yaml:\n%s", got)
	}

	// Per-person limits are not signed, even on a protected tag.
	before = sig()
	r = w.must(w.command(dir, "", "tag", "set", "gpu", "--user-memory", "64G", "--user-cpus", "0.5", "--user-tasks", "4096"))
	if !strings.Contains(r.stdout, "No signature is needed") || sig() != before {
		t.Errorf("tag set --user-memory, unsigned:\n%s", r)
	}
	if got := string(mustRead(t, filepath.Join(dir, "machines/gpu.yaml"))); !strings.HasSuffix(got, "standing_admins: [user:tim]\nuser_limits:\n  memory: 64G\n  cpus: \"0.5\"\n  tasks: 4096\n") {
		t.Errorf("gpu.yaml:\n%s", got)
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != `Change the tag gpu: set user_limits memory to 64G, set user_limits cpus to "0.5", set user_limits tasks to 4096` {
		t.Errorf("commit %q", log)
	}
	w.must(w.command(dir, "", "tag", "set", "gpu", "--user-cpus", "16"))
	if r := w.command(dir, "", "tag", "set", "gpu", "--user-memory", "64g"); r.code == 0 || !strings.Contains(r.stderr, "it is a whole number and K, M, G or T") {
		t.Errorf("--user-memory 64g: %s", r)
	}

	// show and list.
	r = w.must(w.command(dir, "", "tag", "show", "gpu"))
	for _, want := range []string{"tag:gpu, protected\n", "  Log in                group:eng\n", "  Standing admins       user:tim\n", "  Allowed local groups  render\n", "  Local groups          render: group:eng\n", "  Per-person limits     memory 64G, 16 CPUs, 4096 tasks\n", "  Machines              none\n"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("show lacks %q:\n%s", want, r.stdout)
		}
	}
	r = w.must(w.command(dir, "", "tag", "list", "--json"))
	var infos []tagInfo
	if err := json.Unmarshal([]byte(r.stdout), &infos); err != nil || len(infos) != 2 || infos[0].Name != "dev" || infos[0].Kind != "delegated" || strings.Join(infos[0].LocalGroups["docker"], ",") != "group:eng" ||
		infos[0].UserLimits != nil || infos[1].UserLimits == nil || *infos[1].UserLimits != (limitsInfo{Memory: "64G", CPUs: "16", Tasks: 4096}) {
		t.Errorf("list --json: %v\n%s", err, r)
	}
	w.must(w.command(dir, "", "tag", "set", "gpu", "--no-user-limits"))
	if got := string(mustRead(t, filepath.Join(dir, "machines/gpu.yaml"))); strings.Contains(got, "user_limits") {
		t.Errorf("gpu.yaml after --no-user-limits:\n%s", got)
	}

	// A tag nothing uses goes, signed; its name comes back only with its
	// kind.
	before = sig()
	r = w.must(w.command(dir, "", "tag", "remove", "dev", "--yes"))
	if _, err := os.Stat(filepath.Join(dir, "machines/dev.yaml")); err == nil || sig() == before {
		t.Errorf("tag remove:\n%s", r)
	}
	if r := w.command(dir, "", "tag", "add", "dev", "--protected", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "the tag dev was delegated before") {
		t.Errorf("dev again, protected: %s", r)
	}
	// A group a tag uses stays.
	if r := w.command(dir, "", "group", "remove", "eng"); r.code == 0 || !strings.Contains(r.stderr, "login, local_groups.render of tag:gpu") {
		t.Errorf("group remove in use: %s", r)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}

	for _, args := range [][]string{
		{"tag", "add", "x"},
		{"tag", "add", "x", "--delegated", "--protected"},
		{"tag", "add", "x", "--delegated", "--local-group", "docker"},
		{"tag", "set", "gpu", "--delegated", "--protected"},
		{"tag", "show"},
		{"tag", "remove"},
	} {
		if r := w.command(dir, "", args...); r.code != cli.ExitUsage {
			t.Errorf("%q: %s", args, r)
		}
	}
}

// On GitHub with review: the signed tag goes on a branch of its own and is
// proposed, with the signature in the same change.
func TestTagGitHub(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--admin", "tim="+pub, "--dir", dir))
	w.must(w.command(dir, "", "tag", "add", "ci", "--protected", "--admin-only", "--yes"))
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	if len(rp.Pulls) != 1 || rp.Pulls[0].Head != "bunkhouse/tag-add-ci" || rp.Pulls[0].Title != "Add the protected tag ci" {
		t.Fatalf("pull requests: %+v", rp.Pulls)
	}
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]
	if files := w.git(bare, "diff", "--name-only", "main", "bunkhouse/tag-add-ci"); !strings.Contains(files, "machines/ci.yaml") || !strings.Contains(files, "privileged.sig.json") {
		t.Errorf("the change: %s", files)
	}
	if w.git(dir, "symbolic-ref", "--short", "HEAD") != "main" {
		t.Error("left off main")
	}
}
