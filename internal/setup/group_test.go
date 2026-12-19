package setup

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing/sshsig"
)

// bunkhouse group, with local Git: each change is committed on main,
// unsigned, and show and list read it back.
func TestGroupLocalGit(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor"))
	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub))
	signed := w.git(dir, "rev-parse", "HEAD:privileged.sig.json")

	r := w.must(w.command(dir, "", "group", "add", "ml-research", "--member", "user:sarah", "--member", "user:tim"))
	if !strings.Contains(r.stdout, "No signature is needed") || !strings.Contains(r.stdout, "Committed on main") || !strings.Contains(r.stdout, "GID 40100") {
		t.Errorf("group add:\n%s", r)
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Add the group ml-research" {
		t.Errorf("commit %q", log)
	}
	if g := string(mustRead(t, filepath.Join(dir, "groups.yaml"))); g != "schema: 1\ngroups:\n  ml-research:\n    gid: 40100\n    members: [user:sarah, user:tim]\n" {
		t.Errorf("groups.yaml:\n%s", g)
	}
	if !strings.HasSuffix(w.git(dir, "show", "HEAD:retired-ids"), "gid 40100 ml-research 2026-12-17") {
		t.Error("no retired-ids line")
	}

	// A person typed without user: is refused with the form that exists.
	if r := w.command(dir, "", "group", "set", "ml-research", "--add-member", "sarah"); r.code == 0 || !strings.Contains(r.stderr, `(did you mean "user:sarah"?)`) {
		t.Errorf("a bare name: %s", r)
	}
	w.must(w.command(dir, "", "group", "add", "ml-platform"))
	r = w.must(w.command(dir, "", "group", "set", "ml-research", "--remove-member", "user:tim", "--add-member", "group:ml-platform"))
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Change the group ml-research: take out user:tim, add group:ml-platform" {
		t.Errorf("commit %q\n%s", log, r)
	}
	if g := string(mustRead(t, filepath.Join(dir, "groups.yaml"))); !strings.Contains(g, "  ml-research:\n    gid: 40100\n    members: [group:ml-platform, user:sarah]\n") {
		t.Errorf("groups.yaml:\n%s", g)
	}

	// show and list, for people and for scripts.
	r = w.must(w.command(dir, "", "group", "show", "ml-platform"))
	if !strings.Contains(r.stdout, "group:ml-platform\n  GID       40101\n  From      groups.yaml\n  Members   none\n  Used by   a member of the group ml-research\n") {
		t.Errorf("show:\n%s", r)
	}
	r = w.must(w.command(dir, "", "group", "list", "--json"))
	var infos []groupInfo
	if err := json.Unmarshal([]byte(r.stdout), &infos); err != nil || len(infos) != 2 || infos[1].Name != "ml-research" || strings.Join(infos[1].Members, ",") != "group:ml-platform,user:sarah" {
		t.Errorf("list --json: %v\n%s", err, r)
	}
	if r := w.command(dir, "", "group", "show", "ml-reserch"); r.code == 0 || !strings.Contains(r.stderr, `(did you mean "ml-research"?)`) {
		t.Errorf("show a typo: %s", r)
	}

	// A group in use stays; once nothing uses it, it goes.
	if r := w.command(dir, "", "group", "remove", "ml-platform"); r.code == 0 || !strings.Contains(r.stderr, "still in use, so it stays: a member of the group ml-research") {
		t.Errorf("remove in use: %s", r)
	}
	w.must(w.command(dir, "", "group", "set", "ml-research", "--remove-member", "group:ml-platform"))
	w.must(w.command(dir, "", "group", "remove", "ml-platform"))
	if g := string(mustRead(t, filepath.Join(dir, "groups.yaml"))); strings.Contains(g, "ml-platform") {
		t.Errorf("groups.yaml:\n%s", g)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}
	if w.git(dir, "rev-parse", "HEAD:privileged.sig.json") != signed {
		t.Error("a group change touched the signed snapshot")
	}

	// --write-only writes and commits nothing.
	head := w.git(dir, "rev-parse", "HEAD")
	w.must(w.command(dir, "", "group", "add", "ops", "--write-only"))
	if w.git(dir, "rev-parse", "HEAD") != head || !strings.Contains(string(mustRead(t, filepath.Join(dir, "groups.yaml"))), "  ops:") {
		t.Error("write-only")
	}
	w.git(dir, "checkout", "--quiet", "--", ".")

	for _, args := range [][]string{
		{"group", "add"},
		{"group", "add", "a", "b"},
		{"group", "set", "ml-research"},
		{"group", "show"},
		{"group", "list", "extra"},
		{"group", "remove"},
	} {
		if r := w.command(dir, "", args...); r.code != cli.ExitUsage {
			t.Errorf("%q: %s", args, r)
		}
	}
}

// On GitHub with review, a group change is proposed like any other.
func TestGroupGitHub(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--admin", "tim="+pub, "--dir", dir))
	w.must(w.command(dir, "", "group", "add", "team", "--member", "user:tim"))
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	if len(rp.Pulls) != 1 || rp.Pulls[0].Head != "bunkhouse/group-add-team" || rp.Pulls[0].Title != "Add the group team" {
		t.Fatalf("pull requests: %+v", rp.Pulls)
	}
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]
	if g := w.git(bare, "show", "bunkhouse/group-add-team:groups.yaml"); !strings.Contains(g, "members: [user:tim]") {
		t.Errorf("groups.yaml:\n%s", g)
	}
}
