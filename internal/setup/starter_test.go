package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/signing/sshsig"
)

func readOrEmpty(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// With --yes, init makes the starter kind of machine: the delegated tag
// dev for the group team, with the admin in it, signed in a commit of its
// own. Its output still gives one anchor, the organisation's.
func TestStarterLocalGit(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	r := w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor"))
	for _, want := range []string{
		"Made the kind of machine dev, delegated: everyone in group:team logs in there and has sudo (machines/dev.yaml, signed with your key).",
		"init makes no group of its own, so it made the group team, with you as its member",
		"Add a machine with bunkhouse machine add --tags dev.",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("init lacks %q:\n%s", want, r.stdout)
		}
	}
	if n := len(anchorRE.FindAllString(r.stdout, -1)); n != 1 {
		t.Errorf("%d anchors in init's output:\n%s", n, r.stdout)
	}
	if got := string(mustRead(t, filepath.Join(dir, "machines/dev.yaml"))); got != "schema: 1\nkind: delegated\nlogin: [group:team]\nsudo: [group:team]\n" {
		t.Errorf("dev.yaml:\n%s", got)
	}
	if got := string(mustRead(t, filepath.Join(dir, "groups.yaml"))); !strings.Contains(got, "  team:\n    gid: ") || !strings.Contains(got, "    members: [user:tim]\n") {
		t.Errorf("groups.yaml:\n%s", got)
	}
	if log := w.git(dir, "log", "--format=%s"); !strings.HasPrefix(log, "Add the delegated tag dev and the group team\nAdd the person tim\n") {
		t.Errorf("log:\n%s", log)
	}
	if files := w.git(dir, "show", "--name-only", "--format=", "HEAD"); !strings.Contains(files, "privileged.sig.json") || !strings.Contains(files, "retired-ids") {
		t.Errorf("the starter's commit has %s", files)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}
	// It is accepted as it is: check passes, and the first machine needs
	// no YAML.
	src, err := dirsource.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if err := edit.Check(src, &edit.Change{}, w.deps(false).now()); err != nil {
		t.Error(err)
	}
	r = w.must(w.command(dir, "", "machine", "add", "--tags", "dev", "--bundle", "/srv/bundle"))
	if !strings.Contains(r.stdout, "-tags tag:dev -kind delegated") {
		t.Errorf("machine add:\n%s", r)
	}
	r = w.must(w.command(dir, "", "tag", "show", "dev"))
	if !strings.Contains(r.stdout, "tag:dev, delegated\n") || !strings.Contains(r.stdout, "  sudo                  group:team\n") {
		t.Errorf("tag show:\n%s", r)
	}
}

// --no-starter-tag makes neither; a directory outside Git cannot be signed
// here, so init says how to make them later.
func TestStarterNot(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "a")
	r := w.must(w.run(false, "", "--yes", "--no-starter-tag", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor"))
	if _, err := os.Stat(filepath.Join(dir, "machines/dev.yaml")); err == nil || strings.Contains(r.stdout, "starter") || strings.Contains(readOrEmpty(filepath.Join(dir, "groups.yaml")), "team") {
		t.Errorf("--no-starter-tag:\n%s", r)
	}

	w = newWorld(t)
	pub, _ = w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir = filepath.Join(w.root, "b")
	r = w.must(w.run(false, "", "--yes", "--host", "dir", "--admin", "tim="+pub, "--dir", dir))
	if _, err := os.Stat(filepath.Join(dir, "machines/dev.yaml")); err == nil || !strings.Contains(r.stdout, "No starter kind of machine: the policy directory is not in Git") ||
		!strings.Contains(r.stdout, "bunkhouse group add team --member user:NAME, then bunkhouse tag add dev --delegated --login group:team --sudo group:team") {
		t.Errorf("--host dir:\n%s", r)
	}
}

// On a terminal init asks, yes by default; on GitHub the starter is in
// what init pushes to main.
func TestStarterInteractive(t *testing.T) {
	for _, c := range []struct {
		answer string
		made   bool
	}{{"", true}, {"n", false}} {
		w := newWorld(t)
		_, k := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
		w.agent = []string{keyLine(k, "tim@laptop")}
		dir := filepath.Join(w.root, "work", "policy")
		r := w.must(w.run(true, lines(
			"Acme Research", "example.com", "", "", // team, domain, directory: none, GitHub
			"", "", "", "", // owner, repo, publishing repo, branch
			dir,
			"", "", "", "n", "", "", "", "", "", // tim, his key, no further admin, no second key, ..., ttls
			"y",      // create
			c.answer, // the starter kind
		)))
		if !strings.Contains(r.stderr, "Make a `dev` machine kind where the team can log in and use sudo? [Y/n]") {
			t.Errorf("%q: the questions:\n%s", c.answer, r.stderr)
		}
		bare := w.gh.GitDirs["tim/bunkhouse-policy"]
		files := w.git(bare, "ls-tree", "-r", "--name-only", "main")
		if made := strings.Contains(files, "machines/dev.yaml"); made != c.made {
			t.Errorf("%q: machines/dev.yaml on GitHub's main: %v\n%s", c.answer, made, r.stdout)
		}
		if !c.made && !strings.Contains(r.stdout, "No starter kind of machine. bunkhouse tag add NAME --delegated or --protected makes one.") {
			t.Errorf("no: %s", r.stdout)
		}
	}
}

// With a directory init adds no person, so team starts empty, and init
// says how to fill it once the sync job has run.
func TestStarterDirectory(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "tim", "policy")
	r := w.must(w.run(false, "", "--yes", "--allow-unprotected", "--admin", "tim="+pub, "--dir", dir, "--directory", "google", "--domain", "example.com"))
	if !strings.Contains(r.stdout, "it made the group team, empty for now: once the sync job has mirrored your directory's groups, bunkhouse group set team --add-member group:NAME puts one in it") {
		t.Errorf("init:\n%s", r)
	}
	if got := string(mustRead(t, filepath.Join(dir, "groups.yaml"))); !strings.Contains(got, "  team:\n    gid: ") || !strings.Contains(got, "    members: []\n") {
		t.Errorf("groups.yaml:\n%s", got)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}
}
