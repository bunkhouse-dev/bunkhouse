package dirsync

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/dirsync/fakedir"
	"bunkhouse.io/internal/dirsync/idp"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
)

func gitIn(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// asSync is the environment of a commit the sync job makes.
var asSync = []string{"GIT_AUTHOR_NAME=" + AuthorName, "GIT_AUTHOR_EMAIL=" + AuthorEmail, "GIT_COMMITTER_NAME=" + AuthorName, "GIT_COMMITTER_EMAIL=" + AuthorEmail}

func verifyRange(t *testing.T, dir, base string, all bool) (bool, string) {
	t.Helper()
	var out bytes.Buffer
	ok, err := Verify(context.Background(), dir, base, all, &out)
	if err != nil {
		t.Fatal(err)
	}
	return ok, out.String()
}

func TestVerify(t *testing.T) {
	dir, _ := policyDir(t)
	start := gitIn(t, dir, nil, "rev-parse", "HEAD")

	// A real run of the job: its commit passes.
	fd := fakedir.New()
	fd.User(idp.User{ID: "u-tim", Email: "ana@example.com", Name: "Tim", GivenName: "Ana", FamilyName: "Okafor"})
	fd.User(idp.User{ID: "u-sarah", Email: "sarah@example.com", Name: "Sarah Chen", GivenName: "Sarah", FamilyName: "Chen"})
	if code, out := runCommand(t, testDeps(fd), "--policy", dir, "--push"); code != 0 {
		t.Fatalf("sync: exit %d\n%s", code, out)
	}
	if ok, out := verifyRange(t, dir, start, false); !ok || !strings.Contains(out, "Checked 1 commit") {
		t.Fatalf("the job's own commit:\n%s", out)
	}
	afterSync := gitIn(t, dir, nil, "rev-parse", "HEAD")

	// A person's commit is not the job's: checked only with --all.
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("ours\n"), 0o644)
	gitIn(t, dir, nil, "commit", "-qam", "readme")
	if ok, out := verifyRange(t, dir, afterSync, false); !ok || !strings.Contains(out, "Checked 0 commit") {
		t.Errorf("a person's commit:\n%s", out)
	}
	if ok, out := verifyRange(t, dir, afterSync, true); ok || !strings.Contains(out, "README.md") {
		t.Errorf("--all:\n%s", out)
	}

	// A commit that says it is the job's and changes another file fails.
	before := gitIn(t, dir, nil, "rev-parse", "HEAD")
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("theirs\n"), 0o644)
	gitIn(t, dir, asSync, "commit", "-qam", "sync: not really")
	if ok, out := verifyRange(t, dir, before, false); ok {
		t.Errorf("a sync commit outside its files passed:\n%s", out)
	}
	// A zero base checks HEAD alone.
	if ok, out := verifyRange(t, dir, strings.Repeat("0", 40), false); ok || !strings.Contains(out, "Checked 1 commit") {
		t.Errorf("zero base:\n%s", out)
	}
	// A base that is not in the repository: HEAD alone, or with --all an
	// error.
	missing := strings.Repeat("ab", 20)
	if ok, out := verifyRange(t, dir, missing, false); ok || !strings.Contains(out, "HEAD alone") {
		t.Errorf("missing base:\n%s", out)
	}
	if _, err := Verify(context.Background(), dir, missing, true, &bytes.Buffer{}); err == nil {
		t.Error("--all took a base that is not in the repository")
	}

	// The command.
	if code, out := runCommand(t, testDeps(fd), "--policy", dir, "--verify", start, "--all"); code != 1 || !strings.Contains(out, "check 13") {
		t.Errorf("command: exit %d\n%s", code, out)
	}
	if code, _ := runCommand(t, testDeps(fd), "--policy", dir, "--verify", start, "--push"); code != 2 {
		t.Errorf("--verify with --push: exit %d", code)
	}
}

// writer records what GitStore asks of it.
type writer struct {
	env    []string
	pushed [][2]string
}

func (w *writer) GitEnv(context.Context) ([]string, error) { return w.env, nil }
func (w *writer) Pushed(_ context.Context, base, commit string) error {
	w.pushed = append(w.pushed, [2]string{base, commit})
	return nil
}
func (w *writer) Refused() string { return "run bunkhouse init --repair" }

// mustRemoval is phase one of a run on dir.
func mustRemoval(t *testing.T, dir string, fd *fakedir.Dir) *edit.Change {
	t.Helper()
	src, err := dirsource.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	l, err := List(context.Background(), fd, mustSync(t, src))
	if err != nil {
		t.Fatal(err)
	}
	ph, err := Removals(src, l, time.Now())
	if err != nil || ph.Change == nil {
		t.Fatalf("Removals: %v", err)
	}
	return ph.Change
}

func mustSync(t *testing.T, src source.Source) *load.Sync {
	p, _ := load.Load(src)
	if p.Sync == nil {
		t.Fatal("no sync.yaml")
	}
	return p.Sync
}
