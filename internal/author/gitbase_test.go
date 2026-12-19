package author

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
)

// gitIn runs git in dir with a committer of the tests.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// sign reads the accepted policy from a Git ref, with no copy of it in a
// directory: a change on a branch is signed against main, twice in a row,
// and a machine with no memory of the snapshots between finds them in
// main's history.
func TestSignGitBase(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	dir := t.TempDir()
	first := w.printedAnchor(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	gitIn(t, dir, "init", "--quiet", "--initial-branch=main")
	gitIn(t, dir, "add", ".")
	gitIn(t, dir, "commit", "--quiet", "-m", "start")

	gitIn(t, dir, "checkout", "--quiet", "-b", "change")
	addFirstLogin(t, dir)
	r := w.must(w.run("tim", "", signCommand, "sign", "--dir", dir, "--base-ref", "main", "--key", key, "--yes"))
	if !strings.Contains(r.stdout, "The accepted policy: main, commit ") || !strings.Contains(r.stdout, "Snapshot 2: 1 of the 1") {
		t.Errorf("sign:\n%s", r.stdout)
	}
	gitIn(t, dir, "add", ".")
	gitIn(t, dir, "commit", "--quiet", "-m", "first login")
	gitIn(t, dir, "checkout", "--quiet", "main")
	gitIn(t, dir, "merge", "--quiet", "--ff-only", "change")

	// The next change, on a machine that remembers nothing past the first
	// snapshot: it finds snapshot 2 at main and follows it back.
	editFile(t, dir, "machines/dev.yaml", "kind: delegated\n", "kind: delegated\n# the dev boxes\n")
	r = w.must(w.run("tim-desktop", "", signCommand, "sign", "--dir", dir, "--base-ref", "main", "--key", key, "--yes", "--bump", "--anchor", first.String()))
	if !strings.Contains(r.stdout, "Snapshot 3") {
		t.Errorf("bump:\n%s", r.stdout)
	}

	// No ref, and no origin to say which: a usage the person can fix.
	r = w.run("tim", "", signCommand, "sign", "--dir", dir, "--key", key, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "--base-ref") {
		t.Errorf("no ref: %+v", r)
	}
}
