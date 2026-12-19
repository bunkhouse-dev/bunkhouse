package localgit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policyhost"
)

// identity is a committer for the tests, so that they need no git
// configuration of the machine they run on.
var identity = []string{
	"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
	"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
	"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
}

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), identity...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestInitCommitPush(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "policy")
	r, err := Init(ctx, dir, "main", "", identity)
	if err != nil {
		t.Fatal(err)
	}
	if r.HasCommits(ctx) {
		t.Fatal("a new repository has commits")
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stray"), []byte("not committed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit(ctx, []string{"README.md"}, "Start\n\n[skip ci]"); err != nil {
		t.Fatal(err)
	}
	if got := git(t, dir, "ls-tree", "--name-only", "HEAD"); got != "README.md" {
		t.Errorf("the commit holds %q", got)
	}
	if b, err := r.Branch(ctx); err != nil || b != "main" {
		t.Errorf("branch %q, %v", b, err)
	}

	// A second Init on a repository with commits is refused.
	if _, err := Init(ctx, dir, "main", "", identity); err == nil || !strings.Contains(err.Error(), "with commits") {
		t.Errorf("Init over commits: %v", err)
	}
	// So is a directory inside it.
	if _, err := Init(ctx, filepath.Join(dir, "sub"), "main", "", identity); err == nil || !strings.Contains(err.Error(), "inside") {
		t.Errorf("Init inside a repository: %v", err)
	}

	// Push to a bare repository, which stands for the host.
	bare := filepath.Join(t.TempDir(), "remote.git")
	git(t, t.TempDir(), "init", "--quiet", "--bare", bare)
	remote := &policyhost.Remote{URL: bare, Env: []string{"GIT_TERMINAL_PROMPT=0"}}
	if err := r.Push(ctx, remote, "main"); err != nil {
		t.Fatal(err)
	}
	head, _ := r.Head(ctx)
	if got := git(t, bare, "rev-parse", "refs/heads/main"); got != head {
		t.Errorf("the remote's main is %s, want %s", got, head)
	}
	// Pushing again is harmless; another origin is refused.
	if err := r.Push(ctx, remote, "main"); err != nil {
		t.Errorf("a second push: %v", err)
	}
	if err := r.Push(ctx, &policyhost.Remote{URL: bare + "-other"}, "main"); err == nil {
		t.Error("pushed to a second origin")
	}
	if got := git(t, dir, "rev-parse", "--abbrev-ref", "main@{upstream}"); got != "origin/main" {
		t.Errorf("upstream %q", got)
	}
}

func TestInitEmptyRepository(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	git(t, dir, "init", "--quiet", "--initial-branch=master")
	r, err := Init(ctx, dir, "main", "", identity)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := r.Branch(ctx); b != "main" {
		t.Errorf("an empty repository is on %q, want main", b)
	}
}

func TestCheckBranch(t *testing.T) {
	for _, ok := range []string{"main", "trunk", "release/policy", "v1.0"} {
		if err := CheckBranch(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-x", "a..b", "a b", "x.lock", "a/", "${{ x }}", "a\nb"} {
		if err := CheckBranch(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// ui records what was said.
type ui struct{ said []string }

func (u *ui) Say(format string, args ...any)     { u.said = append(u.said, format) }
func (u *ui) Secret(string) (string, error)      { return "", nil }
func (u *ui) Confirm(string, bool) (bool, error) { return false, nil }
func (u *ui) text() string                       { return strings.Join(u.said, "\n") }

var _ policyhost.UI = (*ui)(nil)

func TestHost(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	h := &Host{Dir: dir, Branch: "main"}
	if err := h.Preflight(ctx, &ui{}); err != nil {
		t.Fatal(err)
	}
	if h.Remote() != nil || len(h.Files()) != 0 {
		t.Error("a local host has a remote or files")
	}
	if _, err := h.PullRequest(ctx, 1); !errors.Is(err, policyhost.ErrNoPullRequests) {
		t.Errorf("PullRequest: %v", err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	u := &ui{}
	if p, err := h.Prepare(ctx, u, key); err != nil || p != nil {
		t.Errorf("Prepare: %v, %v", p, err)
	}
	if !strings.Contains(u.text(), "BUNKHOUSE_BUNDLE_KEY") {
		t.Errorf("Prepare did not show the bundle key: %q", u.text())
	}

	drifts, err := h.Inspect(ctx, policyhost.Want{}, time.Now())
	if err != nil || len(drifts) != 1 || drifts[0].ID != "repo-missing" {
		t.Errorf("a directory that is no repository: %+v, %v", drifts, err)
	}
	r, err := Init(ctx, dir, "main", "", identity)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a"), []byte("a\n"), 0o644)
	if drifts, _ := h.Inspect(ctx, policyhost.Want{}, time.Now()); len(drifts) != 1 || drifts[0].ID != "branch-missing" {
		t.Errorf("no commit yet: %+v", drifts)
	}
	if err := r.Commit(ctx, []string{"a"}, "a"); err != nil {
		t.Fatal(err)
	}
	if drifts, _ := h.Inspect(ctx, policyhost.Want{}, time.Now()); len(drifts) != 0 {
		t.Errorf("drift on a good repository: %+v", drifts)
	}
}

// The working-copy steps the day-to-day commands take: look for changes,
// fetch, branch, switch, fast-forward and put files back.
func TestWorkingCopy(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	root := t.TempDir()
	bare := filepath.Join(root, "origin.git")
	git(t, root, "init", "--quiet", "--bare", "--initial-branch=main", bare)
	dir := filepath.Join(root, "policy")
	r, err := Init(ctx, dir, "main", "", identity)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a"), []byte("1\n"), 0o644)
	if err := r.Commit(ctx, []string{"a"}, "one"); err != nil {
		t.Fatal(err)
	}
	if err := r.Push(ctx, &policyhost.Remote{URL: bare}, "main"); err != nil {
		t.Fatal(err)
	}
	if !r.HasOrigin(ctx) {
		t.Error("no origin after a push")
	}

	// Another clone moves main on; this one fetches and fast-forwards.
	other := filepath.Join(root, "other")
	git(t, root, "clone", "--quiet", bare, other)
	os.WriteFile(filepath.Join(other, "a"), []byte("2\n"), 0o644)
	git(t, other, "commit", "--quiet", "-am", "two")
	git(t, other, "push", "--quiet", "origin", "main")
	if err := r.Fetch(ctx, nil, "main"); err != nil {
		t.Fatal(err)
	}
	if err := r.FastForward(ctx, "origin/main"); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "a")); string(data) != "2\n" {
		t.Errorf("after the fast-forward a holds %q", data)
	}

	// Changes, a branch, and putting them back.
	if changed, err := r.Status(ctx); err != nil || len(changed) != 0 {
		t.Errorf("a clean copy: %v %v", changed, err)
	}
	os.WriteFile(filepath.Join(dir, "a"), []byte("3\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "d"), 0o755)
	os.WriteFile(filepath.Join(dir, "d", "b"), []byte("new\n"), 0o644)
	if changed, _ := r.Status(ctx); strings.Join(changed, ",") != "a,d/b" {
		t.Errorf("changed %v", changed)
	}
	if changed, _ := r.Status(ctx, "d"); strings.Join(changed, ",") != "d/b" {
		t.Errorf("changed in d: %v", changed)
	}
	if err := r.Discard(ctx, []string{"a", "d/b"}); err != nil {
		t.Fatal(err)
	}
	if changed, _ := r.Status(ctx); len(changed) != 0 {
		t.Errorf("after Discard: %v", changed)
	}
	if err := r.NewBranch(ctx, "bunkhouse/x", "origin/main"); err != nil {
		t.Fatal(err)
	}
	if b, _ := r.Branch(ctx); b != "bunkhouse/x" || !r.HasBranch(ctx, "bunkhouse/x") {
		t.Errorf("on %s", b)
	}
	if err := r.Switch(ctx, "main"); err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteBranch(ctx, "bunkhouse/x"); err != nil || r.HasBranch(ctx, "bunkhouse/x") {
		t.Errorf("delete: %v", err)
	}
	if _, err := r.Resolve(ctx, "nothing-here"); err == nil {
		t.Error("resolved a missing ref")
	}
}

// A change signed in a working copy of its own: the worktree leaves the
// person's copy as it was, the push goes through only while the branch is
// where it was fetched, and the worktree goes away with what it changed.
func TestWorktreeLease(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	root := t.TempDir()
	bare := filepath.Join(root, "origin.git")
	git(t, root, "init", "--quiet", "--bare", "--initial-branch=main", bare)
	dir := filepath.Join(root, "policy")
	r, err := Init(ctx, dir, "main", "", identity)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a"), []byte("1\n"), 0o644)
	if err := r.Commit(ctx, []string{"a"}, "one"); err != nil {
		t.Fatal(err)
	}
	if err := r.Push(ctx, &policyhost.Remote{URL: bare}, "main"); err != nil {
		t.Fatal(err)
	}
	earlier := git(t, bare, "rev-parse", "main")

	// Someone's change: a branch one commit past main.
	other := filepath.Join(root, "other")
	git(t, root, "clone", "--quiet", bare, other)
	git(t, other, "commit", "--quiet", "--allow-empty", "-m", "proposed")
	git(t, other, "push", "--quiet", "origin", "HEAD:refs/heads/change")
	fetched := git(t, other, "rev-parse", "HEAD")
	git(t, other, "commit", "--quiet", "--allow-empty", "-m", "later")
	later := git(t, other, "rev-parse", "HEAD")
	if got, err := r.OriginBranch(ctx, nil, "change"); err != nil || got != fetched {
		t.Errorf("OriginBranch: %q %v, want %s", got, err, fetched)
	}
	if got, err := r.OriginBranch(ctx, nil, "nothing"); err != nil || got != "" {
		t.Errorf("OriginBranch of a branch origin lacks: %q %v", got, err)
	}
	if err := r.Fetch(ctx, nil, "change"); err != nil {
		t.Fatal(err)
	}

	// The person has work in progress, staged and not.
	os.WriteFile(filepath.Join(dir, "a"), []byte("mine\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b"), []byte("staged\n"), 0o644)
	git(t, dir, "add", "b")
	before := git(t, dir, "status", "--porcelain")

	wt := filepath.Join(root, "tmp", "pr")
	w, err := r.AddWorktree(ctx, wt, fetched)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(wt, "c"), []byte("signed\n"), 0o644)
	if err := w.Commit(ctx, []string{"c"}, "sign"); err != nil {
		t.Fatal(err)
	}
	signed, _ := w.Head(ctx)

	// The branch moved on: refused, as a plain push would be.
	git(t, other, "push", "--quiet", "origin", "HEAD:refs/heads/change")
	if err := w.PushLease(ctx, nil, "change", fetched); err == nil {
		t.Error("pushed over a branch that moved on")
	}
	// A lease on where it is now would let git force the push: HEAD must
	// descend from the commit leased, and does not.
	if err := w.Fetch(ctx, nil, "change"); err != nil {
		t.Fatal(err)
	}
	if err := w.PushLease(ctx, nil, "change", later); err == nil || !strings.Contains(err.Error(), "never rewrites") {
		t.Errorf("pushed over a commit HEAD does not descend from: %v", err)
	}
	if got := git(t, bare, "rev-parse", "change"); got != later {
		t.Errorf("the branch is at %s, want %s", got, later)
	}
	// The branch moved back to main: a plain push would be a
	// fast-forward from there, and the lease refuses it.
	git(t, bare, "update-ref", "refs/heads/change", earlier)
	if err := w.PushLease(ctx, nil, "change", fetched); err == nil {
		t.Error("pushed over a branch that moved back")
	}
	if got := git(t, bare, "rev-parse", "change"); got != earlier {
		t.Errorf("the branch is at %s after a refused push, want %s", got, earlier)
	}
	git(t, bare, "update-ref", "refs/heads/change", fetched)
	if err := w.PushLease(ctx, nil, "change", fetched); err != nil {
		t.Fatal(err)
	}
	if got := git(t, bare, "rev-parse", "change"); got != signed || signed == later {
		t.Errorf("the branch is at %s, want %s", got, signed)
	}

	if err := r.RemoveWorktree(ctx, wt); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wt); !os.IsNotExist(err) {
		t.Errorf("the worktree is still there: %v", err)
	}
	if list := git(t, dir, "worktree", "list", "--porcelain"); strings.Count(list, "worktree ") != 1 {
		t.Errorf("worktrees:\n%s", list)
	}
	if b, _ := r.Branch(ctx); b != "main" {
		t.Errorf("the person's copy is on %s", b)
	}
	if after := git(t, dir, "status", "--porcelain"); after != before {
		t.Errorf("the person's copy changed:\n%s\nwant\n%s", after, before)
	}
	// Removing it again is harmless.
	if err := r.RemoveWorktree(ctx, wt); err != nil {
		t.Errorf("removing it again: %v", err)
	}
}

func TestCheckIdentity(t *testing.T) {
	needGit(t)
	ctx := t.Context()
	tmp := t.TempDir()

	// useConfigOnly = true makes the failure deterministic even on hosts
	// whose hostname would let git guess an email address.
	noIdentCfg := filepath.Join(tmp, "no-ident.gitconfig")
	os.WriteFile(noIdentCfg, []byte("[user]\n\tuseConfigOnly = true\n"), 0o644)
	noIdentEnv := []string{
		"GIT_AUTHOR_NAME=", "GIT_AUTHOR_EMAIL=",
		"GIT_COMMITTER_NAME=", "GIT_COMMITTER_EMAIL=",
		"EMAIL=",
		"GIT_CONFIG_GLOBAL=" + noIdentCfg, "GIT_CONFIG_NOSYSTEM=1",
	}
	if err := CheckIdentity(ctx, filepath.Join(tmp, "not-yet", "policy"), "", noIdentEnv); err == nil ||
		!strings.Contains(err.Error(), "git config --global user.name") || !strings.Contains(err.Error(), "git config --global user.email") {
		t.Errorf("without identity: %v", err)
	}

	if err := CheckIdentity(ctx, filepath.Join(tmp, "not-yet", "policy"), "", identity); err != nil {
		t.Errorf("with env identity: %v", err)
	}

	goodCfg := filepath.Join(tmp, "good.gitconfig")
	os.WriteFile(goodCfg, []byte("[user]\n\tname = Ada Lovelace\n\temail = ada@example.invalid\n"), 0o644)
	goodEnv := []string{
		"GIT_CONFIG_GLOBAL=" + goodCfg, "GIT_CONFIG_NOSYSTEM=1",
	}
	if err := CheckIdentity(ctx, filepath.Join(tmp, "not-yet", "policy"), "", goodEnv); err != nil {
		t.Errorf("with gitconfig identity: %v", err)
	}

	if err := CheckIdentity(ctx, tmp, "bunkhouse-no-such-git-binary", identity); err == nil || !strings.Contains(err.Error(), "git is not installed") {
		t.Errorf("missing git: %v", err)
	}
}
