// Package localgit keeps the policy in a Git repository on the admin's
// machine. It runs the git program; it links no Git library.
//
// Repo is the working copy every host uses: init makes it, commits the
// first state into it and pushes it where the host says. Host is the place
// where the policy lives when that is the local repository only: nothing
// leaves the machine, nothing guards the branch but the machine's own
// accounts, and the build job runs wherever the team keeps the bundle key.
package localgit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/policyhost"
)

// Repo is a Git working copy.
type Repo struct {
	// Dir is the top of the working copy.
	Dir string

	// Program is the git to run. Empty means "git", found on PATH.
	Program string

	// Env is added to git's environment, for every command.
	Env []string
}

// branchRule is a branch name init accepts: plain enough to put in a
// workflow file and a ruleset as it is.
var branchRule = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)

// CheckBranch says whether name is a branch name init accepts.
func CheckBranch(name string) error {
	if !branchRule.MatchString(name) || strings.Contains(name, "..") || strings.HasSuffix(name, "/") || strings.HasSuffix(name, ".lock") {
		return fmt.Errorf("%q is not a branch name init accepts: letters, digits, '.', '_', '-' and '/'", name)
	}
	return nil
}

// CheckIdentity checks that git has an author and committer identity
// configured, so init can make the first commit before creating anything
// on disk or at the host. dir is the policy directory when known; if it
// does not exist yet, its nearest existing parent is used so conditional
// git config (includeIf) still applies.
func CheckIdentity(ctx context.Context, dir, program string, env []string) error {
	if program == "" {
		program = "git"
	}
	where := existingDir(dir)
	for _, v := range []string{"GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"} {
		var args []string
		if where != "" {
			args = append(args, "-C", where)
		}
		args = append(args, "var", v)
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Env = append(os.Environ(), env...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return errors.New("git is not installed: install git and run init again")
			}
			return errors.New("git has no author identity set, so init cannot make the first commit. Set it and run init again:\n\n  git config --global user.name \"Your Name\"\n  git config --global user.email \"you@example.com\"")
		}
	}
	return nil
}

// existingDir returns dir if it is an existing directory, else its nearest
// existing parent directory, or "".
func existingDir(dir string) string {
	if dir == "" {
		return ""
	}
	cur := filepath.Clean(dir)
	for {
		if info, err := os.Stat(cur); err == nil && info.IsDir() {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

// run runs git with args in the working copy and returns its standard
// output. The error holds what git wrote to standard error.
func (r *Repo) run(ctx context.Context, extraEnv []string, args ...string) (string, error) {
	program := r.Program
	if program == "" {
		program = "git"
	}
	cmd := exec.CommandContext(ctx, program, append([]string{"-C", r.Dir}, args...)...)
	cmd.Env = append(append(os.Environ(), r.Env...), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", args[0], msg)
	}
	return stdout.String(), nil
}

// Init makes dir a Git repository whose first branch is branch, or opens it
// when it is one already that has no commit yet. A repository with commits
// is refused: init starts from nothing.
func Init(ctx context.Context, dir, branch string, program string, env []string) (*Repo, error) {
	if err := CheckBranch(branch); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	r := &Repo{Dir: dir, Program: program, Env: env}
	top, err := r.run(ctx, nil, "rev-parse", "--show-toplevel")
	if err == nil {
		// A repository already: it must be this directory, and empty.
		if !sameDir(strings.TrimSpace(top), dir) {
			return nil, fmt.Errorf("%s is inside the Git repository %s: give a directory of its own", dir, strings.TrimSpace(top))
		}
		if r.HasCommits(ctx) {
			return nil, fmt.Errorf("%s is a Git repository with commits: init starts a policy repository from nothing", dir)
		}
		if _, err := r.run(ctx, nil, "symbolic-ref", "HEAD", "refs/heads/"+branch); err != nil {
			return nil, err
		}
		return r, nil
	}
	if _, err := r.run(ctx, nil, "init", "--quiet", "--initial-branch="+branch); err != nil {
		return nil, err
	}
	return r, nil
}

// sameDir reports whether a and b name the same directory.
func sameDir(a, b string) bool {
	ai, err1 := os.Stat(a)
	bi, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(ai, bi)
}

// Open opens the working copy at dir.
func Open(ctx context.Context, dir, program string, env []string) (*Repo, error) {
	r := &Repo{Dir: dir, Program: program, Env: env}
	if _, err := r.run(ctx, nil, "rev-parse", "--git-dir"); err != nil {
		return nil, fmt.Errorf("%s is not a Git repository: %w", dir, err)
	}
	return r, nil
}

// HasCommits reports whether HEAD names a commit.
func (r *Repo) HasCommits(ctx context.Context) bool {
	_, err := r.run(ctx, nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	return err == nil
}

// Commit records the files given, by slash path from the top, as one commit
// with message, and nothing else: what else is staged stays staged, out of
// the commit (git commit --only).
func (r *Repo) Commit(ctx context.Context, paths []string, message string) error {
	if len(paths) == 0 {
		return errors.New("git commit: no files to commit")
	}
	if _, err := r.run(ctx, nil, append([]string{"add", "--"}, paths...)...); err != nil {
		return err
	}
	_, err := r.run(ctx, nil, append([]string{"commit", "--quiet", "--only", "-m", message, "--"}, paths...)...)
	return err
}

// StageMode stages the file at path, a slash path from the top, with the
// executable bit given. Git takes the bit from the file itself where the
// file system has one, and keeps the index's where it has none (Windows,
// core.fileMode false), so a command that writes an executable file says so
// here.
func (r *Repo) StageMode(ctx context.Context, path string, executable bool) error {
	chmod := "--chmod=-x"
	if executable {
		chmod = "--chmod=+x"
	}
	_, err := r.run(ctx, nil, "update-index", "--add", chmod, "--", path)
	return err
}

// Head returns the commit HEAD names.
func (r *Repo) Head(ctx context.Context) (string, error) {
	out, err := r.run(ctx, nil, "rev-parse", "--verify", "HEAD^{commit}")
	return strings.TrimSpace(out), err
}

// Branch returns the branch HEAD is on.
func (r *Repo) Branch(ctx context.Context) (string, error) {
	out, err := r.run(ctx, nil, "symbolic-ref", "--short", "HEAD")
	return strings.TrimSpace(out), err
}

// Push makes remote the repository's origin, when it has none, pushes
// branch there, setting it as the branch's upstream, and makes origin/HEAD
// name it. remote.Env goes to git only for the push.
func (r *Repo) Push(ctx context.Context, remote *policyhost.Remote, branch string) error {
	if err := CheckBranch(branch); err != nil {
		return err
	}
	current, err := r.run(ctx, nil, "remote", "get-url", "origin")
	switch {
	case err != nil:
		if _, err := r.run(ctx, nil, "remote", "add", "origin", remote.URL); err != nil {
			return err
		}
	case strings.TrimSpace(current) != remote.URL:
		return fmt.Errorf("the repository's origin is %s, not %s", strings.TrimSpace(current), remote.URL)
	}
	if _, err = r.run(ctx, remote.Env, "push", "--quiet", "--set-upstream", "origin", "refs/heads/"+branch+":refs/heads/"+branch); err != nil {
		return err
	}
	// origin/HEAD names the accepted branch to the tools that read the
	// accepted policy, as a clone would have set it. Only the local ref
	// changes.
	_, err = r.run(ctx, nil, "remote", "set-head", "origin", branch)
	return err
}

// PushCurrent pushes the current branch to origin, when the repository
// has one, with the person's own Git credentials. It reports whether it
// pushed.
func (r *Repo) PushCurrent(ctx context.Context) (bool, error) {
	if _, err := r.run(ctx, nil, "remote", "get-url", "origin"); err != nil {
		return false, nil
	}
	_, err := r.run(ctx, nil, "push", "--quiet", "origin", "HEAD")
	return err == nil, err
}

// PushBranch pushes the local branch to the branch of the same name on
// origin, whatever origin's address. remote.Env, when remote is not nil,
// goes to git only for the push; without it git uses the person's own
// credentials.
func (r *Repo) PushBranch(ctx context.Context, remote *policyhost.Remote, branch string) error {
	if err := CheckBranch(branch); err != nil {
		return err
	}
	var env []string
	if remote != nil {
		env = remote.Env
	}
	_, err := r.run(ctx, env, "push", "--quiet", "origin", "refs/heads/"+branch+":refs/heads/"+branch)
	return err
}

// PushLease pushes HEAD to branch on origin while origin still has branch
// at expect, and fails, pushing nothing, once it has moved: git push
// --force-with-lease with the commit given. HEAD must descend from expect,
// so the push is a fast-forward and never rewrites the branch. remote.Env,
// when remote is not nil, goes to git only for the push.
func (r *Repo) PushLease(ctx context.Context, remote *policyhost.Remote, branch, expect string) error {
	if err := CheckBranch(branch); err != nil {
		return err
	}
	if ok, err := r.Contains(ctx, expect); err != nil || !ok {
		if err == nil {
			err = fmt.Errorf("git push: HEAD does not descend from %.12s, and a push never rewrites %s", expect, branch)
		}
		return err
	}
	var env []string
	if remote != nil {
		env = remote.Env
	}
	ref := "refs/heads/" + branch
	_, err := r.run(ctx, env, "push", "--quiet", "--force-with-lease="+ref+":"+expect, "origin", "HEAD:"+ref)
	return err
}

// OriginBranch returns the commit origin has branch at, as origin says now,
// or "" when origin has no such branch. remote.Env, when remote is not nil,
// goes to git only for the question.
func (r *Repo) OriginBranch(ctx context.Context, remote *policyhost.Remote, branch string) (string, error) {
	if err := CheckBranch(branch); err != nil {
		return "", err
	}
	var env []string
	if remote != nil {
		env = remote.Env
	}
	out, err := r.run(ctx, env, "ls-remote", "--quiet", "origin", "refs/heads/"+branch)
	if err != nil {
		return "", err
	}
	commit, _, _ := strings.Cut(strings.TrimSpace(out), "\t")
	return commit, nil
}

// AddWorktree checks commit out, detached, into dir, a new directory: a
// working copy of its own that shares this repository's objects and refs,
// and leaves this one's branch, index and files as they are. RemoveWorktree
// takes it away again.
func (r *Repo) AddWorktree(ctx context.Context, dir, commit string) (*Repo, error) {
	if strings.HasPrefix(commit, "-") {
		return nil, fmt.Errorf("%q is not a revision", commit)
	}
	if _, err := r.run(ctx, nil, "worktree", "add", "--quiet", "--detach", "--", dir, commit); err != nil {
		return nil, err
	}
	return &Repo{Dir: dir, Program: r.Program, Env: r.Env}, nil
}

// RemoveWorktree removes the working copy AddWorktree made in dir, and
// what this repository keeps about it, changes and all.
func (r *Repo) RemoveWorktree(ctx context.Context, dir string) error {
	_, err := r.run(ctx, nil, "worktree", "remove", "--force", "--", dir)
	if rmErr := os.RemoveAll(dir); err != nil && rmErr != nil {
		return err
	}
	_, err = r.run(ctx, nil, "worktree", "prune")
	return err
}

// Pull brings the current branch up to date with origin, fast-forward
// only.
func (r *Repo) Pull(ctx context.Context, remote *policyhost.Remote) error {
	var env []string
	if remote != nil {
		env = remote.Env
	}
	_, err := r.run(ctx, env, "pull", "--quiet", "--ff-only")
	return err
}

// Status returns the paths, from the top, that differ from HEAD in the
// index or the working tree, untracked files included and ignored files
// not. Only the paths given are looked at; none means every path.
func (r *Repo) Status(ctx context.Context, paths ...string) ([]string, error) {
	out, err := r.run(ctx, nil, append([]string{"status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", "--"}, paths...)...)
	if err != nil {
		return nil, err
	}
	var changed []string
	for entry := range strings.SplitSeq(out, "\x00") {
		if len(entry) > 3 {
			changed = append(changed, entry[3:])
		}
	}
	return changed, nil
}

// Fetch brings refs/remotes/origin/BRANCH up to date with branch on origin.
// remote.Env goes to git only for the fetch.
func (r *Repo) Fetch(ctx context.Context, remote *policyhost.Remote, branch string) error {
	if err := CheckBranch(branch); err != nil {
		return err
	}
	var env []string
	if remote != nil {
		env = remote.Env
	}
	_, err := r.run(ctx, env, "fetch", "--quiet", "origin", "+refs/heads/"+branch+":refs/remotes/origin/"+branch)
	return err
}

// OriginHasBranch reports whether origin has branch, as origin says now.
// remote.Env, when remote is not nil, goes to git only for the question.
func (r *Repo) OriginHasBranch(ctx context.Context, remote *policyhost.Remote, branch string) (bool, error) {
	if err := CheckBranch(branch); err != nil {
		return false, err
	}
	program := r.Program
	if program == "" {
		program = "git"
	}
	cmd := exec.CommandContext(ctx, program, "-C", r.Dir, "ls-remote", "--quiet", "--exit-code", "--heads", "origin", "refs/heads/"+branch)
	cmd.Env = append(os.Environ(), r.Env...)
	if remote != nil {
		cmd.Env = append(cmd.Env, remote.Env...)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == 2:
		// git ls-remote --exit-code: "no matching refs".
		return false, nil
	}
	msg := strings.TrimSpace(stderr.String())
	if msg == "" {
		msg = err.Error()
	}
	return false, fmt.Errorf("git ls-remote: %s", msg)
}

// Show returns the file at path in the commit ref names, or an error that
// wraps fs.ErrNotExist when the commit has no such file.
func (r *Repo) Show(ctx context.Context, ref, path string) ([]byte, error) {
	commit, err := r.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	if _, err := r.run(ctx, nil, "cat-file", "-e", commit+":"+path); err != nil {
		return nil, fmt.Errorf("%s has no %s: %w", ref, path, fs.ErrNotExist)
	}
	out, err := r.run(ctx, nil, "cat-file", "blob", commit+":"+path)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

// OriginURL returns origin's URL as the repository's configuration gives
// it, before any url.<base>.insteadOf rewrites it.
func (r *Repo) OriginURL(ctx context.Context) (string, error) {
	out, err := r.run(ctx, nil, "config", "--get", "remote.origin.url")
	if err != nil {
		return "", errors.New("the repository has no origin")
	}
	return strings.TrimSpace(out), nil
}

// Top returns the top directory of the working copy.
func (r *Repo) Top(ctx context.Context) (string, error) {
	out, err := r.run(ctx, nil, "rev-parse", "--show-toplevel")
	return strings.TrimSpace(out), err
}

// HasOrigin reports whether the repository has a remote named origin.
func (r *Repo) HasOrigin(ctx context.Context) bool {
	_, err := r.run(ctx, nil, "remote", "get-url", "origin")
	return err == nil
}

// Resolve returns the commit ref names, or an error when it names none.
func (r *Repo) Resolve(ctx context.Context, ref string) (string, error) {
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("%q is not a revision", ref)
	}
	out, err := r.run(ctx, nil, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("%s names no commit in %s", ref, r.Dir)
	}
	return strings.TrimSpace(out), nil
}

// Contains reports whether the commit ref names is HEAD or an ancestor of
// it.
func (r *Repo) Contains(ctx context.Context, ref string) (bool, error) {
	program := r.Program
	if program == "" {
		program = "git"
	}
	cmd := exec.CommandContext(ctx, program, "-C", r.Dir, "merge-base", "--is-ancestor", ref, "HEAD")
	cmd.Env = append(os.Environ(), r.Env...)
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return false, nil
	}
	return false, fmt.Errorf("git merge-base --is-ancestor %s HEAD: %w", ref, err)
}

// MergeBase returns the best common ancestor of the commits a and b name.
func (r *Repo) MergeBase(ctx context.Context, a, b string) (string, error) {
	for _, ref := range []string{a, b} {
		if strings.HasPrefix(ref, "-") {
			return "", fmt.Errorf("%q is not a revision", ref)
		}
	}
	out, err := r.run(ctx, nil, "merge-base", a, b)
	return strings.TrimSpace(out), err
}

// FileChange is one file that differs between two commits: Status is git's
// letter for it, A for added, M for modified, D for deleted, and the rest
// as git diff --name-status gives them.
type FileChange struct {
	Status string
	Path   string
}

// Changed returns the files that differ between the commits from and to
// name, with renames as a deletion and an addition.
func (r *Repo) Changed(ctx context.Context, from, to string) ([]FileChange, error) {
	for _, ref := range []string{from, to} {
		if strings.HasPrefix(ref, "-") {
			return nil, fmt.Errorf("%q is not a revision", ref)
		}
	}
	out, err := r.run(ctx, nil, "diff", "--name-status", "--no-renames", "-z", from, to, "--")
	if err != nil {
		return nil, err
	}
	fields := strings.Split(strings.TrimSuffix(out, "\x00"), "\x00")
	var changed []FileChange
	for i := 0; i+1 < len(fields); i += 2 {
		changed = append(changed, FileChange{Status: fields[i], Path: fields[i+1]})
	}
	return changed, nil
}

// OriginHead is the branch origin names as its default, from the last
// clone or fetch, or "" when it names none.
func (r *Repo) OriginHead(ctx context.Context) string {
	out, err := r.run(ctx, nil, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(strings.TrimSpace(out), "origin/")
}

// HasBranch reports whether the local branch name exists.
func (r *Repo) HasBranch(ctx context.Context, name string) bool {
	_, err := r.run(ctx, nil, "rev-parse", "--verify", "--quiet", "refs/heads/"+name)
	return err == nil
}

// NewBranch makes the branch name at start and switches to it.
func (r *Repo) NewBranch(ctx context.Context, name, start string) error {
	if err := CheckBranch(name); err != nil {
		return err
	}
	_, err := r.run(ctx, nil, "checkout", "--quiet", "-b", name, start)
	return err
}

// Switch switches to the branch name.
func (r *Repo) Switch(ctx context.Context, name string) error {
	_, err := r.run(ctx, nil, "checkout", "--quiet", name, "--")
	return err
}

// Count returns how many commits ref has that base does not.
func (r *Repo) Count(ctx context.Context, base, ref string) (int, error) {
	for _, x := range []string{base, ref} {
		if strings.HasPrefix(x, "-") || strings.Contains(x, "..") {
			return 0, fmt.Errorf("%q is not a revision", x)
		}
	}
	out, err := r.run(ctx, nil, "rev-list", "--count", base+".."+ref, "--")
	if err != nil {
		return 0, err
	}
	var n int
	if _, err := fmt.Sscan(strings.TrimSpace(out), &n); err != nil {
		return 0, fmt.Errorf("git rev-list --count: %q", out)
	}
	return n, nil
}

// FastForward moves the current branch forward to ref, and fails when that
// is not a fast-forward.
func (r *Repo) FastForward(ctx context.Context, ref string) error {
	_, err := r.run(ctx, nil, "merge", "--quiet", "--ff-only", ref)
	return err
}

// DeleteBranch deletes the local branch name, merged or not.
func (r *Repo) DeleteBranch(ctx context.Context, name string) error {
	_, err := r.run(ctx, nil, "branch", "--quiet", "-D", name)
	return err
}

// Discard puts the paths given back as HEAD has them, and removes those
// that HEAD does not have.
func (r *Repo) Discard(ctx context.Context, paths []string) error {
	for _, p := range paths {
		if _, err := r.run(ctx, nil, "cat-file", "-e", "HEAD:"+p); err == nil {
			if _, err := r.run(ctx, nil, "checkout", "--quiet", "HEAD", "--", p); err != nil {
				return err
			}
			continue
		}
		r.run(ctx, nil, "rm", "--quiet", "--cached", "--ignore-unmatch", "--", p)
		if err := os.Remove(filepath.Join(r.Dir, filepath.FromSlash(p))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Host is the policy in a Git repository on this machine only.
type Host struct {
	// Dir is the working copy.
	Dir string

	// Branch is the accepted policy.
	Branch string

	// Program is the git to run. Empty means "git".
	Program string
}

var _ policyhost.Host = (*Host)(nil)

// String names the repository.
func (h *Host) String() string { return "the Git repository in " + h.Dir }

// Plan says what init sets up.
func (h *Host) Plan() []string {
	return []string{
		fmt.Sprintf("a Git repository in %s; the accepted policy is its branch %s", h.Dir, h.Branch),
		"nothing leaves this machine, and nothing but this machine's accounts guards the branch",
		"no build job: bunkhouse build runs wherever you keep the bundle key, which init shows you once",
	}
}

// Preflight checks that git runs.
func (h *Host) Preflight(ctx context.Context, _ policyhost.UI) error {
	program := h.Program
	if program == "" {
		program = "git"
	}
	if out, err := exec.CommandContext(ctx, program, "--version").Output(); err != nil || !strings.HasPrefix(string(out), "git version") {
		return fmt.Errorf("git does not run here: install it first")
	}
	return nil
}

// Prepare shows the bundle key once. Nothing here can keep it: the team's
// builder does.
func (h *Host) Prepare(_ context.Context, ui policyhost.UI, bundleKey ed25519.PrivateKey) (*policyhost.Publishing, error) {
	if bundleKey == nil {
		return nil, nil
	}
	ui.Say("The bundle key, shown this once and kept nowhere. Put it in the secret store of the job that runs bunkhouse build, as BUNKHOUSE_BUNDLE_KEY:\n\n  %s\n", base64.StdEncoding.EncodeToString(bundleKey.Seed()))
	return nil, nil
}

// SetBundleKey has nowhere to store the key: the team's builder keeps it.
func (h *Host) SetBundleKey(context.Context, ed25519.PrivateKey) error {
	return policyhost.ErrNoBuildJob
}

// Files adds nothing.
func (h *Host) Files() map[string][]byte { return nil }

// Remote is nil: the policy stays here.
func (h *Host) Remote() *policyhost.Remote { return nil }

// Finish says what is left.
func (h *Host) Finish(_ context.Context, ui policyhost.UI, anchor string) error {
	if anchor != "" {
		ui.Say("Give the anchor to the job that runs bunkhouse build, as BUNKHOUSE_ANCHOR. Its first run takes --first-publish.")
	}
	return nil
}

// Inspect checks that the repository is there and on its branch.
func (h *Host) Inspect(ctx context.Context, _ policyhost.Want, _ time.Time) ([]policyhost.Drift, error) {
	r, err := Open(ctx, h.Dir, h.Program, nil)
	if err != nil {
		return []policyhost.Drift{{ID: "repo-missing", Problem: err.Error(), Fix: "restore the repository from a copy"}}, nil
	}
	var drifts []policyhost.Drift
	if _, err := r.run(ctx, nil, "rev-parse", "--verify", "--quiet", "refs/heads/"+h.Branch); err != nil {
		drifts = append(drifts, policyhost.Drift{ID: "branch-missing",
			Problem: fmt.Sprintf("the repository has no branch %s, the accepted policy", h.Branch),
			Fix:     "restore the branch from a copy"})
	}
	return drifts, nil
}

// Repair has nothing it can fix on its own.
func (h *Host) Repair(context.Context, policyhost.UI, []policyhost.Drift, policyhost.Want) error {
	return nil
}

// Reviewed is false: nothing here reviews a change, so the commands commit
// to the branch.
func (h *Host) Reviewed() bool { return false }

// Propose has nothing to open, and Proposals nothing to list.
func (h *Host) Propose(context.Context, string, string, string) (string, error) { return "", nil }
func (h *Host) Proposals(context.Context) ([]policyhost.Proposal, error)        { return nil, nil }

// PullRequest has none to find.
func (h *Host) PullRequest(context.Context, int) (*policyhost.PullRequest, error) {
	return nil, policyhost.ErrNoPullRequests
}

// Bundle is not known here: the team's builder publishes it.
// Decline has no pull request to close.
func (h *Host) Decline(context.Context, int, string) error { return policyhost.ErrNoPullRequests }

func (h *Host) Bundle(context.Context) (location.Location, error) {
	return nil, policyhost.ErrNoBuildJob
}

// RegisterMachine and UnregisterMachine do nothing: the bundle is published
// where the team chose, and machines fetch it without a key of the host's.
func (h *Host) RegisterMachine(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (h *Host) UnregisterMachine(context.Context, string, string) error { return nil }
