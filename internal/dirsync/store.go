package dirsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
)

// The sync job's name in the commits it makes.
const (
	AuthorName  = "bunkhouse sync"
	AuthorEmail = "bunkhouse-sync@users.noreply.github.com"
)

// GitStore is a Git working copy of the policy directory. Accept commits
// the change as the sync job; with Push, it pushes the commit to Branch of
// Remote, and that push is what makes it accepted. Without Push, the commit
// is left for a person to push or propose.
//
// A plain directory that is not a Git working copy is written to and
// nothing more.
type GitStore struct {
	Dir    string
	Push   bool
	Remote string // "origin" when empty
	Branch string // the branch checked out when empty

	// Env is added to git's environment.
	Env []string

	// Writer is how the job writes to the accepted policy: the credential
	// git pulls and pushes with, and what follows a push. nil is git's own
	// configuration, and a push that starts the build by itself.
	Writer Writer
}

// Writer is how the sync job writes to the policy repository. One package
// per host carries it out: githubwrite for GitHub.
type Writer interface {
	// GitEnv is added to git's environment when it talks to the remote.
	GitEnv(ctx context.Context) ([]string, error)

	// Pushed is told of each commit pushed and the commit it follows, so
	// that the build of the accepted policy starts when the push alone does
	// not start it.
	Pushed(ctx context.Context, base, commit string) error

	// Refused says what to do about a push the remote refused by a rule of
	// the branch, rather than because it moved on.
	Refused() string
}

// ErrRefused is a push the remote refused by a rule of the branch.
var ErrRefused = errors.New("the policy repository refused the sync job's push")

func (g *GitStore) git(ctx context.Context, args ...string) (string, error) {
	return g.gitWith(ctx, nil, args...)
}

// remoteGit runs git with the Writer's credential.
func (g *GitStore) remoteGit(ctx context.Context, args ...string) (string, error) {
	var env []string
	if g.Writer != nil {
		var err error
		if env, err = g.Writer.GitEnv(ctx); err != nil {
			return "", err
		}
	}
	return g.gitWith(ctx, env, args...)
}

func (g *GitStore) gitWith(ctx context.Context, extra []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = g.Dir
	cmd.Env = append(append(os.Environ(), g.Env...), extra...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func (g *GitStore) isGit() bool {
	_, err := os.Stat(filepath.Join(g.Dir, ".git"))
	return err == nil
}

func (g *GitStore) remote() string {
	if g.Remote == "" {
		return "origin"
	}
	return g.Remote
}

func (g *GitStore) branch(ctx context.Context) (string, error) {
	if g.Branch != "" {
		return g.Branch, nil
	}
	return g.git(ctx, "rev-parse", "--abbrev-ref", "HEAD")
}

// State brings the working copy up to the remote branch, with Push, and
// returns it. A working copy with changes of its own to the policy files is
// refused: the sync job would commit them as its own.
func (g *GitStore) State(ctx context.Context) (source.Source, func(), error) {
	if g.isGit() {
		status, err := g.git(ctx, "status", "--porcelain", "--untracked-files=no")
		if err != nil {
			return nil, nil, err
		}
		if status != "" {
			return nil, nil, fmt.Errorf("%s has changes that are not committed; commit or drop them first:\n%s", g.Dir, status)
		}
		if g.Push {
			branch, err := g.branch(ctx)
			if err != nil {
				return nil, nil, err
			}
			if _, err := g.remoteGit(ctx, "pull", "--ff-only", "--quiet", g.remote(), branch); err != nil {
				return nil, nil, err
			}
		}
	}
	d, err := dirsource.Open(g.Dir)
	if err != nil {
		return nil, nil, err
	}
	return d, func() { d.Close() }, nil
}

// Head returns the commit checked out, which State brought up to the
// remote branch with Push, or "" for a directory that is not a Git working
// copy.
func (g *GitStore) Head(ctx context.Context) (string, error) {
	if !g.isGit() {
		return "", nil
	}
	return g.git(ctx, "rev-parse", "HEAD")
}

// Accept writes the change and commits it as the sync job; with Push it
// pushes, and tells the Writer. A push the remote refuses undoes the
// commit, and returns ErrBehind when the branch moved on and ErrRefused
// when a rule of the branch refused it.
func (g *GitStore) Accept(ctx context.Context, c *edit.Change) (string, error) {
	for _, path := range c.Paths() {
		full := filepath.Join(g.Dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(full, c.Files[path], 0o644); err != nil {
			return "", err
		}
	}
	if !g.isGit() {
		return "", nil
	}
	if _, err := g.git(ctx, append([]string{"add", "--"}, c.Paths()...)...); err != nil {
		return "", err
	}
	base, err := g.git(ctx, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	if _, err := g.git(ctx, "-c", "user.name="+AuthorName, "-c", "user.email="+AuthorEmail,
		"commit", "--quiet", "--no-verify", "-m", c.Summary+"\n\nMade by bunkhouse sync from the identity provider."); err != nil {
		return "", err
	}
	commit, err := g.git(ctx, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	if !g.Push {
		return commit, nil
	}
	branch, err := g.branch(ctx)
	if err != nil {
		return "", err
	}
	if _, err := g.remoteGit(ctx, "push", "--quiet", g.remote(), "HEAD:refs/heads/"+branch); err != nil {
		// Undo only the commit just made, and let the run make the change
		// again on the remote's state.
		if _, resetErr := g.git(ctx, "reset", "--hard", "--quiet", "HEAD~1"); resetErr != nil {
			return "", fmt.Errorf("%v; and undoing the commit failed: %v", err, resetErr)
		}
		if behind(err.Error()) {
			return "", fmt.Errorf("%w: %v", ErrBehind, err)
		}
		hint := "check what the policy repository lets the sync job do"
		if g.Writer != nil {
			hint = g.Writer.Refused()
		}
		return "", fmt.Errorf("%w: %v\n%s", ErrRefused, err, hint)
	}
	if g.Writer != nil {
		if err := g.Writer.Pushed(ctx, base, commit); err != nil {
			return "", fmt.Errorf("pushed %.12s, and then: %w", commit, err)
		}
	}
	return commit, nil
}

// behind reports whether git's message is of a push refused because the
// branch has commits the push lacks.
func behind(msg string) bool {
	return strings.Contains(msg, "non-fast-forward") || strings.Contains(msg, "fetch first")
}

// WaitCommand returns a Wait that runs command with sh -c, with the
// accepted commit in BUNKHOUSE_SYNC_COMMIT, and succeeds when the command
// does. The workflow that init writes passes one that waits for a
// successful build of that commit or a later one.
func WaitCommand(command, dir string, stdout, stderr io.Writer) func(ctx context.Context, accepted string) error {
	return func(ctx context.Context, accepted string) error {
		if _, err := exec.LookPath("sh"); err != nil {
			return fmt.Errorf("the wait command runs with sh, and there is none here (the sync job runs in CI, on Linux): %w", err)
		}
		cmd := exec.CommandContext(ctx, "sh", "-c", command)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "BUNKHOUSE_SYNC_COMMIT="+accepted)
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("the wait command failed: %w", err)
		}
		return nil
	}
}
