package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/policyhost/localgit"
)

// signPullRequest makes the working copy bunkhouse sign --pr signs in, and
// gives f what it needs to push the signature back.
//
// bunkhouse sign --pr NUMBER: an admin who was asked to review
// a proposal signs it in one command, without checking its branch out. The
// pull request is read from the policy's host (pullRequests), its branch fetched into the
// person's clone as origin would have it, and its commit checked out into a
// worktree of that clone in a private temporary directory, so the person's
// own checkout, index and stash stay as they were. sign runs there as it
// does anywhere, with the same key, and signFinisher commits and pushes the
// signature to the branch with a lease on the commit fetched.
func signPullRequest(d deps, f *signFinisher) func(ctx context.Context, env *cli.Env, number int) (author.SignDefaults, error) {
	return func(ctx context.Context, env *cli.Env, number int) (author.SignDefaults, error) {
		def, err := pullRequestCopy(ctx, env, d, f, number, false)
		return def.SignDefaults, err
	}
}

// approvePullRequest makes the working copy bunkhouse approve --pr works
// in, as signPullRequest does for sign. With request, the pull request is
// a request: it adds one request file and changes nothing else, and the
// copy's Request is its path.
func approvePullRequest(d deps, f *signFinisher) func(ctx context.Context, env *cli.Env, number int, request bool) (author.RequestDefaults, error) {
	return func(ctx context.Context, env *cli.Env, number int, request bool) (author.RequestDefaults, error) {
		return pullRequestCopy(ctx, env, d, f, number, request)
	}
}

// openPullRequest reads pull request number from the policy's host for
// the command (sign or approve) and refuses one it does not work on, as
// signable says; it fetches the branch and refuses one that moved since.
func openPullRequest(ctx context.Context, env *cli.Env, d deps, command string, number int) (*workspace, pullRequests, *policyhost.PullRequest, error) {
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, "", "", false)
	if err != nil {
		if _, serr := os.Stat("admins.yaml"); serr != nil {
			return nil, nil, nil, author.UsageError{Err: fmt.Errorf("%v; with --pr, run it in your clone of the policy repository", err)}
		}
		return nil, nil, nil, err
	}
	w.command = command
	prs, err := w.pullRequests(ctx, d)
	if err != nil {
		return nil, nil, nil, err
	}
	pr, err := prs.PullRequest(ctx, number)
	if errors.Is(err, policyhost.ErrNoPullRequests) {
		return nil, nil, nil, author.UsageError{Err: fmt.Errorf("the policy is in %s, which has no pull requests: check the change's branch out and run bunkhouse %s there", prs, command)}
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if err := w.signable(pr, prs); err != nil {
		return nil, nil, nil, err
	}
	if w.repo == nil || !w.hasRemote(ctx) {
		return nil, nil, nil, fmt.Errorf("%s is not a clone of %s: --pr fetches the pull request's branch from its origin", w.dir, prs)
	}
	if err := w.repo.Fetch(ctx, w.remote(), pr.Branch); err != nil {
		return nil, nil, nil, fmt.Errorf("fetching %s: %w", pr.Branch, err)
	}
	if got, err := w.repo.Resolve(ctx, "refs/remotes/origin/"+pr.Branch); err != nil || got != pr.Head {
		return nil, nil, nil, w.movedError(pr)
	}
	return w, prs, pr, nil
}

// pullRequestCopy is signPullRequest and approvePullRequest: it checks the
// pull request out into a copy of its own and gives f what it needs to
// push back to it.
func pullRequestCopy(ctx context.Context, env *cli.Env, d deps, f *signFinisher, number int, request bool) (author.RequestDefaults, error) {
	w, _, pr, err := openPullRequest(ctx, env, d, f.command, number)
	if err != nil {
		return author.RequestDefaults{}, err
	}
	base, err := w.accepted(ctx)
	if err != nil {
		return author.RequestDefaults{}, err
	}
	var requestFile string
	if request {
		if requestFile, err = requestChange(ctx, w.repo, base, pr); err != nil {
			return author.RequestDefaults{}, err
		}
	}
	key, keyCleanup, err := w.signKey()
	if err != nil {
		return author.RequestDefaults{}, err
	}
	c, err := newPRCopy(ctx, w.repo, pr)
	if err != nil {
		keyCleanup()
		return author.RequestDefaults{}, err
	}
	cleanup := func() {
		c.stop()
		c.remove()
		keyCleanup()
	}
	if ok, err := c.repo.Contains(ctx, base); err != nil || !ok {
		cleanup()
		if err == nil {
			err = fmt.Errorf("the accepted policy (%s) has changes that pull request %d does not have: its author merges %s into %s (Update branch on GitHub), then run bunkhouse %s --pr %d again", base, pr.Number, w.branch, pr.Branch, f.command, pr.Number)
		}
		return author.RequestDefaults{}, err
	}
	w.ui.Say("Pull request %d, %q: %s at %.12s, into %s.\n%s\n", pr.Number, pr.Title, pr.Branch, pr.Head, pr.Base, pr.Link)
	f.w, f.pr = w, c
	return author.RequestDefaults{SignDefaults: author.SignDefaults{Dir: c.repo.Dir, BaseRef: base, Key: key, Cleanup: cleanup}, Request: requestFile}, nil
}

// pullRequests is where sign --pr reads a pull request, and approve
// --deny closes one.
type pullRequests interface {
	String() string
	PullRequest(ctx context.Context, number int) (*policyhost.PullRequest, error)
	Decline(ctx context.Context, number int, comment string) error
}

// pullRequests is the policy's host, from init's settings. Without them,
// as on the machine of an admin who joined with init --cosign, it is the
// repository on github.com that the clone's origin names, once the clone
// is seen to be the policy repository: its top holds admins.yaml and the
// signed files. Any other origin gets the way that always works: check the
// branch out and run bunkhouse sign there.
func (w *workspace) pullRequests(ctx context.Context, d deps) (pullRequests, error) {
	if w.host != nil {
		return w.host, nil
	}
	const checkOut = "check the pull request's branch out and run bunkhouse sign there"
	if w.repo == nil {
		return nil, author.UsageError{Err: fmt.Errorf("%s is not a Git clone, and init's settings for it are not on this machine: %s", w.dir, checkOut)}
	}
	origin, _ := w.repo.OriginURL(ctx)
	owner, name, ok := github.RepoOfRemote(origin)
	if !ok {
		return nil, author.UsageError{Err: fmt.Errorf("init's settings for the policy in %s are not on this machine, and its origin is not a repository on github.com: %s", w.dir, checkOut)}
	}
	if err := w.isPolicyClone(ctx); err != nil {
		return nil, err
	}
	if w.repo.OriginHead(ctx) == "" {
		return nil, fmt.Errorf("the clone in %s does not know origin's default branch, the accepted policy: run git remote set-head origin --auto, then sign again", w.dir)
	}
	token, source, err := github.FindToken(ctx, d.lookPath, d.run, d.getenv)
	if err != nil {
		return nil, err
	}
	w.ui.Say("No settings of init's here: reading the pull request from %s/%s, the clone's origin, with the GitHub token from %s.", owner, name, source)
	return github.NewPullRequests(github.Config{API: d.githubAPI, Token: token, Owner: owner, Repo: name, Client: d.http})
}

// isPolicyClone refuses a clone whose top is not a policy directory with
// its signed files: sign --pr would check out a tree with no policy in it.
func (w *workspace) isPolicyClone(ctx context.Context) error {
	top, err := w.repo.Top(ctx)
	if err != nil {
		return err
	}
	a, aerr := os.Stat(top)
	b, berr := os.Stat(w.dir)
	if aerr != nil || berr != nil || !os.SameFile(a, b) {
		return fmt.Errorf("%s is not the top of its Git clone (%s): sign --pr signs a clone of the policy repository, run from its top", w.dir, top)
	}
	for _, name := range []string{"admins.yaml", signed.ChainFile, signed.SnapshotFile} {
		if _, err := os.Lstat(filepath.Join(w.dir, name)); err != nil {
			return fmt.Errorf("%s is not a clone of the policy repository: it has no %s", w.dir, name)
		}
	}
	return nil
}

// signable refuses a pull request that sign --pr does not sign: one that is
// closed or merged, one from a fork, whose branch the person cannot push
// to and whose author may change it at any time, and one into another
// branch than the accepted policy's, which the signature would not be
// checked against.
func (w *workspace) signable(pr *policyhost.PullRequest, prs pullRequests) error {
	switch {
	case pr.Merged:
		return fmt.Errorf("pull request %d is merged already: there is nothing left to sign on it", pr.Number)
	case !pr.Open:
		return fmt.Errorf("pull request %d is closed: reopen it first to sign it", pr.Number)
	case pr.Fork && pr.HeadRepo == "":
		return fmt.Errorf("pull request %d comes from a fork that is gone, and sign --pr signs only branches in %s", pr.Number, prs)
	case pr.Fork:
		return fmt.Errorf("pull request %d comes from %s, a fork, and sign --pr signs only branches in %s: ask its author to push the branch there and propose it from there", pr.Number, pr.HeadRepo, prs)
	case pr.Base != w.branch:
		return fmt.Errorf("pull request %d goes into %s, and the accepted policy is %s: sign --pr signs only changes to %s", pr.Number, pr.Base, w.branch, w.branch)
	}
	if err := localgit.CheckBranch(pr.Branch); err != nil {
		return fmt.Errorf("pull request %d: its branch %v", pr.Number, err)
	}
	return nil
}

// movedError says that the pull request's branch is not where the host
// said it was: someone pushed to it, or took it away, while sign or
// approve ran.
func (w *workspace) movedError(pr *policyhost.PullRequest) error {
	command := w.command
	if command == "" {
		command = "sign"
	}
	return fmt.Errorf("the branch of pull request %d, %s, moved while this ran: nothing was pushed. Run bunkhouse %s --pr %d again to sign what it holds now", pr.Number, pr.Branch, command, pr.Number)
}

// prCopy is the temporary working copy that sign --pr signs in: a worktree
// of the person's clone at the pull request's commit, in a directory of
// its own that only the person can read.
type prCopy struct {
	pr    *policyhost.PullRequest
	owner *localgit.Repo // the person's clone
	repo  *localgit.Repo // the worktree
	tmp   string

	once sync.Once
	stop func() bool // stops the removal on ctx's cancellation
}

// newPRCopy checks pr's commit out into a new temporary directory. The copy
// is removed by remove, or as soon as ctx is cancelled: an interrupt while
// sign waits for an answer leaves nothing behind.
func newPRCopy(ctx context.Context, owner *localgit.Repo, pr *policyhost.PullRequest) (*prCopy, error) {
	tmp, err := os.MkdirTemp("", "bunkhouse-pr-")
	if err != nil {
		return nil, err
	}
	c := &prCopy{pr: pr, owner: owner, tmp: tmp}
	c.repo, err = owner.AddWorktree(ctx, c.dir(), pr.Head)
	if err != nil {
		c.remove()
		return nil, fmt.Errorf("checking pull request %d out: %w", pr.Number, err)
	}
	c.stop = context.AfterFunc(ctx, c.remove)
	return c, nil
}

func (c *prCopy) dir() string { return filepath.Join(c.tmp, "policy") }

// remove takes the copy away, and what the person's clone keeps about it,
// once, whatever was done in it.
func (c *prCopy) remove() {
	c.once.Do(func() {
		c.owner.RemoveWorktree(context.Background(), c.dir())
		removeAllRetry(c.tmp)
	})
}

// removeAllRetry removes dir, trying again for a few seconds while it
// fails: on Windows a file or directory that anything still holds open
// can't be removed, and a process that just finished with it may let go a
// moment later.
func removeAllRetry(dir string) {
	for i := 0; ; i++ {
		if err := os.RemoveAll(dir); err == nil || i == 60 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// finish commits what sign wrote in the copy and pushes it to the pull
// request's branch, only while the branch is at the commit that was
// signed; otherwise nothing is pushed and the person is told to run sign
// again.
//
// files are what the command wrote or deleted: a deleted file is committed
// even where its directory went with it.
func (c *prCopy) finish(ctx context.Context, w *workspace, files []string, summary string) error {
	changed, err := c.repo.Status(ctx, append(existing(c.repo.Dir, policyPaths), files...)...)
	if err != nil {
		return err
	}
	if len(changed) == 0 {
		w.ui.Say("The branch of pull request %d holds these signed files already: nothing was pushed.", c.pr.Number)
		return nil
	}
	title := capitalise(summary)
	if err := c.repo.Commit(ctx, changed, fmt.Sprintf("%s\n\nWritten by bunkhouse %s --pr %d.", title, w.command, c.pr.Number)); err != nil {
		return err
	}
	if err := c.repo.PushLease(ctx, w.remote(), c.pr.Branch, c.pr.Head); err != nil {
		if now, lerr := c.repo.OriginBranch(ctx, w.remote(), c.pr.Branch); lerr == nil && now != c.pr.Head {
			return w.movedError(c.pr)
		}
		return fmt.Errorf("pushing the signature to %s: %w", c.pr.Branch, err)
	}
	w.ui.Say("Pushed the signature to %s, the branch of pull request %d: %s", c.pr.Branch, c.pr.Number, c.pr.Link)
	return nil
}
