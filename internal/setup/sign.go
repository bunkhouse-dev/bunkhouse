package setup

import (
	"context"
	"fmt"
	"strings"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/cli"
)

// Sign returns bunkhouse sign as init's setup completes it: the key, the
// working copy and the accepted policy's branch come from the settings
// when the command line does not give them, and the signed change is
// committed, and pushed or proposed, through the policy's host.
func Sign() cli.Command { return signCommand(osDeps()) }

func signCommand(d deps) cli.Command {
	f := &signFinisher{d: d, command: "sign"}
	c := author.SignConfig{Finisher: f, Defaults: signDefaults(d, f), PullRequest: signPullRequest(d, f)}
	if d.signer != nil {
		c.Signer = func(path string) (signer.Signer, error) { return d.signer(path) }
	}
	return author.SignCommand(c)
}

// Approve returns bunkhouse approve as init's setup completes it, as Sign
// does for sign: the same defaults, and the ticket file, or the revocation
// and what sign wrote for it, committed and pushed or proposed.
func Approve() cli.Command { return approveCommand(osDeps()) }

func approveCommand(d deps) cli.Command {
	f := &signFinisher{d: d, command: "approve"}
	c := author.ApproveConfig{Finisher: f, Defaults: signDefaults(d, f), PullRequest: approvePullRequest(d, f), Decline: declineRequest(d), Random: d.random, Now: d.approveNow}
	if d.signer != nil {
		c.Signer = func(path string) (signer.Signer, error) { return d.signer(path) }
	}
	return author.ApproveCommand(c)
}

// signDefaults fills in what sign's or approve's command line leaves out
// from the workspace, and gives f the workspace to commit in.
func signDefaults(d deps, f *signFinisher) func(ctx context.Context, env *cli.Env, dir string) (author.SignDefaults, error) {
	return func(ctx context.Context, env *cli.Env, dir string) (author.SignDefaults, error) {
		ui := newPrompter(env, d)
		w, err := openWorkspace(ctx, d, ui, dir, "", false)
		if err != nil {
			// Without a workspace sign works as it always has, from
			// its options.
			return author.SignDefaults{}, nil
		}
		f.w = w
		key, cleanup, err := w.signKey()
		if err != nil {
			return author.SignDefaults{}, err
		}
		ref, err := w.accepted(ctx)
		if err == nil {
			err = w.upToDate(ctx, ref)
		}
		if err != nil {
			cleanup()
			return author.SignDefaults{}, err
		}
		return author.SignDefaults{Dir: w.dir, BaseRef: ref, Key: key, Cleanup: cleanup}, nil
	}
}

// upToDate refuses a working copy that the accepted policy, as just
// fetched, has moved past: the signature would cover a state without the
// accepted changes, and the merge would not be what was signed. Bringing
// it up to date is the person's to do, never sign's.
func (w *workspace) upToDate(ctx context.Context, ref string) error {
	if w.repo == nil || ref == "" || ref == w.branch {
		return nil
	}
	ok, err := w.repo.Contains(ctx, ref)
	if err != nil || ok {
		return err
	}
	branch, _ := w.repo.Branch(ctx)
	if branch == w.branch {
		return fmt.Errorf("%s here is behind %s: run git pull, then sign again", w.branch, ref)
	}
	return fmt.Errorf("the accepted policy (%s) has changes that %s does not have: merge %s into it, or start the change again from %s, then sign again", ref, branch, ref, ref)
}

// signFinisher commits what sign or approve wrote, with every other change
// to the policy files in the working copy, since the signature covers them:
// on a branch of its own where the host reviews changes and the working
// copy is on the default branch, and on the current branch otherwise. Then
// it pushes and proposes the change as the day-to-day commands do.
type signFinisher struct {
	d       deps
	w       *workspace
	command string // "sign" or "approve", for the branch and the message

	// pr is the copy of a pull request that sign --pr signs in, whose
	// branch the signature is pushed to; nil otherwise.
	pr *prCopy
}

func (f *signFinisher) Finish(ctx context.Context, env *cli.Env, dir string, files []string, summary string) error {
	if f.pr != nil {
		return f.pr.finish(ctx, f.w, files, summary)
	}
	w := f.w
	if w == nil || w.repo == nil {
		fmt.Fprintf(env.Stdout, "\nWrote %s in %s.\nCommit them with the change: %s\n", strings.Join(files, ", "), dir, summary)
		return nil
	}
	changed, err := w.repo.Status(ctx, existing(w.dir, policyPaths)...)
	if err != nil {
		return err
	}
	orig, _ := w.repo.Branch(ctx)
	remote, reviewed := w.hasRemote(ctx), w.reviewed(ctx)
	target, back := orig, ""
	if orig == "" || orig == w.branch && reviewed {
		target = w.newBranch(ctx, f.command)
		if err := w.repo.NewBranch(ctx, target, "HEAD"); err != nil {
			return err
		}
		back = orig
		if back == "" {
			back = w.branch
		}
	}
	title := capitalise(summary)
	if err := w.repo.Commit(ctx, changed, title+"\n\nWritten by bunkhouse "+f.command+"."); err != nil {
		return err
	}
	return w.finish(ctx, finishing{target: target, back: back, title: title, remote: remote, reviewed: reviewed && target != w.branch})
}
