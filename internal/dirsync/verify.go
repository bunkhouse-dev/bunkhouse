package dirsync

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"bunkhouse.io/internal/build/history/githistory"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/source"
)

// Verify runs check 13 (C1, "What the sync job may change") on commits of
// the Git working copy dir after base, up to HEAD, on the first-parent line:
// with all, on every one of them, as when the sync job's own credential
// pushed them; otherwise on those the sync job committed. Each is checked
// against its parent, and one the sync job made may not be a merge. It
// writes the findings to out and returns whether all passed.
//
// The build job runs it, so that what the sync job pushes is checked where
// every other push is, and not only by the job itself. A base of zeros, as
// GitHub gives for a new branch, checks HEAD alone; so does a base that is
// not in the repository, except with all, where it is an error.
func Verify(ctx context.Context, dir, base string, all bool, out io.Writer) (bool, error) {
	git := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(e.String()))
		}
		return o.String(), nil
	}
	head, err := git("rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return false, err
	}
	head = strings.TrimSpace(head)
	span := "-1"
	if strings.Trim(base, "0") != "" {
		if strings.HasPrefix(base, "-") {
			return false, fmt.Errorf("%q is not a revision", base)
		}
		switch _, err := git("cat-file", "-e", "--end-of-options", base+"^{commit}"); {
		case err == nil:
			// The commits HEAD has and base lacks, which after a forced push
			// is more than what came after base.
			span = base + ".." + head
		case all:
			return false, fmt.Errorf("the commit %.12s is not in the repository, so what the sync job's credential pushed after it is not known", base)
		default:
			fmt.Fprintf(out, "The commit %.12s is not in the repository, as after a forced push: checking HEAD alone.\n", base)
		}
	}
	// Every path the commit touches, in the whole repository, workflows
	// included: check 13 lets the sync job touch three files.
	prefix, err := git("rev-parse", "--show-prefix")
	if err != nil {
		return false, err
	}
	prefix = strings.TrimSpace(prefix)
	allowed := map[string]bool{}
	for _, f := range []string{"people/people.yaml", "people/idp-groups.yaml", "retired-ids"} {
		allowed[prefix+f] = true
	}
	log, err := git("log", "--first-parent", "--format=%H%x09%P%x09%ce", span, "--")
	if err != nil {
		return false, err
	}
	ok, checked := true, 0
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			return false, fmt.Errorf("git log gave %q", line)
		}
		commit, parents, committer := f[0], strings.Fields(f[1]), f[2]
		if !all && committer != AuthorEmail {
			continue
		}
		checked++
		switch len(parents) {
		case 0:
			fmt.Fprintf(out, "%.12s: the sync job's commit has no parent; it only ever adds to the policy\n", commit)
			ok = false
			continue
		case 1:
		default:
			fmt.Fprintf(out, "%.12s: the sync job's commit is a merge; it only ever commits on top of the accepted policy\n", commit)
			ok = false
			continue
		}
		touched, err := git("-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", parents[0], commit, "--")
		if err != nil {
			return false, err
		}
		for _, path := range strings.Split(strings.TrimSpace(touched), "\n") {
			if path != "" && !allowed[path] {
				fmt.Fprintf(out, "%.12s: the sync job changed %s: it may change only people/people.yaml, people/idp-groups.yaml and retired-ids (C1, check 13)\n", commit, path)
				ok = false
			}
		}
		before, err := treeAt(ctx, dir, parents[0])
		if err != nil {
			return false, err
		}
		after, err := treeAt(ctx, dir, commit)
		if err != nil {
			return false, err
		}
		for _, finding := range check.SyncChange(before, after) {
			fmt.Fprintf(out, "%.12s: %s\n", commit, finding)
			ok = false
		}
	}
	fmt.Fprintf(out, "Checked %d commit(s) of the sync job after %s.\n", checked, shortBase(base))
	return ok, nil
}

func shortBase(base string) string {
	if strings.Trim(base, "0") == "" {
		return "nothing (HEAD alone)"
	}
	if len(base) > 12 {
		return base[:12]
	}
	return base
}

// treeAt returns the policy directory's files at commit.
func treeAt(ctx context.Context, dir, commit string) (source.Source, error) {
	r, err := githistory.Open(ctx, dir, commit)
	if err != nil {
		return nil, err
	}
	for s, err := range r.States(ctx) {
		if err != nil {
			return nil, err
		}
		return s.Files, nil
	}
	return nil, fmt.Errorf("no state at %.12s", commit)
}
