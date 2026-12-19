// Package checkcmd is `bunkhouse check`: the release check on a state of the
// policy directory, as the builder runs it, and the comparisons with the
// base. C1, "Signing, co-signing and the release check": "The release check
// verifies everything from the anchor. bunkhouse check runs every check
// below, and bunkhouse build runs it first."
//
// The checks of one state are internal/policy/check; the signed files are
// verified by internal/build/release, the code the build runs, which imports
// check. That is why the command is a package of its own.
package checkcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/history/dirhistory"
	"bunkhouse.io/internal/build/history/githistory"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
)

// clock, getenv and store are the command's clock, environment and anchor
// store. Tests replace them.
var (
	clock  = time.Now
	getenv = os.Getenv
	store  = anchors.DefaultStore
)

// Command returns `bunkhouse check`.
func Command() cli.Command {
	return cli.Command{
		Name:    "check",
		Summary: "Validate a policy repo.",
		Run:     run,
	}
}

const usage = `usage: %s [--dir DIR] [--anchor ANCHOR] [--base-ref REF | --base DIR | --no-base]

Runs the release check on the policy directory as bunkhouse build runs it:
every file parses, the rules across files hold (names, IDs, references,
tags, limits), the admins chain verifies from the anchor, the snapshot
reaches its quorum, equals what the files derive and is the anchor's or
built on it. Then it compares the directory with the base, the accepted
policy: no name or ID is bound twice, each admin account's since follows
the base, no revocation is dropped early, and no ticket file is edited,
reused or deleted while live. It prints each finding as
FILE:LINE:COL: SEVERITY CHECK: MESSAGE, and exits 0 only when no finding is
blocking and every file was checked.

The base is read from Git: the commit REF names, and the accepted states
before it on its first-parent line, where the snapshots between the
anchor's and this one are found. REF defaults to origin/$GITHUB_BASE_REF in
a GitHub pull request, and to origin/HEAD otherwise. --base reads the base
from a directory instead; --no-base says there is none, for the first state
of an organisation.

Secrets are checked as far as that is possible without a key: each file
obeys the SOPS profile and has an entry, and its recipients are compared
with the machines and people expected to read it. Dotfiles are checked
against their path rules and limits.

Not checked yet: the other comparisons with the base (those of tags and the
sync job's changes).

Under GitHub Actions (GITHUB_ACTIONS=true) each finding is printed as an
annotation on its file and line.

Options:
  --dir DIR       the policy directory (default: the current directory)
  --anchor ANCHOR the anchor (default: $BUNKHOUSE_ANCHOR, then the anchor
                  file in the user's configuration directory)
  --base-ref REF  the accepted policy, a Git revision
  --base DIR      the accepted policy, a directory
  --no-base       there is no accepted policy before this state
`

func run(ctx context.Context, env *cli.Env, args []string) int {
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", ".", "")
	anchorOpt := fs.String("anchor", "", "")
	baseRef := fs.String("base-ref", "", "")
	baseDir := fs.String("base", "", "")
	noBase := fs.Bool("no-base", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(env.Stdout, usage, env.Prog)
			return cli.ExitOK
		}
		return usageError(env, err.Error())
	}
	if fs.NArg() > 0 {
		return usageError(env, fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	}
	given := 0
	for _, set := range []bool{*baseRef != "", *baseDir != "", *noBase} {
		if set {
			given++
		}
	}
	if given > 1 {
		return usageError(env, "--base-ref, --base and --no-base are three ways to give the base; give one")
	}
	// The directory is read once, into memory, so that every check is made
	// on the same bytes.
	state, err := dirhistory.Open(*dir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
		return cli.ExitFailure
	}

	now := clock()
	findings := check.Tree(state.Files(), now)
	if !load.Blocked(findings) {
		more, err := signedAndBase(ctx, env, state, *dir, *anchorOpt, *baseRef, *baseDir, *noBase, now)
		if err != nil {
			fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
			return cli.ExitFailure
		}
		// The release check makes the checks of one state again; only what
		// it adds is shown.
		seen := map[load.Finding]bool{}
		for _, f := range findings {
			seen[f] = true
		}
		for _, f := range more {
			if !seen[f] {
				seen[f] = true
				findings = append(findings, f)
			}
		}
		load.Sort(findings)
	}

	actions := getenv("GITHUB_ACTIONS") == "true"
	counts := map[load.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
		// Places are shown from where the command runs, so that an editor
		// or GitHub finds the file when --dir is not the current directory.
		// Join drops the "/" that marks a directory; it is put back.
		shown := filepath.ToSlash(filepath.Join(*dir, f.File))
		if strings.HasSuffix(f.File, "/") {
			shown += "/"
		}
		f.File = shown
		if actions {
			fmt.Fprintln(env.Stdout, annotation(f))
		} else {
			fmt.Fprintln(env.Stdout, f)
		}
	}
	fmt.Fprintf(env.Stderr, "%s: %d blocking, %d follow-up\n", env.Prog, counts[load.Blocking], counts[load.FollowUp])
	if counts[load.Blocking] > 0 {
		return cli.ExitFailure
	}
	return cli.ExitOK
}

func usageError(env *cli.Env, msg string) int {
	fmt.Fprintf(env.Stderr, "%s: %s\nRun '%s -h' for the options.\n", env.Prog, msg, env.Prog)
	return cli.ExitUsage
}

// signedAndBase runs the release check of the build on the state in src,
// with the accepted states of the base after it, and then the comparisons
// with the base. It returns the release check's follow-ups, which include
// those of the one-state checks, and the comparisons' findings. A failure
// of the release check is a blocking finding on the file it is about. err
// is for what stops the command: no anchor, or a base that cannot be read.
func signedAndBase(ctx context.Context, env *cli.Env, state *dirhistory.Dir, dir, anchorOpt, baseRef, baseDir string, noBase bool, now time.Time) ([]load.Finding, error) {
	s, err := store()
	if err != nil && anchorOpt == "" && getenv(anchors.EnvAnchor) == "" {
		return nil, err
	}
	configured, err := s.Configured(strings.TrimSpace(anchorOpt), strings.TrimSpace(getenv(anchors.EnvAnchor)))
	if err != nil {
		return nil, fmt.Errorf("the signed files cannot be checked: %w", err)
	}

	change := history.State{ID: state.ID(), Files: state.Files()}
	var base history.History
	switch {
	case noBase:
	case baseDir != "":
		d, err := dirhistory.Open(baseDir)
		if err != nil {
			return nil, fmt.Errorf("--base: %w", err)
		}
		base = d
	default:
		ref := baseRef
		if ref == "" {
			if ref, err = defaultBaseRef(ctx, dir); err != nil {
				return nil, err
			}
		}
		r, err := githistory.Open(ctx, dir, ref)
		if err != nil {
			return nil, fmt.Errorf("reading the base %s from Git: %w (give --base-ref, or --base with a directory)", ref, err)
		}
		fmt.Fprintf(env.Stderr, "%s: the base is %s, commit %.12s\n", env.Prog, ref, r.Commit())
		base = r
	}

	v, err := release.Check(ctx, withChange{change, base}, configured.Anchor, now)
	if err != nil {
		return []load.Finding{releaseFinding(err, configured.From)}, nil
	}
	defer v.Close()
	if base == nil {
		return v.FollowUps, nil
	}
	var baseID string
	for st, err := range base.States(ctx) {
		if err != nil {
			return nil, fmt.Errorf("the base: %w", err)
		}
		baseID = st.ID
		break
	}
	if baseID == "" {
		return nil, errors.New("the base holds no state")
	}
	findings, found, err := v.Compare(baseID)
	if err != nil {
		return nil, fmt.Errorf("the base: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("the base %s was not found among the states read", baseID)
	}
	return append(slices.Clone(v.FollowUps), findings...), nil
}

// releaseFinding is a failure of the release check as a blocking finding
// on the file it is about: check 8 for the chain and admins.yaml, check 9
// for the snapshot, check 15 on the whole directory for a bundle over its
// limit.
func releaseFinding(err error, from string) load.Finding {
	f := load.Finding{Severity: load.Blocking, Check: 9, Pos: load.Pos{File: signed.SnapshotFile}}
	switch {
	case errors.Is(err, release.ErrTooLarge):
		f.Check, f.File = 15, ""
	case errors.Is(err, release.ErrAdminsYAML), errors.Is(err, signing.ErrAnchorOrg):
		f.Check, f.File = 8, "admins.yaml"
	case errors.Is(err, release.ErrChain):
		f.Check, f.File = 8, signed.ChainFile
	}
	f.Message = fmt.Sprintf("%v (the anchor from %s)", err, from)
	return f
}

// defaultBaseRef is the accepted policy when no option names it: the
// branch a GitHub pull request targets, or origin's default branch.
func defaultBaseRef(ctx context.Context, dir string) (string, error) {
	if !githistory.IsRepo(ctx, dir) {
		return "", fmt.Errorf("%s is not in a Git work tree, so the base is not known: give --base with the accepted policy's directory, or --no-base for an organisation's first state", dir)
	}
	if b := getenv("GITHUB_BASE_REF"); b != "" {
		return "origin/" + b, nil
	}
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--abbrev-ref", "--verify", "--quiet", "refs/remotes/origin/HEAD").Output()
	if err != nil || strings.TrimSpace(string(out)) == "" {
		return "", errors.New("the repository's origin names no default branch, so the base is not known: give --base-ref, such as origin/main")
	}
	return strings.TrimSpace(string(out)), nil
}

// withChange is the history the release check runs on: the state checked,
// then the accepted states of the base, newest first.
type withChange struct {
	change history.State
	base   history.History // nil for none
}

func (h withChange) States(ctx context.Context) iter.Seq2[history.State, error] {
	return func(yield func(history.State, error) bool) {
		if !yield(h.change, nil) || h.base == nil {
			return
		}
		for st, err := range h.base.States(ctx) {
			if !yield(st, err) || err != nil {
				return
			}
		}
	}
}

// annotation writes a finding as a GitHub Actions workflow command: an
// error for a finding that fails the check, a warning for a follow-up.
func annotation(f load.Finding) string {
	level := "error"
	if f.Severity == load.FollowUp {
		level = "warning"
	}
	props := "file=" + escapeProperty(f.File)
	if f.Line > 0 {
		props += fmt.Sprintf(",line=%d,col=%d", f.Line, f.Column)
	}
	return fmt.Sprintf("::%s %s::%s", level, props, escapeData(f.String()))
}

// escapeData and escapeProperty escape text for a workflow command as the
// runner reads it, so that a message cannot end the command early or start
// another.
func escapeData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func escapeProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}
