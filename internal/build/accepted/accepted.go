// Package accepted opens the accepted policy of a policy directory for the
// commands that read it and change nothing, such as bunkhouse tailscale
// ssh-rules and bunkhouse ansible inventory: the anchor a tool is
// configured with, and the accepted states, in Git or in a plain directory.
// The commands then check those states with internal/build/release, as the
// build does.
package accepted

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/history/dirhistory"
	"bunkhouse.io/internal/build/history/githistory"
	"bunkhouse.io/internal/signing"
)

// Anchor returns the anchor: option, then BUNKHOUSE_ANCHOR, then the
// anchor file in the user's configuration directory, as for every tool.
func Anchor(option string) (signing.Anchor, error) {
	store, err := anchors.DefaultStore()
	if err != nil && option == "" && os.Getenv(anchors.EnvAnchor) == "" {
		return signing.Anchor{}, err
	}
	c, err := store.Configured(strings.TrimSpace(option), strings.TrimSpace(os.Getenv(anchors.EnvAnchor)))
	if err != nil {
		return signing.Anchor{}, err
	}
	return c.Anchor, nil
}

// ErrNoRev is Git history with no revision given and no default branch to
// take. It is a usage error: the person gives --rev.
var ErrNoRev = errors.New("the repository's origin names no default branch, so the accepted policy is not known: give --rev with the accepted branch, such as origin/main, or main where there is no origin")

// CheckKind checks a --history value: git, dir or auto.
func CheckKind(kind string) error {
	switch kind {
	case "auto", "git", "dir":
		return nil
	}
	return fmt.Errorf("--history %q is not git, dir or auto", kind)
}

// Open opens the accepted states of the policy directory dir. kind is git,
// dir or auto, which is git when dir is in a Git work tree. With Git, the
// accepted policy is rev, or else the branch origin/HEAD names: the branch
// checked out may be a proposed change. The function returned closes what
// Open opened.
func Open(ctx context.Context, dir, kind, rev string) (history.History, func(), error) {
	if err := CheckKind(kind); err != nil {
		return nil, nil, err
	}
	if kind == "auto" {
		kind = "dir"
		if githistory.IsRepo(ctx, dir) {
			kind = "git"
		}
	}
	if kind == "dir" {
		d, err := dirhistory.Open(dir)
		if err != nil {
			return nil, nil, err
		}
		return d, func() { d.Close() }, nil
	}
	if rev == "" {
		out, err := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--abbrev-ref", "--verify", "--quiet", "refs/remotes/origin/HEAD").Output()
		if rev = strings.TrimSpace(string(out)); err != nil || rev == "" {
			return nil, nil, ErrNoRev
		}
	}
	r, err := githistory.Open(ctx, dir, rev)
	return r, func() {}, err
}
