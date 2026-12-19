package setup

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/policyhost/localgit"
)

// repairSlug names the branch whose pull request brings the files the host
// adds to the policy repository up to what this bunkhouse writes.
const repairSlug = "update-setup-files"

// listed joins names as a sentence does: "a, b and c".
func listed(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// adoptDevSource decides development mode by this bunkhouse, not only by the
// settings: a development build on GitHub whose settings name no Bunkhouse
// source, which settings from before development builds had one do not,
// installs from the module's own repository when that is private, with a
// deploy key there. It reports whether the settings now name it.
func adoptDevSource(ctx context.Context, d deps, s *settings, host policyhost.Host) (bool, error) {
	gh, ok := host.(*github.Host)
	if !ok || !development(d.version) || s.GitHub == nil || s.GitHub.DevSource != "" {
		return false, nil
	}
	adopted, err := gh.AdoptDevSource(ctx)
	if err != nil || !adopted {
		return false, err
	}
	s.GitHub.DevSource = gh.DevSource()
	return true, nil
}

// filePaths are the files of the host's Files that drifts say differ on the
// default branch, sorted.
func filePaths(drifts []policyhost.Drift) []string {
	var paths []string
	for _, dr := range drifts {
		if path, ok := strings.CutPrefix(dr.ID, github.DriftFilePrefix); ok {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// workflowsDrift reports whether a workflow on the default branch differs
// from what this bunkhouse writes: a build started now would run it.
func workflowsDrift(drifts []policyhost.Drift) bool {
	for _, path := range filePaths(drifts) {
		if strings.HasPrefix(path, ".github/workflows/") {
			return true
		}
	}
	return false
}

// repairFiles brings the files at paths, of the host's Files, up to what
// this bunkhouse writes, the way the day-to-day commands change files
// (workspace): where the host reviews changes, a branch of their own from
// the accepted policy, pushed and proposed, with the link said; where it
// does not, a commit to the default branch, pushed, which it says first. A
// pull request that holds these files already is proposed again, not
// doubled. It reports whether the default branch holds them now.
//
// A working copy outside Git, or without an origin, only gets the files
// written, for the person to commit.
func repairFiles(ctx context.Context, env *cli.Env, d deps, ui *prompter, s *settings, host policyhost.Host, paths []string) (bool, error) {
	want := map[string][]byte{}
	var names []string
	for _, p := range paths {
		if data, ok := host.Files()[p]; ok {
			want[p] = data
			names = append(names, github.FileName(p))
		}
	}
	if len(want) == 0 {
		return false, nil
	}
	what := listed(names)
	repo, err := localgit.Open(ctx, s.Dir, "", d.gitEnv)
	if err == nil {
		// The files are written whole: a person's change to them that is
		// not committed is not overwritten.
		if dirty, err := repo.Status(ctx, paths...); err != nil {
			return false, err
		} else if len(dirty) > 0 {
			return false, fmt.Errorf("%s has changes that are not committed (%s): commit or undo them, then run --repair again", s.Dir, strings.Join(dirty, ", "))
		}
	}
	if err != nil || !repo.HasOrigin(ctx) {
		for _, p := range slices.Sorted(maps.Keys(want)) {
			if err := writeIn(s.Dir, p, want[p]); err != nil {
				return false, fmt.Errorf("writing %s into %s: %w", p, s.Dir, err)
			}
		}
		ui.Say("Wrote %s, as this bunkhouse writes them, into %s: commit them and bring them to %s.", what, s.Dir, s.Branch)
		return false, nil
	}
	w := &workspace{d: d, ui: ui, s: s, dir: s.Dir, branch: s.Branch, host: host, repo: repo}
	reviewed := host.Reviewed()
	if reviewed {
		if link, ok, err := openRepair(ctx, w, want); err != nil {
			return false, err
		} else if ok {
			ui.Say("The pull request that brings %s up to date is open: %s", what, link)
			return false, nil
		}
	} else {
		ui.Say("%s has no ruleset, so --repair commits %s, as this bunkhouse writes them, to it directly, without a review.", s.Branch, what)
	}
	spec := changeSpec{
		command:      "init --repair",
		slug:         repairSlug,
		fromAccepted: true,
		make: func(*dirsource.Dir) (*edit.Change, error) {
			return &edit.Change{Files: want, Summary: "update " + what + " to what bunkhouse init writes"}, nil
		},
	}
	if err := w.change(ctx, env, spec); err != nil {
		return false, err
	}
	return !reviewed, nil
}

// openRepair finds the branch of an earlier --repair on origin that holds
// every file of want, and proposes it again, which finds its pull request
// when it is open. It reports false when there is none.
func openRepair(ctx context.Context, w *workspace, want map[string][]byte) (string, bool, error) {
	branch := "bunkhouse/" + repairSlug
	if err := w.repo.Fetch(ctx, w.remote(), branch); err != nil {
		// Not on origin: nothing to propose again.
		return "", false, nil
	}
	for p, data := range want {
		got, err := w.repo.Show(ctx, "origin/"+branch, p)
		if err != nil || !bytes.Equal(got, data) {
			return "", false, nil
		}
	}
	link, err := w.host.Propose(ctx, branch, "Update the files bunkhouse init writes", "Made with bunkhouse init --repair. Merging it brings them up to date.")
	if err != nil {
		return "", false, err
	}
	return link, true, nil
}
