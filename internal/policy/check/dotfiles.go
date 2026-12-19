package check

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// The limits of C1, "Limits", on the three trees of dotfiles.
const (
	// MaxTeamDotfiles and MaxTeamDotfilesTotal: "Dotfiles in dotfiles/: at
	// most 1,000 files and 4 MiB".
	MaxTeamDotfiles      = 1000
	MaxTeamDotfilesTotal = 4 << 20

	// MaxOwnDotfiles: "Files in people/dotfiles/<username>/: at most 64,
	// each at most 64 KiB".
	MaxOwnDotfiles = 64

	// MaxAllDotfilesTotal: "dotfiles/ and every people/dotfiles/<username>/
	// of an active account, together: at most 8 MiB".
	MaxAllDotfilesTotal = 8 << 20

	// MaxAdminDotfiles: "Files in people/admin-dotfiles/<username>/: at
	// most 32, each at most 64 KiB".
	MaxAdminDotfiles = 32

	// MaxAdminDotfilesTotal: "All admin dotfiles in a bundle, each distinct
	// content counted once: at most 4 MiB".
	MaxAdminDotfilesTotal = 4 << 20
)

// dotfileSegment is the rule for one segment of a dotfile's path. C1,
// "dotfiles/": "A path has 1 to 8 segments, each matching
// ^[A-Za-z0-9._-]{1,64}$ and none equal to . or ..". The walk refuses . and
// .. and more than 8 segments.
var dotfileSegment = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// RefusedAdminDotfiles are the paths an admin account's files may not have.
// C1, "people/admin-dotfiles/": ".ssh/authorized_keys and
// .ssh/authorized_keys2 are refused. They would have no effect, because an
// account accepts policy keys only."
var RefusedAdminDotfiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// Dotfiles is check 12 and the rows of check 15 about the three trees of
// dotfiles. Check 12: "dotfiles/ holds only regular files within the
// limits. So does each people/dotfiles/<username>/, which exists only for a
// person or service account, and each people/admin-dotfiles/<username>/,
// which exists only for a person with a file in people/admin-keys/ and has
// no refused path." The walk refuses what is not a regular file or a
// directory, and paths deeper than 8 segments; load refuses a single file
// over its limit. This makes the rest:
//
//   - each segment of each path matches its pattern (check 12);
//   - the own and admin directories belong to who they may (check 12);
//   - no refused path in an admin account's files (check 12);
//   - the counts and totals of "Limits" (check 15).
func Dotfiles(p *load.Policy) []load.Finding {
	var r report
	ix := newIndex(p)
	seen := map[string]bool{}
	segments := func(tree string, files []load.FileEntry) {
		for _, f := range files {
			parts := strings.Split(f.Path, "/")
			for i, seg := range parts {
				if dotfileSegment.MatchString(seg) {
					continue
				}
				at := tree + strings.Join(parts[:i+1], "/")
				if !seen[at] {
					seen[at] = true
					r.block(12, load.Pos{File: at}, "the name %s has characters a dotfile's path may not have: each part of the path is 1 to 64 characters of A-Z, a-z, 0-9, \".\", \"_\" and \"-\". Rename it", load.Quote(seg))
				}
				break
			}
		}
	}

	// dotfiles/.
	segments("dotfiles/", p.Dotfiles)
	team := treeSize(p.Dotfiles)
	if len(p.Dotfiles) > MaxTeamDotfiles {
		r.block(15, load.Pos{File: "dotfiles/"}, "dotfiles/ holds %d files, and the team's dotfiles are at most %d files. Remove some", len(p.Dotfiles), MaxTeamDotfiles)
	}
	if team > MaxTeamDotfilesTotal {
		r.block(15, load.Pos{File: "dotfiles/"}, "dotfiles/ holds %s, and the team's dotfiles are at most 4 MiB together. The largest: %s. Trim or remove some", size(team), largest("dotfiles/", p.Dotfiles))
	}

	// people/dotfiles/<username>/.
	type part struct {
		tree string
		n    int
	}
	all := []part{{"dotfiles/", team}}
	for _, user := range sortedKeys(p.OwnDotfiles) {
		files := p.OwnDotfiles[user]
		tree := "people/dotfiles/" + user + "/"
		segments(tree, files)
		account, ok := ix.accounts[user]
		if !ok {
			r.block(12, load.Pos{File: tree}, "%s holds the own dotfiles of %s, and there is no person or service account %s%s: rename the directory to the account's username, or remove it", tree, load.Quote(user), load.Quote(user), didYouMean(user, slices.Collect(maps.Keys(ix.accounts))))
		}
		if len(files) > MaxOwnDotfiles {
			r.block(15, load.Pos{File: tree}, "%s holds %d files, and an account's own dotfiles are at most %d. Remove some", tree, len(files), MaxOwnDotfiles)
		}
		if ok && account.Active() {
			all = append(all, part{tree, treeSize(files)})
		}
	}
	total := 0
	for _, x := range all {
		total += x.n
	}
	if total > MaxAllDotfilesTotal {
		slices.SortStableFunc(all, func(a, b part) int { return cmp.Compare(b.n, a.n) })
		var big []string
		for _, x := range all[:min(3, len(all))] {
			big = append(big, fmt.Sprintf("%s %s", x.tree, size(x.n)))
		}
		r.block(15, load.Pos{File: "dotfiles/"}, "dotfiles/ and the own dotfiles of active accounts hold %s together, and the limit is 8 MiB. The largest: %s. Trim or remove some", size(total), strings.Join(big, ", "))
	}

	// people/admin-dotfiles/<username>/.
	distinct := map[signing.Hash]int{}
	for _, user := range sortedKeys(p.AdminDotfiles) {
		files := p.AdminDotfiles[user]
		tree := "people/admin-dotfiles/" + user + "/"
		segments(tree, files)
		if !ix.adminKeys[user] {
			r.block(12, load.Pos{File: tree}, "%s holds files for the admin account %s, and there is no people/admin-keys/%s.pub, so that account does not exist: add the account's keys in people/admin-keys/%s.pub first, or remove the directory", tree, load.Quote(user+adminSuffix), user, user)
		}
		if len(files) > MaxAdminDotfiles {
			r.block(15, load.Pos{File: tree}, "%s holds %d files, and an admin account has at most %d. Remove some", tree, len(files), MaxAdminDotfiles)
		}
		for _, f := range files {
			if slices.Contains(RefusedAdminDotfiles, f.Path) {
				r.block(12, f.Pos, "%s is never installed: an account accepts only the keys the policy gives it. Keys for %s go in people/admin-keys/%s.pub; remove this file", f.Path, user+adminSuffix, user)
			}
			distinct[signing.HashOf(f.Data)] = len(f.Data)
		}
	}
	adminTotal := 0
	for _, n := range distinct {
		adminTotal += n
	}
	if adminTotal > MaxAdminDotfilesTotal {
		r.block(15, load.Pos{File: "people/admin-dotfiles/"}, "the admin dotfiles hold %s of distinct content, and a bundle carries at most 4 MiB of it. Trim or remove some", size(adminTotal))
	}
	return r.Findings
}

// treeSize is the bytes of a tree's files together.
func treeSize(files []load.FileEntry) int {
	n := 0
	for _, f := range files {
		n += len(f.Data)
	}
	return n
}

// largest names the three largest files of a tree, with their sizes.
func largest(tree string, files []load.FileEntry) string {
	sorted := slices.Clone(files)
	slices.SortStableFunc(sorted, func(a, b load.FileEntry) int { return cmp.Compare(len(b.Data), len(a.Data)) })
	var out []string
	for _, f := range sorted[:min(3, len(sorted))] {
		out = append(out, fmt.Sprintf("%s%s %s", tree, f.Path, size(len(f.Data))))
	}
	return strings.Join(out, ", ")
}

// size writes a number of bytes for a person.
func size(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB (%d bytes)", float64(n)/(1<<20), n)
	case n >= 1<<10:
		return fmt.Sprintf("%d KiB (%d bytes)", n>>10, n)
	}
	return fmt.Sprintf("%d bytes", n)
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
