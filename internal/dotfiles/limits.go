package dotfiles

import (
	"fmt"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// CheckSize checks one file against the most its kind may hold, with the
// message of PLAN.md 1.2: the file, its size, the limit and the fix.
func CheckSize(k Kind, path string, size int64) error {
	if size <= k.MaxFile() {
		return nil
	}
	switch k {
	case Admin:
		return fmt.Errorf("%s is %s; an admin dotfile is at most 64 KiB (C1). Trim it, or keep it out of your admin account's files", path, Size(size))
	case Own:
		return fmt.Errorf("%s is %s; one of your own dotfiles is at most 64 KiB (C1). Trim it, or keep it out of your dotfiles", path, Size(size))
	}
	return fmt.Errorf("%s is %s; the team's dotfiles are at most 4 MiB together (C1). Trim it, or keep it out of the team's dotfiles", path, Size(size))
}

// CheckLimits checks the tree of kind k for username, with put written
// into it and the paths of drop gone, against C1's limits on counts and
// totals ("Limits"). Each error names the limit, the total it would have
// and the total it has now, and the fix.
func CheckLimits(p *load.Policy, k Kind, username string, put map[string][]byte, drop []string) []error {
	tree := map[string][]byte{}
	var current []load.FileEntry
	switch k {
	case Team:
		current = p.Dotfiles
	case Own:
		current = p.OwnDotfiles[username]
	case Admin:
		current = p.AdminDotfiles[username]
	}
	for _, e := range current {
		tree[e.Path] = e.Data
	}
	before := total(tree)
	for path, data := range put {
		tree[path] = data
	}
	for _, path := range drop {
		delete(tree, path)
	}
	after := total(tree)
	var errs []error
	switch k {
	case Team:
		if len(tree) > MaxTeamFiles {
			errs = append(errs, fmt.Errorf("dotfiles/ would hold %d files (now %d); the team's dotfiles are at most 1,000 files (C1). Stop managing one first: bunkhouse dotfiles rm --team FILE", len(tree), len(current)))
		}
		if after > MaxTeamTotal && after > before {
			errs = append(errs, fmt.Errorf("dotfiles/ would hold %s (now %s); the team's dotfiles are at most 4 MiB together (C1). Trim them, or stop managing one: bunkhouse dotfiles rm --team FILE", Size(after), Size(before)))
		}
	case Own:
		if len(tree) > MaxOwnFiles {
			errs = append(errs, fmt.Errorf("people/dotfiles/%s/ would hold %d files (now %d); your own dotfiles are at most 64 (C1). Stop managing one first: bunkhouse dotfiles rm FILE", username, len(tree), len(current)))
		}
	case Admin:
		if len(tree) > MaxAdminFiles {
			errs = append(errs, fmt.Errorf("people/admin-dotfiles/%s/ would hold %d files (now %d); an admin account has at most 32 (C1). Stop managing one first: bunkhouse dotfiles rm --admin FILE", username, len(tree), len(current)))
		}
	}
	if k == Admin {
		// "All admin dotfiles in a bundle, each distinct content counted
		// once: at most 4 MiB."
		now, then := adminTotal(p, username, nil), adminTotal(p, username, tree)
		if then > MaxAdminTotal && then > now {
			errs = append(errs, fmt.Errorf("the admin dotfiles of every admin account would hold %s together, each distinct file counted once (now %s); C1 allows at most 4 MiB in a bundle. Trim yours, or stop managing one: bunkhouse dotfiles rm --admin FILE", Size(then), Size(now)))
		}
		return errs
	}
	// "dotfiles/ and every people/dotfiles/<username>/ of an active
	// account, together: at most 8 MiB." A person who is not active has
	// own files that travel in no bundle.
	now, then := allTotal(p, k, username, nil), allTotal(p, k, username, tree)
	if then > MaxAllTotal && then > now {
		errs = append(errs, fmt.Errorf("the team's dotfiles and every active person's own would hold %s together (now %s); C1 allows at most 8 MiB. Trim them, or stop managing one: bunkhouse dotfiles rm FILE", Size(then), Size(now)))
	}
	return errs
}

func total(tree map[string][]byte) int64 {
	var n int64
	for _, data := range tree {
		n += int64(len(data))
	}
	return n
}

// adminTotal is the size of every distinct admin dotfile, with username's
// tree replaced by tree when it is not nil.
func adminTotal(p *load.Policy, username string, tree map[string][]byte) int64 {
	seen := map[signing.Hash]bool{}
	var n int64
	add := func(data []byte) {
		h := signing.HashOf(data)
		if !seen[h] {
			seen[h] = true
			n += int64(len(data))
		}
	}
	for u, files := range p.AdminDotfiles {
		if u == username && tree != nil {
			continue
		}
		for _, f := range files {
			add(f.Data)
		}
	}
	for _, data := range tree {
		add(data)
	}
	return n
}

// allTotal is the size of the team's dotfiles and every active account's
// own, with the tree of kind k for username replaced by tree when it is
// not nil.
func allTotal(p *load.Policy, k Kind, username string, tree map[string][]byte) int64 {
	var n int64
	if k == Team && tree != nil {
		n += total(tree)
	} else {
		for _, f := range p.Dotfiles {
			n += int64(len(f.Data))
		}
	}
	for _, a := range p.Accounts() {
		if !a.Active() {
			continue
		}
		if k == Own && a.Username == username && tree != nil {
			n += total(tree)
			continue
		}
		for _, f := range p.OwnDotfiles[a.Username] {
			n += int64(len(f.Data))
		}
	}
	return n
}
