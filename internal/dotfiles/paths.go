package dotfiles

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"bunkhouse.io/internal/policy/edit"
)

// Kind is where a managed dotfile comes from.
type Kind int

const (
	// Team is the team baseline, dotfiles/ (C1, "dotfiles/").
	Team Kind = iota + 1
	// Own is a normal account's own file, people/dotfiles/<username>/
	// (C1, "people/dotfiles/").
	Own
	// Admin is an admin account's signed file,
	// people/admin-dotfiles/<username>/ (C1, "people/admin-dotfiles/").
	Admin
)

// Source names the kind for a person: "team", "yours" or "admin".
func (k Kind) Source() string {
	switch k {
	case Own:
		return "yours"
	case Admin:
		return "admin"
	}
	return "team"
}

// Tree is the kind's tree in the policy directory, for username.
func (k Kind) Tree(username string) edit.DotfilesTree {
	return edit.DotfilesTree{Own: k == Own, Admin: k == Admin, Username: username}
}

// The limits of C1, "Limits", as a push checks them before it writes.
const (
	MaxTeamFiles  = 1000    // "Dotfiles in dotfiles/: at most 1,000 files and 4 MiB"
	MaxTeamTotal  = 4 << 20 // the same line
	MaxOwnFiles   = 64      // "Files in people/dotfiles/<username>/: at most 64, each at most 64 KiB"
	MaxOwnFile    = 64 << 10
	MaxAdminFiles = 32 // "Files in people/admin-dotfiles/<username>/: at most 32, each at most 64 KiB"
	MaxAdminFile  = 64 << 10
	// MaxAdminTotal: "All admin dotfiles in a bundle, each distinct
	// content counted once: at most 4 MiB".
	MaxAdminTotal = 4 << 20
	// MaxAllTotal: "dotfiles/ and every people/dotfiles/<username>/ of an
	// active account, together: at most 8 MiB".
	MaxAllTotal = 8 << 20
)

// MaxFile is the most one file of the kind may hold.
func (k Kind) MaxFile() int64 {
	switch k {
	case Own:
		return MaxOwnFile
	case Admin:
		return MaxAdminFile
	}
	return MaxTeamTotal
}

// Clean turns a file's name as a person typed it into its path relative
// to the home: ~/.bashrc, expanded by the shell or not, ./.bashrc and
// .bashrc are all .bashrc. A name outside the home is refused.
func Clean(home, name string) (string, error) {
	if name == "" {
		return "", errors.New("an empty file name")
	}
	p := name
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		// A name quoted so that the shell did not expand it.
		p = rest
	} else if rest, ok := strings.CutPrefix(p, `~\`); ok && filepath.Separator == '\\' {
		p = rest
	}
	// On Windows a path that starts with a separator is rooted on the
	// current drive, and absolute in all but name.
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, string(filepath.Separator)) {
		rel, err := filepath.Rel(filepath.Clean(home), filepath.Clean(p))
		rel = filepath.ToSlash(rel)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			return "", fmt.Errorf("%s is outside your home (%s): name a file inside it", name, home)
		}
		p = rel
	}
	p = filepath.ToSlash(filepath.Clean(p))
	if p == "." {
		return "", fmt.Errorf("%s is your home itself: name a file inside it", name)
	}
	if p == ".." || strings.HasPrefix(p, "../") {
		return "", fmt.Errorf("%s leaves your home: name a file inside it", name)
	}
	return p, nil
}

// CheckPath checks a path within the home against what Bunkhouse can
// carry: C1's path rule for every tree, and the two refused paths. C1
// refuses .ssh/authorized_keys and .ssh/authorized_keys2 only in an admin
// account's tree; they are refused here in every tree, because a normal
// account also accepts only policy keys, so the file would do nothing.
// username names the person for the message.
func CheckPath(path, username string) error {
	if edit.RefusedDotfile(path) {
		you := username
		if you == "" {
			you = "<you>"
		}
		return fmt.Errorf("%s is never installed: an account accepts only policy keys. Your keys go in people/keys/%s.pub (or people/admin-keys/%s.pub for your admin account)", path, you, you)
	}
	segments := strings.Split(path, "/")
	if len(segments) > 8 {
		return fmt.Errorf("%s is %d directories deep: Bunkhouse carries a file at most 8 segments deep. Keep it out of your dotfiles", path, len(segments))
	}
	for _, s := range segments {
		if err := edit.CheckDotfilePath(s); err != nil {
			return fmt.Errorf("%s has the segment %q, which Bunkhouse cannot carry: a segment is 1 to 64 of A-Z, a-z, 0-9, '.', '_' and '-'. Rename it, or keep it out of your dotfiles", path, s)
		}
	}
	return nil
}

// Size writes a number of bytes as a person reads it: 900 bytes, 81 KiB,
// 4.1 MiB. KiB and MiB are rounded up, so that a file one byte over 64
// KiB never reads as 64 KiB.
func Size(n int64) string {
	switch {
	case n < 1<<10:
		return fmt.Sprintf("%d bytes", n)
	case n < 1<<20:
		return fmt.Sprintf("%d KiB", (n+1<<10-1)>>10)
	}
	tenths := (n*10 + 1<<20 - 1) >> 20
	if tenths%10 == 0 {
		return fmt.Sprintf("%d MiB", tenths/10)
	}
	return fmt.Sprintf("%d.%d MiB", tenths/10, tenths%10)
}
