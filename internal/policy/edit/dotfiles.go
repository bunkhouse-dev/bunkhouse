package edit

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// DotfilesTree is one of the three trees of dotfiles in the policy
// directory: the team baseline in dotfiles/ (C1, "dotfiles/"), a normal
// account's own files in people/dotfiles/<username>/ (C1,
// "people/dotfiles/") or an admin account's in
// people/admin-dotfiles/<username>/ (C1, "people/admin-dotfiles/").
type DotfilesTree struct {
	// Own and Admin say which tree; neither is the team baseline.
	Own, Admin bool

	// Username is the person whose tree it is, without -admin; empty for
	// the team baseline.
	Username string
}

// Dir is the tree's directory in the policy directory, ending in "/".
func (t DotfilesTree) Dir() string {
	switch {
	case t.Admin:
		return "people/admin-dotfiles/" + t.Username + "/"
	case t.Own:
		return "people/dotfiles/" + t.Username + "/"
	}
	return "dotfiles/"
}

// owner names the tree for a commit's first line.
func (t DotfilesTree) owner() string {
	switch {
	case t.Admin:
		return t.Username + "-admin's dotfiles"
	case t.Own:
		return t.Username + "'s own dotfiles"
	}
	return "the team's dotfiles"
}

// Dotfile is one file to write into a tree.
type Dotfile struct {
	// Path is relative to the tree's root, segments joined by "/".
	Path string

	Data []byte

	// Executable writes the file with mode 0755, which it travels with.
	Executable bool
}

// dotfileSegment is C1's rule for one segment of a dotfile's path:
// "1 to 8 segments, each matching ^[A-Za-z0-9._-]{1,64}$, none equal to .
// or ..".
var dotfileSegment = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// CheckDotfilePath checks a path within a tree against C1's rule for paths
// in dotfiles/, which people/dotfiles/ and people/admin-dotfiles/ follow.
func CheckDotfilePath(path string) error {
	segments := strings.Split(path, "/")
	if len(segments) > 8 {
		return fmt.Errorf("%s has %d segments: a dotfile's path has 1 to 8", path, len(segments))
	}
	for _, s := range segments {
		if s == "." || s == ".." || !dotfileSegment.MatchString(s) {
			return fmt.Errorf("%s has the segment %q: a segment is 1 to 64 of A-Z, a-z, 0-9, '.', '_' and '-', and neither \".\" nor \"..\"", path, s)
		}
	}
	return nil
}

// refusedAdminPaths are the paths C1 refuses in people/admin-dotfiles/:
// ".ssh/authorized_keys and .ssh/authorized_keys2 are refused".
var refusedAdminPaths = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// RefusedDotfile reports whether C1 refuses path in an admin account's
// tree.
func RefusedDotfile(path string) bool { return slices.Contains(refusedAdminPaths, path) }

// checkTree checks that the tree may be written in this state: a user's
// tree names a person (C1: "<username> is a person in people/people.yaml"),
// and an admin account's needs that person's file in people/admin-keys/
// ("The directory may exist only for a person who has a file in
// people/admin-keys/").
func (s *state) checkTree(t DotfilesTree) error {
	if !t.Own && !t.Admin {
		return nil
	}
	if t.Own && t.Admin {
		return errors.New("a dotfiles tree is a person's own or their admin account's, not both")
	}
	if err := names.Username(t.Username); err != nil {
		return fmt.Errorf("%q is not a username: %v", t.Username, err)
	}
	if !slices.ContainsFunc(s.p.People, func(p load.Person) bool { return p.Username == t.Username }) {
		return fmt.Errorf("%s is not a person in %s", t.Username, PeopleFile)
	}
	if t.Admin && !slices.Contains(s.p.AdminKeyFiles, t.Username) {
		return fmt.Errorf("%s has no admin account: people/admin-keys/%s.pub does not exist", t.Username, t.Username)
	}
	return nil
}

// PutDotfiles writes files into a tree, each whole, in place of a file at
// the same path. A file of an admin account's tree is signed by hash, so
// the change needs bunkhouse sign after it (C1, "The files are signed by
// hash"); the others are not signed.
func PutDotfiles(src source.Source, now time.Time, t DotfilesTree, files []Dotfile) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if err := s.checkTree(t); err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no dotfile to write")
	}
	c := &Change{Files: map[string][]byte{}, Exec: map[string]bool{}}
	var paths []string
	for _, f := range files {
		if err := CheckDotfilePath(f.Path); err != nil {
			return nil, err
		}
		if t.Admin && RefusedDotfile(f.Path) {
			return nil, fmt.Errorf("%s is refused in an admin account's dotfiles: an account accepts only policy keys", f.Path)
		}
		name := t.Dir() + f.Path
		if _, ok := c.Files[name]; ok {
			return nil, fmt.Errorf("%s is given twice", f.Path)
		}
		if err := s.noFileOnPath(t, f.Path); err != nil {
			return nil, err
		}
		c.Files[name] = slices.Clone(f.Data)
		if f.Executable {
			c.Exec[name] = true
		}
		paths = append(paths, f.Path)
	}
	c.Summary = "change " + t.owner() + ": " + listed(paths)
	return c, nil
}

// noFileOnPath refuses a path whose leading segments are a file of the
// tree, or which is a directory of it: one cannot hold both .config and
// .config/git/config.
func (s *state) noFileOnPath(t DotfilesTree, path string) error {
	have := s.tree(t)
	for _, f := range have {
		if strings.HasPrefix(path, f.Path+"/") {
			return fmt.Errorf("%s is a file in %s, so %s cannot be under it", f.Path, t.Dir(), path)
		}
		if strings.HasPrefix(f.Path, path+"/") {
			return fmt.Errorf("%s is a directory in %s, holding %s", path, t.Dir(), f.Path)
		}
	}
	return nil
}

// tree is the files of t in the state.
func (s *state) tree(t DotfilesTree) []load.FileEntry {
	switch {
	case t.Admin:
		return s.p.AdminDotfiles[t.Username]
	case t.Own:
		return s.p.OwnDotfiles[t.Username]
	}
	return s.p.Dotfiles
}

// RemoveDotfiles deletes files from a tree. Each must be in it.
func RemoveDotfiles(src source.Source, now time.Time, t DotfilesTree, paths []string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if t.Own && t.Admin {
		return nil, errors.New("a dotfiles tree is a person's own or their admin account's, not both")
	}
	if len(paths) == 0 {
		return nil, errors.New("no dotfile to remove")
	}
	have := s.tree(t)
	c := &Change{Files: map[string][]byte{}}
	for _, p := range paths {
		if !slices.ContainsFunc(have, func(f load.FileEntry) bool { return f.Path == p }) {
			return nil, fmt.Errorf("%s is not in %s", p, t.Dir())
		}
		if !slices.Contains(c.Removed, t.Dir()+p) {
			c.Removed = append(c.Removed, t.Dir()+p)
		}
	}
	slices.Sort(c.Removed)
	c.Summary = "stop managing " + listed(paths) + " in " + t.owner()
	return c, nil
}

// listed names paths for a commit's first line, sorted: at most three,
// then how many more.
func listed(paths []string) string {
	sorted := slices.Compact(slices.Sorted(slices.Values(paths)))
	if len(sorted) > 3 {
		return fmt.Sprintf("%s and %d more", strings.Join(sorted[:3], ", "), len(sorted)-3)
	}
	return strings.Join(sorted, ", ")
}
