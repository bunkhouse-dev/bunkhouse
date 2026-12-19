package load

import (
	"cmp"
	"slices"
	"strings"
)

// The sizes of single files that C1, "Limits", gives, which the loader reads
// no further than. The counts and the totals of a tree are check 15's, made
// on the Policy.
const (
	// MaxOwnDotfile is one file of people/dotfiles/<username>/: "each at
	// most 64 KiB".
	MaxOwnDotfile = 64 << 10

	// MaxAdminDotfile is one file of people/admin-dotfiles/<username>/:
	// "each at most 64 KiB".
	MaxAdminDotfile = 64 << 10

	// MaxTeamDotfiles is all of dotfiles/ together, and so the most one of
	// its files can hold: "at most 1,000 files and 4 MiB".
	MaxTeamDotfiles = 4 << 20

	// MaxSecretFile is one secret file: "One secret file: at most 1 MiB".
	MaxSecretFile = 1 << 20
)

// maxSize is the most the loader reads of a file of role ro.
func maxSize(ro role) int64 {
	switch ro {
	case roleOwnDotfile:
		return MaxOwnDotfile
	case roleAdminDotfile:
		return MaxAdminDotfile
	case roleDotfile:
		return MaxTeamDotfiles
	case roleSecretFile:
		return MaxSecretFile
	}
	return MaxFileSize
}

// tooLarge reports a dotfile or a secret file over its limit. The file is
// left out of the Policy.
func tooLarge(r *Report, fl file, most int64) {
	at := Pos{File: fl.path}
	switch fl.role {
	case roleSecretFile:
		// C1, check 11: every secret file "obeys the SOPS profile", which
		// says "at most 1 MiB".
		r.Block(11, at, "the secret file is larger than 1 MiB, the most a secret file may hold. Write a smaller value with `bunkhouse secret set %s`", fl.name)
	case roleDotfile:
		r.Block(15, at, "the file is larger than 4 MiB, the most dotfiles/ may hold together. Trim it, or take it out of the team's dotfiles")
	case roleAdminDotfile:
		r.Block(15, at, "the file is larger than 64 KiB; an admin dotfile is at most 64 KiB. Trim it, or keep it out of %s's files", fl.name+"-admin")
	default:
		r.Block(15, at, "the file is larger than %d KiB, the most one of a person's own dotfiles may hold. Trim it, or take it out of %s", most>>10, treeOf(fl))
	}
}

// treeOf returns the path of the root of a dotfile's tree, ending in "/".
func treeOf(fl file) string {
	switch fl.role {
	case roleOwnDotfile:
		return "people/dotfiles/" + fl.name + "/"
	case roleAdminDotfile:
		return "people/admin-dotfiles/" + fl.name + "/"
	}
	return "dotfiles/"
}

// emptyTree records the directory of an account that holds no file: its
// name is a key of the tree's map, with no files.
func emptyTree(p *Policy, fl file) {
	add := func(m *map[string][]FileEntry) {
		if *m == nil {
			*m = map[string][]FileEntry{}
		}
		if _, ok := (*m)[fl.name]; !ok {
			(*m)[fl.name] = nil
		}
	}
	switch fl.role {
	case roleOwnDotfile:
		add(&p.OwnDotfiles)
	case roleAdminDotfile:
		add(&p.AdminDotfiles)
	}
}

// treeFile records one file of a dotfiles tree: its path in the tree, its
// mode and its bytes. C1, "dotfiles/": "The files are arbitrary bytes. ... A
// file travels with mode 0755 if it is executable in the policy directory
// and 0644 otherwise." The walk has refused symlinks and special files and
// paths of more than 8 segments; that each segment matches its pattern is
// check 12's.
func treeFile(p *Policy, fl file, data []byte) {
	e := FileEntry{Pos: Pos{File: fl.path}, Path: strings.TrimPrefix(fl.path, treeOf(fl)), Mode: ModeFile, Data: data}
	if fl.exec {
		e.Mode = ModeExecutable
	}
	switch fl.role {
	case roleDotfile:
		p.Dotfiles = append(p.Dotfiles, e)
	case roleOwnDotfile:
		emptyTree(p, fl)
		p.OwnDotfiles[fl.name] = append(p.OwnDotfiles[fl.name], e)
	case roleAdminDotfile:
		emptyTree(p, fl)
		p.AdminDotfiles[fl.name] = append(p.AdminDotfiles[fl.name], e)
	}
}

// sortTrees sorts each tree by path, in byte order, as C2 sorts the files
// that travel. The walk lists each directory by name, which is not the same:
// "a/b" is walked before "a.b".
func sortTrees(p *Policy) {
	byPath := func(a, b FileEntry) int { return cmp.Compare(a.Path, b.Path) }
	slices.SortFunc(p.Dotfiles, byPath)
	for _, list := range p.OwnDotfiles {
		slices.SortFunc(list, byPath)
	}
	for _, list := range p.AdminDotfiles {
		slices.SortFunc(list, byPath)
	}
	slices.SortFunc(p.SecretFiles, func(a, b SecretFile) int { return cmp.Compare(a.Name, b.Name) })
}
