package dotfiles

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// File is one managed dotfile as the policy has it.
type File struct {
	Path string
	Kind Kind
	Mode int64  // 420 or 493
	Hash string // as a payload writes a hash

	// Data is the content, or nil when it is not here: a host whose bundle
	// lacked it, or whose copy does not match the hash. Unavailable says
	// why.
	Data        []byte
	Unavailable string

	// OverTeam marks an own file in place of the team's file at its path
	// (C1, "Own files win").
	OverTeam bool

	// State and Error are, for an admin account's file on a host, whether
	// the agent installed it, as the account's view says: installed,
	// missing or failed.
	State, Error string
}

// FromPolicy returns the dotfiles the policy manages for a person, sorted
// by path: for their normal account the team baseline with their own files
// in place of the team's on the same path; for their admin account, its
// signed files.
func FromPolicy(p *load.Policy, username string, admin bool) []File {
	entry := func(e load.FileEntry, k Kind) File {
		return File{Path: e.Path, Kind: k, Mode: e.Mode, Hash: signing.HashOf(e.Data).String(), Data: e.Data}
	}
	var out []File
	if admin {
		for _, e := range p.AdminDotfiles[username] {
			out = append(out, entry(e, Admin))
		}
		return out
	}
	own := p.OwnDotfiles[username]
	for _, e := range p.Dotfiles {
		if !slices.ContainsFunc(own, func(o load.FileEntry) bool { return o.Path == e.Path }) {
			out = append(out, entry(e, Team))
		}
	}
	for _, e := range own {
		f := entry(e, Own)
		f.OverTeam = slices.ContainsFunc(p.Dotfiles, func(t load.FileEntry) bool { return t.Path == e.Path })
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// Dirs are where a host keeps the content of the files a view lists.
type Dirs struct {
	// Team holds the team baseline at each file's path
	// (accountview.TeamDir).
	Team string

	// Own holds the account's own files (accountview.OwnDir/<account>).
	Own string

	// Admin holds an admin account's verified signed files
	// (accountview.AdminDir/<account>).
	Admin string
}

// HostDirs are a host's directories for account.
func HostDirs(account string) Dirs {
	return Dirs{
		Team:  accountview.TeamDir,
		Own:   filepath.Join(accountview.OwnDir, account),
		Admin: filepath.Join(accountview.AdminDir, account),
	}
}

// FromView returns the dotfiles a host's view of an account lists, sorted
// by path, with their content read from d where it is there and matches
// its hash. As FromPolicy, an own file is in place of the team's.
func FromView(v *accountview.View, d Dirs) []File {
	var out []File
	add := func(vf accountview.ViewFile, k Kind, dir string) File {
		f := File{Path: vf.Path, Kind: k, Mode: vf.Mode, Hash: vf.Hash, State: vf.State, Error: vf.Error}
		f.Data, f.Unavailable = readContent(dir, vf.Path, vf.Hash)
		return f
	}
	for _, vf := range v.Admin {
		out = append(out, add(vf, Admin, d.Admin))
	}
	for _, vf := range v.Team {
		if !slices.ContainsFunc(v.Own, func(o accountview.ViewFile) bool { return o.Path == vf.Path }) {
			out = append(out, add(vf, Team, d.Team))
		}
	}
	for _, vf := range v.Own {
		f := add(vf, Own, d.Own)
		f.OverTeam = slices.ContainsFunc(v.Team, func(t accountview.ViewFile) bool { return t.Path == vf.Path })
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// readContent reads a file a host keeps, without following a link, and
// returns it only if it has the hash.
func readContent(dir, path, hash string) ([]byte, string) {
	name := filepath.Join(dir, filepath.FromSlash(path))
	f, err := localfile.OpenNoFollow(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "this machine does not have its content (" + name + ")"
	}
	if err != nil {
		return nil, fmt.Sprintf("this machine's copy cannot be read: %v", err)
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, "this machine's copy (" + name + ") is not a regular file"
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxTeamTotal+1))
	if err != nil {
		return nil, fmt.Sprintf("this machine's copy cannot be read: %v", err)
	}
	if signing.HashOf(data).String() != hash {
		return nil, "this machine's copy (" + name + ") does not match the policy's hash " + hash + ": it is replaced at the next reconcile"
	}
	return data, ""
}

// Status is how a home's file compares with the policy's.
type Status int

const (
	// Same: the home has the policy's version, bytes and mode.
	Same Status = iota
	// Changed: the home has another version.
	Changed
	// Absent: the home has no file there.
	Absent
	// NotFile: the home has a link or a directory there.
	NotFile
)

// Row is one managed file and the home's file at its path.
type Row struct {
	File
	Home   HomeFile
	Status Status

	// Recorded is the hash the session hook last wrote at the path, from
	// its record; "" when it never wrote it.
	Recorded string
}

// Compare compares the files of a home with the managed files. rec is the
// session hook's record on a host, or nil.
func Compare(h Home, files []File, rec map[string]string) ([]Row, error) {
	var out []Row
	for _, f := range files {
		hf, err := h.Read(f.Path, MaxTeamTotal)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		r := Row{File: f, Home: hf, Recorded: rec[f.Path]}
		switch {
		case hf.Kind == Missing:
			r.Status = Absent
		case hf.Kind != Regular:
			r.Status = NotFile
		case hf.Data != nil && hf.Hash() == f.Hash && hf.SameMode(f.Mode):
			r.Status = Same
		default:
			r.Status = Changed
		}
		out = append(out, r)
	}
	return out, nil
}

// Find returns the managed file at path, or false.
func Find(files []File, path string) (File, bool) {
	i := slices.IndexFunc(files, func(f File) bool { return f.Path == path })
	if i < 0 {
		return File{}, false
	}
	return files[i], true
}
