package core

import (
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// AccountView is the view the agent writes for one account.
type AccountView = accountview.View

// AdminDotfilesPlan is the signed files of one active admin account's home:
// C3, "Admin dotfiles on a host".
type AdminDotfilesPlan struct {
	UID, GID uint32
	Home     string

	// Files are the files the snapshot lists for the account, sorted by
	// path, each with its content from the payload when it has one.
	Files []AdminFile

	// Missing lists the paths whose content the payload lacks. "If one is
	// missing it writes none, and reports it."
	Missing []string
}

// AdminFile is one signed file of an admin account's home.
type AdminFile struct {
	Path    string
	Mode    int64
	Hash    signing.Hash
	Content []byte // nil when the payload has none
}

// DotfilesContent is the content of a normal account's dotfiles: the team
// baseline, and the own files of each normal account that has a view, by
// account name, each sorted by path.
type DotfilesContent struct {
	Team []outer.Dotfile
	Own  map[string][]outer.Dotfile
}

// The states of an admin file in a view.
const (
	// ViewInstalled: the home has the file as signed, or had it when the
	// agent last wrote it.
	ViewInstalled = "installed"

	// ViewMissing: the bundle has no content for this file or for another
	// of the account's files, so none of them was written (C3, "Verified
	// as a set").
	ViewMissing = "missing"

	// ViewFailed: the agent could not write the file, and says why.
	ViewFailed = "failed"
)

// resolveHomes fills p.AdminDotfiles and the dotfiles of each view, for a
// plan that serves.
//
//   - Each active admin account gets its signed files (C3, "Admin dotfiles
//     on a host") and a view that lists them. An entry with no files is a
//     plan with no files: the agent then removes the files it installed.
//   - Each normal account that may log in gets a view with the team
//     baseline, its own files and its personal repository: C3, "Dotfiles
//     of a normal account", "only for a normal account that may log in on
//     the host (R15). An admin account and a locked entry get none." The
//     session hook installs them.
//
// A view that resolveSecrets made already keeps its secrets.
func resolveHomes(p *Plan, in Input) {
	cp := in.Checkpoint
	if p.Views == nil {
		p.Views = map[string]AccountView{}
	}
	view := func(name string) AccountView {
		v := p.Views[name]
		v.Account = name
		v.PolicySerial = cp.Snapshot.PolicySerial
		return v
	}
	active := func(name string, admin bool) (bool, string) {
		g, ok := p.Grants[name]
		if !ok || !g.Login || g.Admin != admin {
			return false, ""
		}
		a, ok := p.Table.Account(name)
		if !ok || a.Locked || a.UID != g.UID {
			return false, ""
		}
		return true, a.Home
	}

	content := map[signing.Hash][]byte{}
	for _, f := range cp.Payload.AdminDotfiles {
		content[f.Hash] = f.Content
	}
	for _, a := range cp.Snapshot.AdminAccounts {
		ok, home := active(a.Name, true)
		if !ok {
			continue
		}
		uid := uint32(a.UID)
		plan := AdminDotfilesPlan{UID: uid, GID: uid, Home: home}
		v := view(a.Name)
		for _, f := range a.Dotfiles {
			h, err := signing.ParseHash(f.Hash)
			if err != nil {
				// The snapshot verifier refuses such a hash; it is
				// checked again here, and the file counts as missing.
				p.Reports = append(p.Reports, fmt.Sprintf("%s: the signed hash of %s is not a hash", a.Name, f.Path))
			}
			c, found := content[h]
			if err != nil || !found {
				plan.Missing = append(plan.Missing, f.Path)
				c = nil
			}
			plan.Files = append(plan.Files, AdminFile{Path: f.Path, Mode: f.Mode, Hash: h, Content: c})
			v.Admin = append(v.Admin, accountview.ViewFile{Path: f.Path, Mode: f.Mode, Hash: f.Hash})
		}
		slices.SortFunc(plan.Files, func(x, y AdminFile) int { return strings.Compare(x.Path, y.Path) })
		slices.SortFunc(v.Admin, func(x, y accountview.ViewFile) int { return strings.Compare(x.Path, y.Path) })
		if len(plan.Missing) > 0 {
			slices.Sort(plan.Missing)
			for i := range v.Admin {
				v.Admin[i].State = ViewMissing
			}
			for _, f := range plan.Files {
				if slices.Contains(plan.Missing, f.Path) {
					v.Notes = append(v.Notes, fmt.Sprintf("%s's files were not written: this bundle lacks the content of %s (signed hash %s). Nothing was written; an admin should run bunkhouse build again.", a.Name, f.Path, f.Hash))
				}
			}
		}
		if p.AdminDotfiles == nil {
			p.AdminDotfiles = map[string]AdminDotfilesPlan{}
		}
		p.AdminDotfiles[a.Name] = plan
		p.Views[a.Name] = v
	}

	team := viewFiles(cp.Payload.Dotfiles)
	own := map[string][]outer.Dotfile{}
	for _, a := range cp.Payload.OwnDotfiles {
		own[a.Username] = a.Files
	}
	for _, a := range cp.Payload.Accounts {
		ok, _ := active(a.Username, false)
		if !ok {
			continue
		}
		v := view(a.Username)
		v.Team = team
		v.Own = viewFiles(own[a.Username])
		if len(own[a.Username]) > 0 {
			if p.Dotfiles.Own == nil {
				p.Dotfiles.Own = map[string][]outer.Dotfile{}
			}
			p.Dotfiles.Own[a.Username] = own[a.Username]
		}
		p.Dotfiles.Team = cp.Payload.Dotfiles
		if a.Dotfiles != nil {
			v.Personal = &accountview.ViewRepo{Repo: a.Dotfiles.URL, Method: a.Dotfiles.Method}
		}
		p.Views[a.Username] = v
	}
}

// viewFiles lists dotfiles as a view does, with the hash of each content.
func viewFiles(files []outer.Dotfile) []accountview.ViewFile {
	var out []accountview.ViewFile
	for _, f := range files {
		out = append(out, accountview.ViewFile{Path: f.Path, Mode: f.Mode, Hash: signing.HashOf(f.Content).String()})
	}
	return out
}
