package apply

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/signing"
)

// maxKept is the largest file in an admin account's home that the agent
// keeps a copy of. A larger one is not replaced or removed, and that is
// reported: an edit is never lost.
const maxKept = 16 << 20

// keptIndex lists, in each account's directory of ReplacedDir, the copies
// the agent kept there, so that the account's view can name them.
const keptIndex = "index.json"

// kept is one entry of keptIndex.
type kept struct {
	Path   string `json:"path"`
	Serial int64  `json:"serial"`
}

// withdrawAdminDotfiles removes, from the home of each active admin
// account, the files the agent installed that the account's entry no
// longer lists: C3, "Files the agent installed earlier and that the entry
// no longer lists are removed." Each one stops saying "in place", is
// removed, after a copy is kept of an edit (C3, "Replaced edits are
// kept"), and is cleared.
//
// The home of an account that is not active is left as it is, with its
// record: while the account is not active the agent does not work in its
// home, and when it is active again the files whose entry is the same are
// not written again ("Only changed entries are written").
//
// It also removes the views and dotfile content of accounts the plan
// serves no view for, so that nothing is left readable for an account that
// is no longer served.
func (r *run) withdrawAdminDotfiles() {
	st := r.Store.State()
	for _, name := range slices.Sorted(maps.Keys(st.InPlace.AdminDotfiles)) {
		plan, active := r.plan.AdminDotfiles[name]
		if !active {
			continue
		}
		listed := map[string]bool{}
		for _, f := range plan.Files {
			listed[f.Path] = true
		}
		recs := st.InPlace.AdminDotfiles[name]
		for _, p := range slices.Sorted(maps.Keys(recs)) {
			if listed[p] {
				continue
			}
			r.removeAdminFile(name, plan, p, recs[p])
		}
	}
	r.removeViews()
}

// removeAdminFile removes one file the agent installed in an admin home.
func (r *run) removeAdminFile(name string, plan core.AdminDotfilesPlan, p string, rec state.InstalledFile) {
	what := name + "'s " + p
	if rec.Status != state.Withdrawing {
		rec.Status = state.Withdrawing
		if err := r.setAdminRecord(name, p, &rec); err != nil {
			r.fail("record the withdrawal of "+what, err)
			return
		}
	}
	if err := r.keepEdit(name, plan.Home, p, rec.Hash, ""); err != nil {
		r.adminNote(name, p, err)
		return
	}
	if err := r.Sys.RemoveUnder(plan.Home, p); err != nil {
		r.fail("remove "+what, err)
		r.adminNote(name, p, err)
		return
	}
	if err := r.setAdminRecord(name, p, nil); err != nil {
		r.fail("clear the record of "+what, err)
	}
}

// installAdminDotfiles writes each active admin account's signed files
// whose entry changed, for accounts that blocked does not hold back: C3,
// "Admin dotfiles on a host". Before any file of an account is written
// the payload must hold the content of every one of them ("Verified as a
// set"); resolution has listed those it lacks in Missing, and then none is
// written. A file whose entry the agent has installed with the same mode
// and hash is left as it is, with any change the account made to it ("Only
// changed entries are written"). Each write is entered in the record, made,
// and marked done. A failure is reported and retried at the next
// reconcile: dotfiles never decide access.
func (r *run) installAdminDotfiles(blocked map[string]bool) {
	if r.disk == nil {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(r.plan.AdminDotfiles)) {
		plan := r.plan.AdminDotfiles[name]
		a, ok := r.disk.Account(name)
		st := r.Store.State()
		if blocked[name] || !ok || a.Locked || a.UID != plan.UID || len(plan.Missing) > 0 {
			continue
		}
		if _, home := st.InPlace.Homes[name]; !home {
			continue
		}
		for _, f := range plan.Files {
			rec, had := st.InPlace.AdminDotfiles[name][f.Path]
			if had && rec.Status == state.Done && rec.Hash == f.Hash.String() && rec.Mode == f.Mode {
				continue
			}
			r.installAdminFile(name, plan, f, rec, had)
		}
	}
}

// installAdminFile writes one signed file into an admin home.
func (r *run) installAdminFile(name string, plan core.AdminDotfilesPlan, f core.AdminFile, rec state.InstalledFile, had bool) {
	what := name + "'s " + f.Path
	if signing.HashOf(f.Content) != f.Hash {
		// Step 5 of C2 rejects a bundle whose content has another hash;
		// it is checked again before the bytes reach a home.
		r.fail("install "+what, errors.New("its content does not have the signed hash"))
		return
	}
	last := ""
	if had {
		last = rec.Hash
	}
	if err := r.keepEdit(name, plan.Home, f.Path, last, f.Hash.String()); err != nil {
		r.adminNote(name, f.Path, err)
		return
	}
	entered := state.InstalledFile{Hash: f.Hash.String(), Mode: f.Mode, Status: state.Entered}
	if err := r.setAdminRecord(name, f.Path, &entered); err != nil {
		r.fail("enter "+what, err)
		return
	}
	if err := r.Sys.WriteUnder(plan.Home, f.Path, f.Content, fs.FileMode(f.Mode), plan.UID, plan.GID); err != nil {
		r.fail("install "+what, err)
		r.adminNote(name, f.Path, err)
		return
	}
	done := entered
	done.Status = state.Done
	if err := r.setAdminRecord(name, f.Path, &done); err != nil {
		r.fail("mark "+what+" done", err)
	}
}

// setAdminRecord sets the record of one admin file, or clears it when rec
// is nil.
func (r *run) setAdminRecord(name, p string, rec *state.InstalledFile) error {
	return r.update(func(st *state.State) {
		if rec == nil {
			delete(st.InPlace.AdminDotfiles[name], p)
			if len(st.InPlace.AdminDotfiles[name]) == 0 {
				delete(st.InPlace.AdminDotfiles, name)
			}
			return
		}
		if st.InPlace.AdminDotfiles == nil {
			st.InPlace.AdminDotfiles = map[string]map[string]state.InstalledFile{}
		}
		if st.InPlace.AdminDotfiles[name] == nil {
			st.InPlace.AdminDotfiles[name] = map[string]state.InstalledFile{}
		}
		st.InPlace.AdminDotfiles[name][p] = *rec
	})
}

// keepEdit keeps a copy of the file p in an admin home before the agent
// replaces or removes it, when its content differs from what the agent
// last wrote there (last, "" when it never wrote it) and from what it is
// about to write (next, "" for a removal): C3, "Replaced edits are kept".
// The copy is ReplacedDir/<account>/<serial>/<p>, owned by root with mode
// 0600 in directories with mode 0700; one already kept at that place is not
// replaced. It returns an error, and nothing may be replaced, when the file
// cannot be read or kept, or is not a regular file.
func (r *run) keepEdit(name, home, p, last, next string) error {
	b, err := r.Sys.ReadUnder(home, p, maxKept)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("left as it is, because the agent could not read it to keep a copy: %w", err)
	}
	h := signing.HashOf(b).String()
	if h == last || h == next {
		return nil
	}
	serial := r.plan.Views[name].PolicySerial
	rel := path.Join(name, strconv.FormatInt(serial, 10), p)
	if _, err := r.Sys.ReadUnder(accountview.ReplacedDir, rel, maxKept); errors.Is(err, fs.ErrNotExist) {
		if err := r.Sys.WriteUnder(accountview.ReplacedDir, rel, b, 0o600, 0, 0); err != nil {
			r.fail("keep a copy of "+name+"'s "+p, err)
			return fmt.Errorf("left as it is, because the agent could not keep a copy of the edit: %w", err)
		}
	} else if err != nil {
		r.fail("look for a kept copy of "+name+"'s "+p, err)
		return fmt.Errorf("left as it is: %w", err)
	}
	r.Log.Info("kept an edit before replacing it", "account", name, "path", p, "copy", path.Join(accountview.ReplacedDir, rel))
	return r.addKept(name, kept{Path: p, Serial: serial})
}

// addKept adds a kept copy to the account's index.
func (r *run) addKept(name string, k kept) error {
	list := r.keptCopies(name)
	if slices.Contains(list, k) {
		return nil
	}
	list = append(list, k)
	b, err := json.Marshal(list)
	if err == nil {
		err = r.Sys.WriteUnder(accountview.ReplacedDir, path.Join(name, keptIndex), append(b, '\n'), 0o600, 0, 0)
	}
	if err != nil {
		r.fail("list the copy kept of "+name+"'s "+k.Path, err)
	}
	return nil
}

// keptCopies returns the copies kept for an account that are still there:
// root removes them when it likes.
func (r *run) keptCopies(name string) []kept {
	b, err := r.Sys.ReadUnder(accountview.ReplacedDir, path.Join(name, keptIndex), 1<<20)
	if err != nil {
		return nil
	}
	var list []kept
	if json.Unmarshal(b, &list) != nil {
		return nil
	}
	return slices.DeleteFunc(list, func(k kept) bool {
		_, err := r.Sys.ReadUnder(accountview.ReplacedDir, path.Join(name, strconv.FormatInt(k.Serial, 10), k.Path), maxKept)
		return err != nil
	})
}

// adminNote marks an admin file failed in the account's view, with why.
func (r *run) adminNote(name, p string, err error) {
	r.Log.Warn("an admin dotfile was not written", "account", name, "path", p, "error", err)
	r.held = append(r.held, state.Refusal{What: name + "'s " + p, Why: "not written: " + err.Error()})
	// The views are the plan's, which secrets mark too: each entry is
	// replaced, and its slices copied before they change, so that what
	// resolution made is never changed under another reader.
	v, ok := r.plan.Views[name]
	if !ok {
		return
	}
	v.Admin, v.Notes = slices.Clone(v.Admin), slices.Clone(v.Notes)
	for i := range v.Admin {
		if v.Admin[i].Path == p {
			v.Admin[i].State = core.ViewFailed
			v.Admin[i].Error = err.Error()
		}
	}
	v.Notes = append(v.Notes, fmt.Sprintf("bunkhouse: your signed %s was not written: %v", p, err))
	r.plan.Views[name] = v
}

// manifest is what the agent last wrote of the dotfiles' content, by
// directory (contentDir.key) and then by path in it.
type manifest map[string]map[string]manifestFile

type manifestFile struct {
	Hash string `json:"hash"`
	Mode int64  `json:"mode"`
}

// contentDir is one directory of dotfile content: base/sub, where base is
// one of the agent's own directories.
type contentDir struct {
	base, sub string
	gid       uint32 // 0 for the team baseline, which everyone reads
	files     map[string]manifestFile
	data      map[string][]byte
}

func (c contentDir) key() string { return path.Join(c.base, c.sub) }

// rel is where the file p of c is below c.base.
func (c contentDir) rel(p string) string {
	if c.sub == "" {
		return p
	}
	return path.Join(c.sub, p)
}

// mode is the mode the file of mode m is written with: the team baseline
// as signed, readable by all; an account's files readable by its own
// group only.
func (c contentDir) mode(m int64) fs.FileMode {
	if c.gid == 0 {
		return fs.FileMode(m)
	}
	return fs.FileMode(m) & 0o750
}

// wantContent returns the content the plan's views need: the team baseline
// when any normal account has a view, each normal account's own files, and
// the verified signed files of each active admin account, for `bunkhouse
// dotfiles` to compare with and restore from.
func (r *run) wantContent() []contentDir {
	var out []contentDir
	normal := false
	for _, name := range slices.Sorted(maps.Keys(r.plan.Views)) {
		g := r.plan.Grants[name]
		c := contentDir{sub: name, gid: g.UID, files: map[string]manifestFile{}, data: map[string][]byte{}}
		if g.Admin {
			plan, ok := r.plan.AdminDotfiles[name]
			if !ok || len(plan.Missing) > 0 || len(plan.Files) == 0 {
				continue
			}
			c.base = accountview.AdminDir
			for _, f := range plan.Files {
				c.files[f.Path] = manifestFile{Hash: f.Hash.String(), Mode: f.Mode}
				c.data[f.Path] = f.Content
			}
			out = append(out, c)
			continue
		}
		normal = true
		own := r.plan.Dotfiles.Own[name]
		if len(own) == 0 {
			continue
		}
		c.base = accountview.OwnDir
		for _, f := range own {
			c.files[f.Path] = manifestFile{Hash: signing.HashOf(f.Content).String(), Mode: f.Mode}
			c.data[f.Path] = f.Content
		}
		out = append(out, c)
	}
	if normal && len(r.plan.Dotfiles.Team) > 0 {
		c := contentDir{base: accountview.TeamDir, files: map[string]manifestFile{}, data: map[string][]byte{}}
		for _, f := range r.plan.Dotfiles.Team {
			c.files[f.Path] = manifestFile{Hash: signing.HashOf(f.Content).String(), Mode: f.Mode}
			c.data[f.Path] = f.Content
		}
		out = append(out, c)
	}
	return out
}

// readManifest reads the manifest; one that is missing or unreadable is
// empty, and then every file is written again.
func (r *run) readManifest() manifest {
	m := manifest{}
	b, err := r.Sys.ReadUnder(accountview.DotfilesDir, path.Base(accountview.Manifest), 16<<20)
	if err == nil {
		if json.Unmarshal(b, &m) != nil {
			m = manifest{}
		}
	}
	return m
}

func (r *run) writeManifest(m manifest) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return r.Sys.WriteUnder(accountview.DotfilesDir, path.Base(accountview.Manifest), append(b, '\n'), 0o600, 0, 0)
}

// removeContent removes the dotfile content that no view needs any more,
// and then lists what is left in the manifest.
func (r *run) removeContent() {
	m := r.readManifest()
	want := map[string]contentDir{}
	if r.plan.Mode == core.Serve {
		for _, c := range r.wantContent() {
			want[c.key()] = c
		}
	}
	changed := false
	for _, key := range slices.Sorted(maps.Keys(m)) {
		base, sub := key, ""
		if key != accountview.TeamDir {
			base, sub = path.Dir(key), path.Base(key)
		}
		c := contentDir{base: base, sub: sub}
		for _, p := range slices.Sorted(maps.Keys(m[key])) {
			if _, keep := want[key].files[p]; keep {
				continue
			}
			if err := r.Sys.RemoveUnder(c.base, c.rel(p)); err != nil {
				r.fail("remove the dotfile content "+path.Join(key, p), err)
				continue
			}
			delete(m[key], p)
			changed = true
		}
		if len(m[key]) == 0 {
			delete(m, key)
			changed = true
		}
	}
	if changed {
		if err := r.writeManifest(m); err != nil {
			r.fail("write the dotfiles manifest", err)
		}
	}
}

// writeContent writes the dotfile content the views need where it is
// missing or changed. The manifest lists each file before it is written,
// so that a file written before a crash is still removed when it leaves
// the list.
func (r *run) writeContent() {
	m := r.readManifest()
	var todo []contentDir
	for _, c := range r.wantContent() {
		var diff contentDir = c
		diff.files = map[string]manifestFile{}
		for p, f := range c.files {
			if had, ok := m[c.key()][p]; !ok || had != f {
				diff.files[p] = f
			}
		}
		if len(diff.files) > 0 {
			todo = append(todo, diff)
		}
	}
	if len(todo) == 0 {
		return
	}
	entered := manifest{}
	for k, v := range m {
		entered[k] = maps.Clone(v)
	}
	for _, c := range todo {
		if entered[c.key()] == nil {
			entered[c.key()] = map[string]manifestFile{}
		}
		for p := range c.files {
			// Not yet written: listed with no hash, so that it is written
			// again if a crash leaves it half done.
			entered[c.key()][p] = manifestFile{}
		}
	}
	if err := r.writeManifest(entered); err != nil {
		r.fail("write the dotfiles manifest", err)
		return
	}
	for _, c := range todo {
		for _, p := range slices.Sorted(maps.Keys(c.files)) {
			f := c.files[p]
			if err := r.Sys.WriteUnder(c.base, c.rel(p), c.data[p], c.mode(f.Mode), 0, c.gid); err != nil {
				r.fail("write the dotfile content "+path.Join(c.key(), p), err)
				continue
			}
			entered[c.key()][p] = f
		}
	}
	if err := r.writeManifest(entered); err != nil {
		r.fail("write the dotfiles manifest", err)
	}
}

// removeViews removes the view files of accounts that the plan serves no
// view for, and the dotfile content no view needs. C3: nothing of an
// account's own files or secrets stays readable once the host no longer
// serves it a view.
func (r *run) removeViews() {
	names, err := r.Sys.ListDir(accountview.Dir)
	if err != nil {
		r.fail("list "+accountview.Dir, err)
	}
	for _, f := range names {
		name := strings.TrimSuffix(strings.TrimSuffix(f, ".json"), ".env")
		if name == f || strings.HasPrefix(f, ".") {
			continue
		}
		if _, ok := r.plan.Views[name]; ok && r.plan.Mode == core.Serve {
			continue
		}
		if err := r.Sys.RemoveFile(accountview.Dir, f); err != nil {
			r.fail("remove the view "+f, err)
		}
	}
	r.removeContent()
}

// writeViews writes the content of the dotfiles the views list, and then
// the plan's account views where they changed: for each normal account that
// may log in and each active admin account, <name>.json and <name>.env in
// accountview.Dir, owned by root, readable by the account's own group. The
// .env file has one line VAR=<path> for each secret the account reads that
// has an env_var. The views of other accounts were removed with the
// withdrawals.
//
// A view is written only for an account that the table on disk serves,
// unlocked, under the UID of the plan.
func (r *run) writeViews() {
	if r.disk == nil {
		return
	}
	r.writeContent()
	st := r.Store.State()
	for _, name := range slices.Sorted(maps.Keys(r.plan.Views)) {
		v := r.plan.Views[name]
		g := r.plan.Grants[name]
		if a, ok := r.disk.Account(name); !ok || a.Locked || a.UID != g.UID {
			continue
		}
		if g.Admin {
			v.Admin, v.Replaced, v.Notes = slices.Clone(v.Admin), slices.Clone(v.Replaced), slices.Clone(v.Notes)
			r.adminView(&v, st.InPlace.AdminDotfiles[name])
			r.plan.Views[name] = v
		}
		view, err := accountview.Marshal(v)
		if err != nil {
			r.fail("the view of "+name, err)
			continue
		}
		env := envOf(v)
		old, errV := r.Sys.ReadFile(path.Join(accountview.Dir, name+".json"))
		oldEnv, errE := r.Sys.ReadFile(path.Join(accountview.Dir, name+".env"))
		if errV == nil && errE == nil && bytes.Equal(old, view) && bytes.Equal(oldEnv, env) {
			continue
		}
		if err := r.Sys.WriteView(name, view, env, g.UID); err != nil {
			r.fail("write the view of "+name, err)
		}
	}
}

// adminView fills in an admin account's view what the agent did: the
// state of each signed file, and the copies it kept of the account's edits,
// each with a notice for the account's next login.
func (r *run) adminView(v *accountview.View, recs map[string]state.InstalledFile) {
	for i, f := range v.Admin {
		if f.State != "" {
			continue
		}
		if rec, ok := recs[f.Path]; ok && rec.Status == state.Done && rec.Hash == f.Hash && rec.Mode == f.Mode {
			v.Admin[i].State = core.ViewInstalled
		}
	}
	for _, k := range r.keptCopies(v.Account) {
		where := path.Join(accountview.ReplacedDir, v.Account, strconv.FormatInt(k.Serial, 10), k.Path)
		v.Replaced = append(v.Replaced, accountview.ViewReplaced{Path: k.Path, Kept: where})
		v.Notes = append(v.Notes, fmt.Sprintf("bunkhouse: your edited %s was replaced by the signed version; your copy is kept at %s (readable with sudo)", k.Path, where))
	}
}

// envOf returns the .env file of a view: VAR=<path> for each secret the
// account reads that names a variable, in the order of the view.
func envOf(v accountview.View) []byte {
	var b bytes.Buffer
	for _, s := range v.Secrets {
		if s.Readable && s.EnvVar != "" {
			fmt.Fprintf(&b, "%s=%s\n", s.EnvVar, s.Path)
		}
	}
	return b.Bytes()
}
