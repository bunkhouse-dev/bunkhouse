package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/nofollow"
	"bunkhouse.io/internal/signing"
)

// maxHomeFile is the largest file in the home that the hook reads to
// compare with a managed dotfile; a larger one counts as changed.
const maxHomeFile = 16 << 20

// maxContent is the largest content file the hook reads: all dotfiles of
// a bundle together are at most 8 MiB (C2).
const maxContent = 8 << 20

// Home is one run of the hook in an account's home, made as the account:
// C3, "Dotfiles of a normal account", by the rules of PLAN.md 1.2, which
// the contracts leave open. A managed file is written only where it is
// absent, where it still holds exactly the bytes the hook last wrote there,
// or where it holds exactly what /etc/skel put there; otherwise it is the
// account's own change, left alone and noticed once per new version.
type Home struct {
	// Name and Dir are the account and its home.
	Name, Dir string

	View *accountview.View

	// TeamDir and OwnDir are accountview.TeamDir and OwnDir, and SkelDir
	// is /etc/skel; tests give others.
	TeamDir, OwnDir, SkelDir string

	Now time.Time
}

// want is one managed path and the policy's version of it.
type want struct {
	file    accountview.ViewFile
	source  string
	content []byte
}

// hashOf is the hash of b as a payload writes a hash.
func hashOf(b []byte) string { return signing.HashOf(b).String() }

// Apply installs the dotfiles and makes the secret links, and returns the
// record it wrote. An error is about the record or the home as a whole;
// a problem with one path is in the record.
func (h *Home) Apply() (*accountview.HomeRecord, error) {
	home, err := nofollow.Open(h.Dir)
	if err != nil {
		return nil, err
	}
	defer home.Close()
	rec := readRecord(home)

	wants := h.wants()
	next := map[string]accountview.HomeFile{}
	for _, p := range slices.Sorted(maps.Keys(wants)) {
		next[p] = h.install(home, p, wants[p], rec)
	}
	for _, p := range slices.Sorted(maps.Keys(rec.Files)) {
		if _, ok := wants[p]; !ok {
			h.unmanage(home, p, rec.Files[p], rec)
		}
	}
	rec.Files = next
	h.links(home, rec)
	if len(rec.Files) == 0 {
		rec.Files = nil
	}
	return rec, writeRecord(home, rec)
}

// wants returns the managed paths: the team baseline, and the account's
// own files in place of the same paths (C3, "Own files after the team
// baseline"). A file whose content is missing or does not have the view's
// hash, which happens while the agent is replacing it, is left out of this
// run and of the removals.
func (h *Home) wants() map[string]want {
	out := map[string]want{}
	add := func(files []accountview.ViewFile, dir, source string) {
		for _, f := range files {
			b, err := readContent(dir, f.Path)
			if err != nil || hashOf(b) != f.Hash {
				out[f.Path] = want{file: f, source: source}
				continue
			}
			out[f.Path] = want{file: f, source: source, content: b}
		}
	}
	add(h.View.Team, h.TeamDir, accountview.SourceTeam)
	add(h.View.Own, path.Join(h.OwnDir, h.Name), accountview.SourceOwn)
	if dir := h.View.ContainerStorage; dir != "" {
		b := accountview.ContainerStorageContent(dir)
		f := accountview.ViewFile{Path: accountview.ContainerStorageConf, Mode: 0o644, Hash: hashOf(b)}
		out[f.Path] = want{file: f, source: accountview.SourceShared, content: b}
	}
	return out
}

// readContent reads a file of the agent's content, which only root writes.
func readContent(dir, rel string) ([]byte, error) {
	d, err := nofollow.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	sub, name := nofollow.Split(rel)
	in, err := d.Walk(sub, false, 0, nofollow.Owner{})
	if err != nil {
		return nil, err
	}
	defer in.Close()
	return in.Read(name, maxContent)
}

// current is what is at a managed path in the home.
type current struct {
	parent  *nofollow.Dir // nil when a directory on the way is missing
	absent  bool
	big     bool // larger than maxHomeFile: not read, and counts as changed
	content []byte
	problem string // a link, a directory or a mount point on the way or at the path
}

// look finds what is at p in the home.
func look(home *nofollow.Dir, p string) current {
	dir, name := nofollow.Split(p)
	parent, err := home.Walk(dir, false, 0, nofollow.Owner{})
	if errors.Is(err, fs.ErrNotExist) {
		return current{absent: true}
	}
	if err != nil {
		return current{problem: problem(err)}
	}
	b, err := parent.Read(name, maxHomeFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return current{parent: parent, absent: true}
	case errors.Is(err, nofollow.ErrTooLarge):
		return current{parent: parent, big: true}
	case err != nil:
		parent.Close()
		return current{problem: problem(err)}
	}
	return current{parent: parent, content: b}
}

// problem says in a few words why a path cannot be managed.
func problem(err error) string {
	for _, e := range []error{nofollow.ErrLink, nofollow.ErrNotDir, nofollow.ErrNotFile, nofollow.ErrMount} {
		if errors.Is(err, e) {
			return err.Error()
		}
	}
	return "it could not be read: " + err.Error()
}

// install brings one managed path in line, and returns its record.
func (h *Home) install(home *nofollow.Dir, p string, w want, rec *accountview.HomeRecord) accountview.HomeFile {
	old, had := rec.Files[p]
	out := accountview.HomeFile{Hash: old.Hash, Source: w.source, Notified: old.Notified}
	cur := look(home, p)
	if cur.parent != nil {
		defer cur.parent.Close()
	}
	if w.content == nil {
		// Not this time: the agent is changing it.
		out.Changed, out.Problem = old.Changed, old.Problem
		return out
	}
	if cur.problem != "" {
		out.Problem = cur.problem
		if old.Problem != cur.problem {
			rec.Pending = append(rec.Pending, fmt.Sprintf("bunkhouse: %s was not installed: %s", p, cur.problem))
		}
		return out
	}
	switch {
	case cur.absent:
	case cur.big:
		return h.changed(p, w, out, old, rec)
	case bytes.Equal(cur.content, w.content):
		out.Hash = w.file.Hash
		return out
	case had && hashOf(cur.content) == old.Hash:
		// What the hook last wrote: the policy's version moved on.
	case !had && h.fromSkel(p, cur.content):
		// What /etc/skel put there when the home was made is not the
		// account's change, but it is kept all the same.
		if err := h.backup(home, p, cur.content); err != nil {
			out.Problem = "the copy from /etc/skel could not be backed up: " + err.Error()
			return out
		}
	default:
		return h.changed(p, w, out, old, rec)
	}
	parent := cur.parent
	if parent == nil {
		dir, _ := nofollow.Split(p)
		var err error
		if parent, err = home.Walk(dir, false, 0o700, nofollow.Owner{}); err != nil {
			out.Problem = problem(err)
			return out
		}
		defer parent.Close()
	}
	_, name := nofollow.Split(p)
	if err := parent.Write(name, w.content, fs.FileMode(w.file.Mode), nofollow.Owner{}); err != nil {
		out.Problem = problem(err)
		return out
	}
	return accountview.HomeFile{Hash: w.file.Hash, Source: w.source}
}

// changed records a managed file that the account changed, and notices
// each new version of the policy's once: "an interactive login shell prints
// one line when the policy's version moved on under an edited file".
func (h *Home) changed(p string, w want, out, old accountview.HomeFile, rec *accountview.HomeRecord) accountview.HomeFile {
	out.Changed = true
	if old.Notified != w.file.Hash {
		out.Notified = w.file.Hash
		whose := "the team's version"
		if w.source == accountview.SourceOwn {
			whose = "your version in the policy"
		}
		rec.Pending = append(rec.Pending, fmt.Sprintf("bunkhouse: %s differs from %s (bunkhouse dotfiles diff %s)", p, whose, p))
	}
	return out
}

// unmanage handles a path the policy no longer lists: removed if the
// account never changed it, else left as the account's own file.
func (h *Home) unmanage(home *nofollow.Dir, p string, old accountview.HomeFile, rec *accountview.HomeRecord) {
	cur := look(home, p)
	if cur.parent != nil {
		defer cur.parent.Close()
	}
	if cur.absent || cur.problem != "" || cur.big {
		return
	}
	if hashOf(cur.content) != old.Hash {
		rec.Pending = append(rec.Pending, fmt.Sprintf("bunkhouse: %s is no longer managed; your changed copy stays", p))
		return
	}
	_, name := nofollow.Split(p)
	cur.parent.Remove(name)
}

// fromSkel reports whether content is what SkelDir has at p.
func (h *Home) fromSkel(p string, content []byte) bool {
	if h.SkelDir == "" {
		return false
	}
	b, err := readContent(h.SkelDir, p)
	return err == nil && bytes.Equal(b, content)
}

// backup keeps a copy of a file the hook replaces that it did not write,
// in StateDir/backup/<time>/<path>, readable by the account only.
func (h *Home) backup(home *nofollow.Dir, p string, content []byte) error {
	rel := path.Join(accountview.StateDir, accountview.BackupDir, h.Now.UTC().Format("20060102T150405Z"), p)
	dir, name := nofollow.Split(rel)
	d, err := home.Walk(dir, false, 0o700, nofollow.Owner{})
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Write(name, content, 0o600, nofollow.Owner{})
}

// links makes and removes the secret links: C3, home_link, by reading 7 of
// PLAN.md. A link is made to the secret's file when the path is free or is
// already that link; something else there is left and noticed; two
// secrets with one link get neither. A link the hook made is removed when
// it no longer applies, if it is still the link the hook made.
func (h *Home) links(home *nofollow.Dir, rec *accountview.HomeRecord) {
	count := map[string]int{}
	target := map[string]string{}
	for _, s := range h.View.Secrets {
		if s.HomeLink == "" || !s.Readable {
			continue
		}
		count[s.HomeLink]++
		target[s.HomeLink] = s.Path
	}
	next := map[string]string{}
	for _, p := range slices.Sorted(maps.Keys(target)) {
		if count[p] > 1 {
			notice(rec, fmt.Sprintf("bunkhouse: two secrets name %s as their link, so neither is linked there", p))
			continue
		}
		if ok := h.link(home, p, target[p], rec); ok {
			next[p] = target[p]
		}
	}
	for _, p := range slices.Sorted(maps.Keys(rec.Links)) {
		if _, keep := next[p]; keep {
			continue
		}
		RemoveLink(home, p, rec.Links[p])
	}
	rec.Links = next
	if len(rec.Links) == 0 {
		rec.Links = nil
	}
}

// link makes one secret link, and reports whether it is in place.
func (h *Home) link(home *nofollow.Dir, p, to string, rec *accountview.HomeRecord) bool {
	dir, name := nofollow.Split(p)
	parent, err := home.Walk(dir, false, 0o700, nofollow.Owner{})
	if err != nil {
		notice(rec, fmt.Sprintf("bunkhouse: the link %s to %s was not made: %s", p, to, problem(err)))
		return false
	}
	defer parent.Close()
	if got, err := parent.Readlink(name); err == nil && got == to {
		return true
	}
	if _, err := parent.Lstat(name); err == nil {
		notice(rec, fmt.Sprintf("bunkhouse: %s is already there, so it was not made a link to %s", p, to))
		return false
	}
	if err := parent.Symlink(to, name); err != nil {
		notice(rec, fmt.Sprintf("bunkhouse: the link %s to %s was not made: %v", p, to, err))
		return false
	}
	return true
}

// RemoveLinks removes every secret link the hook made in the home dir that
// is still the link it made, and clears them from the record: C3, R6, "When
// a host that served normal accounts becomes admin-only ... secret links
// are removed". The agent runs it as the account after the teardown. A home
// that is not there, or has no record, has no links to remove.
func RemoveLinks(dir string) error {
	home, err := nofollow.Open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer home.Close()
	rec := readRecord(home)
	if len(rec.Links) == 0 {
		return nil
	}
	for _, p := range slices.Sorted(maps.Keys(rec.Links)) {
		RemoveLink(home, p, rec.Links[p])
	}
	rec.Links = nil
	return writeRecord(home, rec)
}

// RemoveLink removes the link p in the home if it is a link to target.
func RemoveLink(home *nofollow.Dir, p, target string) {
	dir, name := nofollow.Split(p)
	parent, err := home.Walk(dir, false, 0, nofollow.Owner{})
	if err != nil {
		return
	}
	defer parent.Close()
	if got, err := parent.Readlink(name); err == nil && got == target {
		parent.Remove(name)
	}
}

// notice adds a notice for the next interactive login, unless it was shown
// already.
func notice(rec *accountview.HomeRecord, line string) {
	id := noteID(line)
	if slices.Contains(rec.Seen, id) || slices.Contains(rec.Pending, line) {
		return
	}
	rec.Pending = append(rec.Pending, line)
}

// noteID is what Seen holds for a notice: a short hash of its text.
func noteID(line string) string {
	sum := sha256.Sum256([]byte(line))
	return hex.EncodeToString(sum[:8])
}

// maxSeen is how many shown notices the record remembers.
const maxSeen = 200

// readRecord reads the record from the home; a missing or broken one is
// empty, and then every managed file that differs counts as changed.
func readRecord(home *nofollow.Dir) *accountview.HomeRecord {
	empty := &accountview.HomeRecord{Format: accountview.HomeFormat}
	d, err := home.Walk(accountview.StateDir, false, 0, nofollow.Owner{})
	if err != nil {
		return empty
	}
	defer d.Close()
	b, err := d.Read(accountview.HomeRecordName, 4<<20)
	if err != nil {
		return empty
	}
	rec, err := accountview.ParseHome(b)
	if err != nil {
		return empty
	}
	return rec
}

// writeRecord writes the record into the home, readable by the account
// only.
func writeRecord(home *nofollow.Dir, rec *accountview.HomeRecord) error {
	if len(rec.Seen) > maxSeen {
		rec.Seen = rec.Seen[len(rec.Seen)-maxSeen:]
	}
	b, err := accountview.MarshalHome(*rec)
	if err != nil {
		return err
	}
	if old := readRecord(home); old != nil {
		if ob, err := accountview.MarshalHome(*old); err == nil && bytes.Equal(ob, b) {
			return nil
		}
	}
	d, err := home.Walk(accountview.StateDir, false, 0o700, nofollow.Owner{})
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Write(accountview.HomeRecordName, b, 0o600, nofollow.Owner{})
}
