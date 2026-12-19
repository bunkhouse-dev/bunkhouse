package fakesystem

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/system"
)

// Meta is the owner and mode of a file the fake wrote.
type Meta struct {
	UID, GID uint32
	Mode     fs.FileMode
}

// Proc is a process of the fake host: what GIDHolders returns, and the
// GIDs of its credentials, all of them together.
type Proc struct {
	system.Proc
	GIDs []uint32
}

// write records a file with its owner and mode.
func (f *Fake) write(p string, content []byte, m Meta) {
	if f.Meta == nil {
		f.Meta = map[string]Meta{}
	}
	f.Files[p] = slices.Clone(content)
	f.Meta[p] = m
}

// unwrite removes a file and its record.
func (f *Fake) unwrite(p string) {
	delete(f.Files, p)
	delete(f.Meta, p)
}

// plain refuses a name that is not one plain file name.
func plain(name string) error {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") || strings.HasPrefix(name, ".") {
		return fmt.Errorf("fakesystem: not a plain file name: %q", name)
	}
	return nil
}

// WriteSecret writes the file, root:gid 0440 or root:root 0400.
func (f *Fake) WriteSecret(name string, content []byte, gid uint32) error {
	if err := plain(name); err != nil {
		return err
	}
	m := Meta{GID: gid, Mode: 0o440}
	if gid == 0 {
		m.Mode = 0o400
	}
	return f.change("secret "+name, func() { f.write(path.Join(system.SecretsDir, name), content, m) })
}

// RemoveSecret removes the file, a change only when it is there.
func (f *Fake) RemoveSecret(name string) error {
	if err := plain(name); err != nil {
		return err
	}
	p := path.Join(system.SecretsDir, name)
	if _, ok := f.Files[p]; !ok {
		return nil
	}
	return f.change("unsecret "+name, func() { f.unwrite(p) })
}

// ListSecrets lists the files in system.SecretsDir.
func (f *Fake) ListSecrets() ([]string, error) { return f.ListDir(system.SecretsDir) }

// GIDHolders returns the processes with gid among their GIDs, by PID.
func (f *Fake) GIDHolders(gid uint32) ([]system.Proc, error) {
	var out []system.Proc
	for _, p := range f.Procs {
		if slices.Contains(p.GIDs, gid) {
			out = append(out, p.Proc)
		}
	}
	slices.SortFunc(out, func(a, b system.Proc) int { return a.PID - b.PID })
	return out, nil
}

// Kill ends the process with p's PID and start, a change only when there
// is one.
func (f *Fake) Kill(p system.Proc) error {
	i := slices.IndexFunc(f.Procs, func(q Proc) bool { return q.PID == p.PID && q.Start == p.Start })
	if i < 0 {
		return nil
	}
	return f.change("kill "+strconv.Itoa(p.PID), func() { f.Procs = slices.Delete(f.Procs, i, i+1) })
}

// under returns the host path of rel below dir, refusing a rel that is not
// clean and relative and a path through any of Links.
func (f *Fake) under(dir, rel string) (string, error) {
	if !path.IsAbs(dir) || rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", fmt.Errorf("fakesystem: %q is not a path below %q", rel, dir)
	}
	p := path.Join(dir, rel)
	for q := p; q != "/" && q != "."; q = path.Dir(q) {
		if f.Links[q] {
			return "", fmt.Errorf("fakesystem: %s is a symbolic link", q)
		}
	}
	return p, nil
}

// WriteUnder writes the file with its owner and mode.
func (f *Fake) WriteUnder(dir, rel string, content []byte, mode fs.FileMode, uid, gid uint32) error {
	p, err := f.under(dir, rel)
	if err != nil {
		return err
	}
	return f.change("write "+p, func() { f.write(p, content, Meta{UID: uid, GID: gid, Mode: mode}) })
}

// RemoveUnder removes the file, a change only when it is there.
func (f *Fake) RemoveUnder(dir, rel string) error {
	p, err := f.under(dir, rel)
	if err != nil {
		return err
	}
	if _, ok := f.Files[p]; !ok {
		return nil
	}
	return f.change("unwrite "+p, func() { f.unwrite(p) })
}

// ReadUnder returns the file, up to max bytes.
func (f *Fake) ReadUnder(dir, rel string, max int64) ([]byte, error) {
	p, err := f.under(dir, rel)
	if err != nil {
		return nil, err
	}
	b, err := f.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("fakesystem: %s is larger than %d bytes", p, max)
	}
	return b, nil
}

// WriteView writes both files, root:gid 0440.
func (f *Fake) WriteView(name string, view, env []byte, gid uint32) error {
	if err := plain(name); err != nil {
		return err
	}
	return f.change("view "+name, func() {
		f.write(path.Join(accountview.Dir, name+".json"), view, Meta{GID: gid, Mode: 0o440})
		f.write(path.Join(accountview.Dir, name+".env"), env, Meta{GID: gid, Mode: 0o440})
	})
}

// RemoveLinks records "unlink <home>". The fake keeps no links in homes.
func (f *Fake) RemoveLinks(home string, uid, gid uint32) error {
	return f.change("unlink "+home, func() {})
}
