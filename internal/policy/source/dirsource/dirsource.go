// Package dirsource reads a state of the policy directory from a plain
// directory on disk. It is the backend for a checkout and for a directory a
// team keeps by hand.
//
// Every path is resolved through an os.Root, so no path it reads can leave
// the directory it was opened on, even if the directory changes while it is
// read. Listings come from the directory itself and never follow a symlink.
//
// Windows has no executable bit. There a file is executable when Git's
// index says so, for a directory in a Git working copy, and a file that Git
// does not track is listed with ModeUnknown.
package dirsource

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/source"
)

// Dir is a policy directory on disk. Close it when done.
type Dir struct {
	root *os.Root

	// index is the executable bit of each file Git tracks, by slash path
	// from the root, where the system has no executable bit; nil where it
	// has one, or outside Git.
	index map[string]bool
}

var _ source.Source = (*Dir)(nil)

// Open opens the directory at path as a policy root.
func Open(path string) (*Dir, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &Dir{root: root, index: indexModes(path)}, nil
}

// Close releases the directory.
func (d *Dir) Close() error { return d.root.Close() }

// ReadDir lists a directory under the root. The kind of each entry is what
// the directory says it is, without following a symlink.
func (d *Dir) ReadDir(dir string) ([]source.Entry, error) {
	f, err := d.root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s: not a directory", dir)
	}
	list, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	entries := make([]source.Entry, 0, len(list))
	for _, e := range list {
		entry := source.Entry{Name: e.Name(), Kind: kindOf(e.Type())}
		if entry.Kind == source.File {
			// The mode bits come from the root, never from a path that
			// could be resolved anew outside it.
			info, err := d.root.Lstat(join(dir, e.Name()))
			if err != nil {
				return nil, err
			}
			entry.Kind = kindOf(info.Mode().Type())
			entry.Executable, entry.ModeUnknown = d.executable(join(dir, e.Name()), info)
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b source.Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

// ReadFile reads a regular file under the root, at most max bytes of it.
//
// Anything else is refused before it is opened, and the file is opened
// without blocking: opening a named pipe for reading otherwise waits for a
// writer, and the check of its kind would never come. The kind is checked
// again on what was opened, in case the entry changed in between.
func (d *Dir) ReadFile(name string, max int64) ([]byte, error) {
	if info, err := d.root.Lstat(name); err != nil {
		return nil, err
	} else if info.Mode().Type()&(fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice|fs.ModeCharDevice|fs.ModeIrregular) != 0 {
		return nil, fmt.Errorf("%s: %w", name, source.ErrNotRegular)
	}
	f, err := d.root.OpenFile(name, os.O_RDONLY|nonblock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", name, source.ErrNotRegular)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: %w (%d bytes)", name, source.ErrTooLarge, max)
	}
	return data, nil
}

// kindOf maps a file type to the kind of entry.
func kindOf(t fs.FileMode) source.Kind {
	switch {
	case t.IsRegular():
		return source.File
	case t.IsDir():
		return source.Dir
	case t&fs.ModeSymlink != 0:
		return source.Symlink
	}
	return source.Other
}

// join puts a name under a directory path, where "." is the root.
func join(dir, name string) string {
	if dir == "." || dir == "" {
		return name
	}
	return dir + "/" + name
}
