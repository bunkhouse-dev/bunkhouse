// Package dirhistory is the history of a plain directory: its current state
// and nothing before it.
//
// A plain directory keeps no earlier states, so a build from one can tell
// only that it builds the published state again. Any other state cannot be
// shown to be an accepted state after the published one, and C2 then stops
// the build as stale (Publishing, step 4); a first publish and a recovery
// have no such comparison. A team that changes its policy directory needs a
// history that keeps the states in order, such as githistory.
//
// The state's ID is "sha256:" and the SHA-256 of a listing of the tree, so
// that two builds of the same files name the same state. The listing has one
// line per entry under the root, in order of path, with its kind and, for a
// regular file, whether it is executable and the SHA-256 of its content. An
// entry named .git at the root is left out: it is not part of the policy
// directory, and C1 ignores files at the root that it does not name.
package dirhistory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"iter"

	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
)

// MaxFile is the most bytes one file may hold for the directory to be read.
// It is the limit C2 puts on bundle.json, which no file that goes into a
// bundle can exceed.
const MaxFile = 64 << 20

// Dir is a plain policy directory, as it was when it was opened.
type Dir struct {
	files *memsource.Mem
	id    string
}

var _ history.History = (*Dir)(nil)

// Open reads the directory at path into memory and names that state. The
// state's files are the copy, never the directory: a file that changes
// after Open is not part of it, so the ID names exactly what is read. C2:
// source_id "names the state of the policy directory that the bundle was
// built from".
func Open(path string) (*Dir, error) {
	d, err := dirsource.Open(path)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	files, err := copyTree(d)
	if err != nil {
		return nil, err
	}
	id, err := ID(files)
	if err != nil {
		return nil, err
	}
	return &Dir{files: files, id: id}, nil
}

// Close releases the directory.
func (d *Dir) Close() error { return nil }

// ID returns the ID of the state.
func (d *Dir) ID() string { return d.id }

// Files returns the files of the state.
func (d *Dir) Files() source.Source { return d.files }

// States yields the current state only.
func (d *Dir) States(ctx context.Context) iter.Seq2[history.State, error] {
	return func(yield func(history.State, error) bool) {
		if err := ctx.Err(); err != nil {
			yield(history.State{}, err)
			return
		}
		yield(history.State{ID: d.id, Files: d.files}, nil)
	}
}

// copyTree reads src into memory, every entry but .git at the root, which
// is not part of the policy directory. A file is read up to MaxFile.
func copyTree(src source.Source) (*memsource.Mem, error) {
	m := memsource.New()
	var walk func(dir string) error
	walk = func(dir string) error {
		entries, err := src.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if dir == "." && e.Name == ".git" {
				continue
			}
			path := e.Name
			if dir != "." {
				path = dir + "/" + e.Name
			}
			switch e.Kind {
			case source.Dir:
				m.Mkdir(path)
				if err := walk(path); err != nil {
					return err
				}
			case source.File:
				data, err := src.ReadFile(path, MaxFile)
				if err != nil {
					return err
				}
				if e.Executable {
					m.WriteExec(path, data)
				} else {
					m.Write(path, data)
				}
			case source.Symlink:
				m.Symlink(path)
			default:
				m.Special(path)
			}
		}
		return nil
	}
	if err := walk("."); err != nil {
		return nil, err
	}
	return m, nil
}

// ID names the state src holds by the SHA-256 of its listing.
func ID(src source.Source) (string, error) {
	h := sha256.New()
	if err := list(h, src, "."); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func list(h hash.Hash, src source.Source, dir string) error {
	entries, err := src.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if dir == "." && e.Name == ".git" {
			continue
		}
		path := e.Name
		if dir != "." {
			path = dir + "/" + e.Name
		}
		switch e.Kind {
		case source.Dir:
			fmt.Fprintf(h, "dir %q\n", path)
			if err := list(h, src, path); err != nil {
				return err
			}
		case source.File:
			data, err := src.ReadFile(path, MaxFile)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			fmt.Fprintf(h, "file %q %t %x\n", path, e.Executable, sum)
		default:
			fmt.Fprintf(h, "%d %q\n", e.Kind, path)
		}
	}
	return nil
}
