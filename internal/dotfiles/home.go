package dotfiles

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// FileKind is what a home has at a path.
type FileKind int

const (
	Missing FileKind = iota
	Regular
	Link  // a symbolic link, at the path or on the way to it
	Dir   // a directory
	Other // a device, socket or pipe
)

// HomeFile is what a home holds at a path.
type HomeFile struct {
	// Path is the file's path in the home. For a Link or Dir on the way
	// to the file asked for, it is the path of that link or directory.
	Path string

	Kind FileKind

	// Mode is 493 (0755) for an executable regular file and 420 (0644)
	// for any other, as the file would travel.
	Mode int64

	// ModeUnknown says that whether the file is executable cannot be
	// told, and Mode means nothing: a file in a home on Windows, which has
	// no executable bit.
	ModeUnknown bool

	// Size is the file's size. Data is its bytes, or nil when Size is
	// over the most that was asked for.
	Size int64
	Data []byte
}

// SameMode reports whether the file's mode is mode, or cannot be told.
func (f HomeFile) SameMode(mode int64) bool { return f.ModeUnknown || f.Mode == mode }

// Hash is the hash of the file's bytes as a payload writes one.
func (f HomeFile) Hash() string { return signing.HashOf(f.Data).String() }

// Problem says why the file cannot be carried as it is, or is nil for a
// regular file. C1: no symlinks; regular files only.
func (f HomeFile) Problem(asked string) error {
	switch f.Kind {
	case Missing:
		return fmt.Errorf("%s is not in your home", asked)
	case Link:
		return fmt.Errorf("%s is a symbolic link; Bunkhouse carries regular files. Push the file it points to by name", f.Path)
	case Dir:
		if f.Path == asked {
			return fmt.Errorf("%s is a directory; Bunkhouse carries regular files, one by one. Name each file in it: bunkhouse dotfiles push %s/FILE", f.Path, f.Path)
		}
		return fmt.Errorf("%s is a directory on the way to %s; Bunkhouse carries regular files", f.Path, asked)
	case Other:
		return fmt.Errorf("%s is not a regular file; Bunkhouse carries regular files", f.Path)
	}
	return nil
}

// Home is where a person's dotfiles are read from: their home on this
// machine (DirHome), or the files fetched from a machine (Fetched).
type Home interface {
	// Read reads the file at path, a slash path relative to the home,
	// reading no more than max bytes of it.
	Read(path string, max int64) (HomeFile, error)

	// String names the home for a person: "your home", "gpu-1".
	String() string
}

// hasExecBit says that this system's files have an executable bit:
// Windows' do not.
const hasExecBit = runtime.GOOS != "windows"

// DirHome is a home directory on this machine.
type DirHome struct{ Dir string }

func (h DirHome) String() string { return "your home" }

// Read reads a file of the home without following a symbolic link: a link
// at the path or on the way to it is reported as a Link.
func (h DirHome) Read(path string, max int64) (HomeFile, error) {
	segments := strings.Split(path, "/")
	for i := range segments {
		at := strings.Join(segments[:i+1], "/")
		info, err := os.Lstat(filepath.Join(h.Dir, filepath.FromSlash(at)))
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return HomeFile{Path: path, Kind: Missing}, nil
		}
		if err != nil {
			return HomeFile{}, err
		}
		last := i == len(segments)-1
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			return HomeFile{Path: at, Kind: Link}, nil
		case info.IsDir() && last:
			return HomeFile{Path: at, Kind: Dir}, nil
		case info.IsDir():
			continue
		case !info.Mode().IsRegular():
			return HomeFile{Path: at, Kind: Other}, nil
		case !last:
			// A file where a directory would be: the path is not there.
			return HomeFile{Path: path, Kind: Missing}, nil
		}
	}
	f, err := localfile.OpenNoFollow(filepath.Join(h.Dir, filepath.FromSlash(path)))
	if err != nil {
		return HomeFile{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return HomeFile{}, err
	}
	if !info.Mode().IsRegular() {
		return HomeFile{Path: path, Kind: Other}, nil
	}
	out := HomeFile{Path: path, Kind: Regular, Mode: load.ModeFile, Size: info.Size(), ModeUnknown: !hasExecBit}
	if hasExecBit && info.Mode().Perm()&0o111 != 0 {
		out.Mode = load.ModeExecutable
	}
	if info.Size() > max {
		return out, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return HomeFile{}, err
	}
	out.Size = int64(len(data))
	if out.Size <= max {
		out.Data = data
	}
	return out, nil
}

// Fetched is the files fetched from a home elsewhere, by path.
type Fetched struct {
	Name  string
	Files map[string]HomeFile
}

func (h Fetched) String() string { return h.Name }

// Read returns the file fetched at path. A path that was not fetched is
// Missing.
func (h Fetched) Read(path string, max int64) (HomeFile, error) {
	f, ok := h.Files[path]
	if !ok {
		return HomeFile{Path: path, Kind: Missing}, nil
	}
	if f.Kind == Regular && f.Size > max {
		f.Data = nil
	}
	return f, nil
}
