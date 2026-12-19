// Package dirloc publishes bundle.json as a file in a directory. It is the
// location for tests and for simple setups, where a web server or a shared
// file system serves the file to the machines.
//
// The version token is "sha256:" and the SHA-256 of the file's content. A
// write holds an exclusive lock on a file beside the bundle, named as the
// bundle with ".lock" after it, while it compares the token and puts the new
// file in place, so two builds on one machine, or on machines that share the
// directory with working locks, never both replace the same object. The new
// content is written to a temporary file in the same directory, synced, and
// renamed over the bundle, so a reader sees the old file or the new one and
// never part of either.
package dirloc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/localfile"
)

// File is a bundle file at a path.
type File struct {
	path string
}

var _ location.Location = (*File)(nil)

// DefaultName is the bundle's file name when the location names a
// directory.
const DefaultName = "bundle.json"

// New returns the location of the file at path. Its directory must exist.
// A path that is a directory names the file DefaultName in it.
func New(path string) (*File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(abs); err == nil && info.IsDir() {
		abs = filepath.Join(abs, DefaultName)
	}
	info, err := os.Stat(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("dirloc: %s is not a directory", filepath.Dir(abs))
	}
	return &File{path: abs}, nil
}

// String names the file.
func (f *File) String() string { return "dir:" + f.path }

// Read returns the file and the hash of its content.
func (f *File) Read(_ context.Context, max int64) ([]byte, location.Token, error) {
	data, err := read(f.path, max)
	if err != nil {
		return nil, "", err
	}
	return data, token(data), nil
}

// Replace puts data in place of the file if its content still has token.
func (f *File) Replace(_ context.Context, data []byte, want location.Token) error {
	return f.locked(func() error {
		current, err := tokenOf(f.path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("%w: %s is gone", location.ErrChanged, f.path)
		case err != nil:
			return err
		case current != want:
			return fmt.Errorf("%w: %s", location.ErrChanged, f.path)
		}
		return f.put(data)
	})
}

// Create writes the file if there is none.
func (f *File) Create(_ context.Context, data []byte) error {
	return f.locked(func() error {
		_, err := os.Lstat(f.path)
		switch {
		case err == nil:
			return fmt.Errorf("%w: %s", location.ErrExists, f.path)
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
		return f.put(data)
	})
}

// locked runs fn while it holds the lock beside the file.
func (f *File) locked(fn func() error) error {
	lock, err := os.OpenFile(f.path+".lock", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := localfile.Lock(lock); err != nil {
		return fmt.Errorf("dirloc: lock %s: %w", lock.Name(), err)
	}
	defer localfile.Unlock(lock)
	return fn()
}

// put writes data to a temporary file beside the bundle and renames it over
// the bundle.
func (f *File) put(data []byte) error {
	dir := filepath.Dir(f.path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(f.path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), f.path); err != nil {
		return err
	}
	return localfile.SyncDir(dir)
}

func read(path string, max int64) ([]byte, error) {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", location.ErrNotFound, path)
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("dirloc: %s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w: %s holds more than %d bytes", location.ErrTooLarge, path, max)
	}
	return data, nil
}

// tokenOf returns the token of the file's content, read as it streams.
func tokenOf(path string) (location.Token, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return location.Token("sha256:" + hex.EncodeToString(h.Sum(nil))), nil
}

func token(data []byte) location.Token {
	sum := sha256.Sum256(data)
	return location.Token("sha256:" + hex.EncodeToString(sum[:]))
}
