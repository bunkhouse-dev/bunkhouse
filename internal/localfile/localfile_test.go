//go:build unix || windows

package localfile_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunkhouse.io/internal/localfile"
)

// A file made private passes the check, in a directory made private; a
// second one at the same path is refused.
func TestCreatePrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	if err := localfile.PrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "key")
	f, err := localfile.CreatePrivate(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("secret\n"); err != nil {
		t.Fatal(err)
	}
	if err := localfile.CheckPrivate(f); err != nil {
		t.Errorf("a file made private: %v", err)
	}
	f.Close()
	if _, err := localfile.CreatePrivate(name); !errors.Is(err, fs.ErrExist) {
		t.Errorf("CreatePrivate over a file: %v, want fs.ErrExist", err)
	}
	// A file made in a private directory is private too.
	if err := os.WriteFile(filepath.Join(dir, "other"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := os.Open(filepath.Join(dir, "other"))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := localfile.CheckPrivate(g); err != nil {
		t.Errorf("a file made in a private directory: %v", err)
	}
	// PrivateDir on a directory that is there already is fine.
	if err := localfile.PrivateDir(dir); err != nil {
		t.Error(err)
	}
}

// The lock is exclusive between two open files, and Unlock releases it.
func TestLock(t *testing.T) {
	name := filepath.Join(t.TempDir(), "lock")
	open := func() *os.File {
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	a, b := open(), open()
	if err := localfile.Lock(a); err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() { got <- localfile.Lock(b) }()
	select {
	case err := <-got:
		t.Fatalf("a second lock was taken while the first was held: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := localfile.Unlock(a); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second lock was not taken after the first was released")
	}
	// The file stays readable through another handle while it is locked.
	if _, err := os.ReadFile(name); err != nil {
		t.Errorf("reading a locked file: %v", err)
	}
}

// OpenNoFollow opens a file, and refuses a symbolic link to one.
func TestOpenNoFollow(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "file")
	if err := os.WriteFile(name, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := localfile.OpenNoFollow(name)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(name, link); err != nil {
		t.Skipf("cannot make a symbolic link here: %v", err)
	}
	if f, err := localfile.OpenNoFollow(link); err == nil {
		f.Close()
		t.Error("OpenNoFollow followed a symbolic link")
	}
}
