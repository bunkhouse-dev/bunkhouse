package memsource_test

import (
	"errors"
	"io/fs"
	"slices"
	"testing"

	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/memsource"
)

func TestMem(t *testing.T) {
	m := memsource.New()
	m.WriteString("a/b/c.txt", "c\n")
	m.WriteExec("a/run", []byte("#!/bin/sh\n"))
	m.Symlink("a/link")
	m.Special("a/pipe")
	m.Mkdir("empty")
	m.Mkdir("empty") // a second time changes nothing

	entries, err := m.ReadDir(".")
	must(t, err)
	if want := []source.Entry{{Name: "a", Kind: source.Dir}, {Name: "empty", Kind: source.Dir}}; !slices.Equal(entries, want) {
		t.Errorf("ReadDir(.) = %v, want %v", entries, want)
	}
	if root, err := m.ReadDir(""); err != nil || len(root) != 2 {
		t.Errorf(`ReadDir("") = %v, %v`, root, err)
	}
	entries, err = m.ReadDir("a")
	must(t, err)
	want := []source.Entry{
		{Name: "b", Kind: source.Dir},
		{Name: "link", Kind: source.Symlink},
		{Name: "pipe", Kind: source.Other},
		{Name: "run", Kind: source.File, Executable: true},
	}
	if !slices.Equal(entries, want) {
		t.Errorf("ReadDir(a) = %v, want %v", entries, want)
	}

	if data, err := m.ReadFile("a/b/c.txt", 2); err != nil || string(data) != "c\n" {
		t.Errorf("ReadFile = %q, %v", data, err)
	}
	if _, err := m.ReadFile("a/b/c.txt", 1); !errors.Is(err, source.ErrTooLarge) {
		t.Errorf("ReadFile over the limit: %v", err)
	}
	if _, err := m.ReadFile("a/link", 10); !errors.Is(err, source.ErrNotRegular) {
		t.Errorf("ReadFile of a symlink: %v", err)
	}
	if _, err := m.ReadFile("nope", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadFile of a missing file: %v", err)
	}
	if _, err := m.ReadDir("nope"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadDir of a missing directory: %v", err)
	}
	if _, err := m.ReadDir("a/run"); err == nil {
		t.Error("ReadDir of a file succeeded")
	}

	if data, ok := m.Read("a/b/c.txt"); !ok || string(data) != "c\n" {
		t.Errorf("Read = %q, %v", data, ok)
	}
	if _, ok := m.Read("a"); ok {
		t.Error("Read of a directory succeeded")
	}

	c := m.Clone()
	c.WriteString("a/b/c.txt", "changed\n")
	if data, _ := m.Read("a/b/c.txt"); string(data) != "c\n" {
		t.Error("a clone shares its files")
	}

	// A file put where a directory was replaces the directory and all in it,
	// and a file put below a file makes that file a directory.
	m.WriteString("a/b", "now a file\n")
	if _, ok := m.Read("a/b/c.txt"); ok {
		t.Error("the directory's files survived being replaced")
	}
	m.WriteString("a/b/d", "d\n")
	if entries, err := m.ReadDir("a/b"); err != nil || len(entries) != 1 {
		t.Errorf("ReadDir(a/b) = %v, %v", entries, err)
	}
	m.Remove("a")
	if entries, _ := m.ReadDir("."); len(entries) != 1 {
		t.Errorf("Remove left %v", entries)
	}
}

func TestCopy(t *testing.T) {
	m := memsource.New()
	m.WriteString("x/y", "y\n")
	m.WriteExec("x/z", []byte("z\n"))
	m.Symlink("x/link")
	m.Mkdir("x/empty")
	c, err := memsource.Copy(m, 10)
	must(t, err)
	for _, dir := range []string{".", "x", "x/empty"} {
		a, _ := m.ReadDir(dir)
		b, _ := c.ReadDir(dir)
		if !slices.Equal(a, b) {
			t.Errorf("ReadDir(%s): copy %v, original %v", dir, b, a)
		}
	}
	if _, err := memsource.Copy(m, 1); !errors.Is(err, source.ErrTooLarge) {
		t.Errorf("Copy over the limit: %v", err)
	}
	if _, err := memsource.Copy(failing{}, 1); err == nil {
		t.Error("Copy of a failing source succeeded")
	}
	sub := failing{entries: []source.Entry{{Name: "d", Kind: source.Dir}}}
	if _, err := memsource.Copy(sub, 1); err == nil {
		t.Error("Copy of a source whose subdirectory fails succeeded")
	}
}

// failing lists its entries at the root and fails everywhere else.
type failing struct{ entries []source.Entry }

func (f failing) ReadDir(dir string) ([]source.Entry, error) {
	if dir == "." && f.entries != nil {
		return f.entries, nil
	}
	return nil, errors.New("failing")
}

func (failing) ReadFile(string, int64) ([]byte, error) { return nil, errors.New("failing") }

func TestPutPanics(t *testing.T) {
	for _, name := range []string{".", "", "/abs", "dir/"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Write(%q) did not panic", name)
				}
			}()
			memsource.New().WriteString(name, "x")
		}()
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
