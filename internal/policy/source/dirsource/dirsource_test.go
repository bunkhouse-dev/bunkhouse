package dirsource_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
)

func TestDir(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	must(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("outside\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "plain"), []byte("hello\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "script"), []byte("#!/bin/sh\n"), 0o755))
	must(t, os.Mkdir(filepath.Join(root, "dir"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "dir", "inner"), []byte("in\n"), 0o644))
	must(t, os.Symlink("plain", filepath.Join(root, "link")))
	must(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "escape")))
	pipe := mkfifo(t, filepath.Join(root, "pipe"))

	d, err := dirsource.Open(root)
	must(t, err)
	defer d.Close()

	entries, err := d.ReadDir(".")
	must(t, err)
	want := []source.Entry{
		{Name: "dir", Kind: source.Dir},
		{Name: "escape", Kind: source.Symlink},
		{Name: "link", Kind: source.Symlink},
		{Name: "pipe", Kind: source.Other},
		plainFile("plain", false),
		plainFile("script", true),
	}
	if !pipe {
		want = slices.Delete(want, 3, 4)
	}
	if !slices.Equal(entries, want) {
		t.Errorf("ReadDir(.) = %v, want %v", entries, want)
	}
	inner, err := d.ReadDir("dir")
	must(t, err)
	if len(inner) != 1 || inner[0].Name != "inner" {
		t.Errorf("ReadDir(dir) = %v", inner)
	}

	data, err := d.ReadFile("dir/inner", 3)
	if err != nil || string(data) != "in\n" {
		t.Errorf("ReadFile(dir/inner) = %q, %v", data, err)
	}
	if _, err := d.ReadFile("dir/inner", 2); !errors.Is(err, source.ErrTooLarge) {
		t.Errorf("ReadFile over the limit: %v, want ErrTooLarge", err)
	}
	if _, err := d.ReadFile("dir", 10); !errors.Is(err, source.ErrNotRegular) {
		t.Errorf("ReadFile of a directory: %v, want ErrNotRegular", err)
	}
	if _, err := d.ReadFile("escape", 100); err == nil {
		t.Error("ReadFile followed a symlink out of the root")
	}
	if _, err := d.ReadFile("missing", 100); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ReadFile of a missing file: %v", err)
	}
	if _, err := d.ReadDir("plain"); err == nil {
		t.Error("ReadDir of a file succeeded")
	}
	if _, err := d.ReadDir("missing"); err == nil {
		t.Error("ReadDir of a missing directory succeeded")
	}
	if _, err := d.ReadDir("../" + filepath.Base(outside)); err == nil {
		t.Error("ReadDir left the root")
	}
}

func TestOpenMissing(t *testing.T) {
	if _, err := dirsource.Open(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("Open of a missing directory succeeded")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
