package dirhistory_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"bunkhouse.io/internal/build/history/dirhistory"
)

func write(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func id(t *testing.T, dir string) string {
	t.Helper()
	d, err := dirhistory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var ids []string
	for s, err := range d.States(context.Background()) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.ID)
		if _, err := s.Files.ReadFile("admins.yaml", 100); err != nil {
			t.Fatal(err)
		}
	}
	if len(ids) != 1 {
		t.Fatalf("a plain directory has one state, and this has %d", len(ids))
	}
	return ids[0]
}

// The ID names the files: the same files give the same ID, and any change to
// a file's content, its mode, or the set of entries gives another. .git at
// the root is not part of the state.
func TestID(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "admins.yaml"), "schema: 1\n", 0o644)
	write(t, filepath.Join(dir, "machines", "dev.yaml"), "schema: 1\n", 0o644)
	first := id(t, dir)
	if !strings.HasPrefix(first, "sha256:") || len(first) != 71 {
		t.Fatalf("id %q", first)
	}
	if again := id(t, dir); again != first {
		t.Fatal("the same files gave another ID")
	}
	write(t, filepath.Join(dir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644)
	if got := id(t, dir); got != first {
		t.Fatal(".git changed the ID")
	}
	seen := map[string]string{first: "first"}
	for name, change := range map[string]func(){
		"content":   func() { write(t, filepath.Join(dir, "machines", "dev.yaml"), "schema: 1\nkind: delegated\n", 0o644) },
		"mode":      func() { write(t, filepath.Join(dir, "machines", "dev.yaml"), "schema: 1\nkind: delegated\n", 0o755) },
		"new file":  func() { write(t, filepath.Join(dir, "groups.yaml"), "", 0o644) },
		"empty dir": func() { os.Mkdir(filepath.Join(dir, "secrets"), 0o755) },
		"symlink":   func() { os.Symlink("admins.yaml", filepath.Join(dir, "link")) },
	} {
		if name == "mode" && runtime.GOOS == "windows" {
			continue // Windows has no executable bit to change
		}
		change()
		got := id(t, dir)
		if other, ok := seen[got]; ok {
			t.Errorf("after the change of %s the ID is that of %s", name, other)
		}
		seen[got] = name
	}
}

// Review cli H9: the state's files are the ones its ID names. A file that
// changes on disk after Open is not what the state reads.
func TestReviewCliH9(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "admins.yaml"), "schema: 1\n", 0o644)
	d, err := dirhistory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	write(t, filepath.Join(dir, "admins.yaml"), "schema: 2\n", 0o644)
	write(t, filepath.Join(dir, "groups.yaml"), "schema: 1\n", 0o644)
	for s, err := range d.States(context.Background()) {
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Files.ReadFile("admins.yaml", 100)
		if err != nil || string(got) != "schema: 1\n" {
			t.Errorf("admins.yaml: %q, %v", got, err)
		}
		if _, err := s.Files.ReadFile("groups.yaml", 100); err == nil {
			t.Error("a file made after Open is in the state")
		}
		if id, err := dirhistory.ID(s.Files); err != nil || id != s.ID {
			t.Errorf("the files read give the ID %s, and the state is %s", id, s.ID)
		}
	}
}
