package githistory_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/history/githistory"
	"bunkhouse.io/internal/policy/source"
)

// git runs git in dir and returns its output, trimmed.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test",
		"GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// repo makes a repository whose main branch has three first-parent commits,
// the last a merge of a branch with one commit of its own, and returns the
// directory and the commits of main, newest first.
func repo(t *testing.T) (string, []string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write(t, filepath.Join(dir, "admins.yaml"), "one\n")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "one")
	first := git(t, dir, "rev-parse", "HEAD")

	write(t, filepath.Join(dir, "admins.yaml"), "two\n")
	write(t, filepath.Join(dir, "machines", "dev.yaml"), "dev\n")
	if err := os.WriteFile(filepath.Join(dir, "machines", "run.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dev.yaml", filepath.Join(dir, "machines", "link.yaml")); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "update-index", "--chmod=+x", "machines/run.sh") // Windows has no executable bit for git add to see
	git(t, dir, "commit", "-q", "-m", "two")
	second := git(t, dir, "rev-parse", "HEAD")

	git(t, dir, "checkout", "-q", "-b", "change")
	write(t, filepath.Join(dir, "admins.yaml"), "proposed\n")
	git(t, dir, "commit", "-q", "-am", "proposed")
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "merge", "-q", "--no-ff", "-m", "merge", "change")
	third := git(t, dir, "rev-parse", "HEAD")
	return dir, []string{third, second, first}
}

func states(t *testing.T, h history.History) []history.State {
	t.Helper()
	var out []history.State
	for s, err := range h.States(context.Background()) {
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// The states are the first-parent line, newest first, and each reads its
// own commit.
func TestFirstParent(t *testing.T) {
	dir, commits := repo(t)
	r, err := githistory.Open(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if r.Commit() != commits[0] {
		t.Fatalf("commit %s, want %s", r.Commit(), commits[0])
	}
	got := states(t, r)
	if len(got) != 3 {
		t.Fatalf("%d states", len(got))
	}
	for i, want := range []string{"proposed\n", "two\n", "one\n"} {
		if got[i].ID != commits[i] {
			t.Errorf("state %d is %s, want %s", i, got[i].ID, commits[i])
		}
		data, err := got[i].Files.ReadFile("admins.yaml", 100)
		if err != nil || string(data) != want {
			t.Errorf("state %d: admins.yaml is %q, %v", i, data, err)
		}
	}
}

// The files come from the commit, not the working tree.
func TestNotTheWorkingTree(t *testing.T) {
	dir, _ := repo(t)
	write(t, filepath.Join(dir, "admins.yaml"), "uncommitted\n")
	write(t, filepath.Join(dir, "groups.yaml"), "untracked\n")
	r, err := githistory.Open(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	head := states(t, r)[0]
	data, _ := head.Files.ReadFile("admins.yaml", 100)
	if string(data) != "proposed\n" {
		t.Errorf("admins.yaml is %q", data)
	}
	entries, err := head.Files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name == "groups.yaml" {
			t.Error("an untracked file is listed")
		}
	}
}

// Each kind of entry is listed as what it is, sorted by name, and ReadFile
// refuses what is not a regular file or is too large.
func TestEntries(t *testing.T) {
	dir, _ := repo(t)
	r, err := githistory.Open(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	files := states(t, r)[0].Files
	root, err := files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 2 || root[0] != (source.Entry{Name: "admins.yaml", Kind: source.File}) || root[1] != (source.Entry{Name: "machines", Kind: source.Dir}) {
		t.Errorf("root: %+v", root)
	}
	machines, err := files.ReadDir("machines")
	if err != nil {
		t.Fatal(err)
	}
	want := []source.Entry{
		{Name: "dev.yaml", Kind: source.File},
		{Name: "link.yaml", Kind: source.Symlink},
		{Name: "run.sh", Kind: source.File, Executable: true},
	}
	if len(machines) != len(want) {
		t.Fatalf("machines: %+v", machines)
	}
	for i := range want {
		if machines[i] != want[i] {
			t.Errorf("machines[%d] = %+v, want %+v", i, machines[i], want[i])
		}
	}
	if _, err := files.ReadFile("machines/link.yaml", 100); !errors.Is(err, source.ErrNotRegular) {
		t.Errorf("symlink: %v", err)
	}
	if _, err := files.ReadFile("machines", 100); !errors.Is(err, source.ErrNotRegular) {
		t.Errorf("directory: %v", err)
	}
	if _, err := files.ReadFile("admins.yaml", 3); !errors.Is(err, source.ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	if _, err := files.ReadFile("missing.yaml", 100); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if data, err := files.ReadFile("machines/dev.yaml", 100); err != nil || string(data) != "dev\n" {
		t.Errorf("machines/dev.yaml: %q %v", data, err)
	}
}

// A policy directory inside the repository is read from the same directory
// of each commit.
func TestSubdirectory(t *testing.T) {
	dir, _ := repo(t)
	write(t, filepath.Join(dir, "policy", "admins.yaml"), "inside\n")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "inside")
	r, err := githistory.Open(context.Background(), filepath.Join(dir, "policy"), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	data, err := states(t, r)[0].Files.ReadFile("admins.yaml", 100)
	if err != nil || string(data) != "inside\n" {
		t.Errorf("admins.yaml is %q, %v", data, err)
	}
}

// A revision that does not resolve, or that looks like an option, is refused.
func TestBadRevision(t *testing.T) {
	dir, _ := repo(t)
	for _, rev := range []string{"nope", "--all", ""} {
		if _, err := githistory.Open(context.Background(), dir, rev); err == nil {
			t.Errorf("%q opened", rev)
		}
	}
	if githistory.IsRepo(context.Background(), t.TempDir()) {
		t.Error("an empty directory is a repository")
	}
	if !githistory.IsRepo(context.Background(), dir) {
		t.Error("the repository is not one")
	}
}
