package dirsource_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
)

// mkfifo makes nothing: a Windows directory holds no named pipe.
func mkfifo(*testing.T, string) bool { return false }

// plainFile is the entry of a regular file outside Git, on Windows: whether
// it is executable is unknown.
func plainFile(name string, _ bool) source.Entry {
	return source.Entry{Name: name, Kind: source.File, ModeUnknown: true}
}

// In a Git working copy, a file is executable when the index says so, and
// a file that Git does not track is unknown.
func TestModesFromGitIndex(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "--quiet")
	must(t, os.MkdirAll(filepath.Join(root, "dotfiles", "bin"), 0o755))
	for _, name := range []string{"dotfiles/.bashrc", "dotfiles/bin/tool", "dotfiles/new"} {
		must(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte("x\n"), 0o644))
	}
	git("add", "dotfiles/.bashrc", "dotfiles/bin/tool")
	git("update-index", "--chmod=+x", "dotfiles/bin/tool")

	d, err := dirsource.Open(root)
	must(t, err)
	defer d.Close()
	got, err := d.ReadDir("dotfiles")
	must(t, err)
	want := []source.Entry{
		{Name: ".bashrc", Kind: source.File},
		{Name: "bin", Kind: source.Dir},
		{Name: "new", Kind: source.File, ModeUnknown: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("ReadDir(dotfiles) = %v, want %v", got, want)
	}
	got, err = d.ReadDir("dotfiles/bin")
	must(t, err)
	if want := []source.Entry{{Name: "tool", Kind: source.File, Executable: true}}; !slices.Equal(got, want) {
		t.Errorf("ReadDir(dotfiles/bin) = %v, want %v", got, want)
	}
}
