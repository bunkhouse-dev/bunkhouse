package system_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/nofollow"
)

// stat returns the mode and owner of a path, not following a link.
func stat(t *testing.T, p string) (fs.FileMode, uint32, uint32) {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return info.Mode(), st.Uid, st.Gid
}

func TestWriteUnder(t *testing.T) {
	h, _, dir := newHost(t, nil)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	home := filepath.Join(dir, "var/lib/bunkhouse/admin-homes/tim-admin")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	const admin = "/var/lib/bunkhouse/admin-homes/tim-admin"

	// A file below directories that are missing: they are made with the
	// search bit wherever the file has the read bit.
	if err := h.WriteUnder(admin, ".config/nvim/init.vim", []byte("set nu\n"), 0o644, uid, gid); err != nil {
		t.Fatal(err)
	}
	if b, err := h.ReadUnder(admin, ".config/nvim/init.vim", 100); err != nil || string(b) != "set nu\n" {
		t.Errorf("read back %q, %v", b, err)
	}
	if m, u, g := stat(t, filepath.Join(home, ".config/nvim/init.vim")); m != 0o644 || u != uid || g != gid {
		t.Errorf("file %v %d:%d", m, u, g)
	}
	if m, _, _ := stat(t, filepath.Join(home, ".config/nvim")); m != fs.ModeDir|0o755 {
		t.Errorf("directory %v", m)
	}
	if _, err := h.ReadUnder(admin, ".config/nvim/init.vim", 3); !errors.Is(err, nofollow.ErrTooLarge) {
		t.Errorf("a file over the limit: %v", err)
	}

	// Replacing makes a new file: a reader of the old one keeps it.
	old, err := os.Open(filepath.Join(home, ".config/nvim/init.vim"))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := h.WriteUnder(admin, ".config/nvim/init.vim", []byte("set nonu\n"), 0o600, uid, gid); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 20)
	if n, _ := old.Read(buf); string(buf[:n]) != "set nu\n" {
		t.Errorf("the old file reads %q", buf[:n])
	}
	if m, _, _ := stat(t, filepath.Join(home, ".config/nvim/init.vim")); m != 0o600 {
		t.Errorf("mode after the change %v", m)
	}

	// A link at the path or on the way is neither followed nor replaced.
	outside := filepath.Join(dir, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "bashrc"), filepath.Join(home, ".bashrc")); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteUnder(admin, ".ssh/config", []byte("x"), 0o644, uid, gid); !errors.Is(err, nofollow.ErrLink) {
		t.Errorf("a link on the way: %v", err)
	}
	if err := h.WriteUnder(admin, ".bashrc", []byte("x"), 0o644, uid, gid); !errors.Is(err, nofollow.ErrLink) {
		t.Errorf("a link at the path: %v", err)
	}
	if _, err := h.ReadUnder(admin, ".bashrc", 100); !errors.Is(err, nofollow.ErrLink) {
		t.Errorf("read through a link: %v", err)
	}
	if names, _ := os.ReadDir(outside); len(names) != 0 {
		t.Errorf("written through a link: %v", names)
	}
	if err := h.RemoveUnder(admin, ".ssh/config"); !errors.Is(err, nofollow.ErrLink) {
		t.Errorf("remove through a link: %v", err)
	}

	// A directory where a file goes.
	if err := h.WriteUnder(admin, ".config", []byte("x"), 0o644, uid, gid); !errors.Is(err, nofollow.ErrNotFile) {
		t.Errorf("a directory at the path: %v", err)
	}
	if err := h.RemoveUnder(admin, ".config"); err == nil {
		t.Error("removed a directory")
	}

	// A link in the directory given is not followed either.
	if err := os.Symlink(home, filepath.Join(dir, "var/lib/bunkhouse/admin-homes/link-admin")); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteUnder("/var/lib/bunkhouse/admin-homes/link-admin", ".profile", []byte("x"), 0o644, uid, gid); !errors.Is(err, nofollow.ErrLink) {
		t.Errorf("a link as the directory: %v", err)
	}

	// A home that is missing is not made.
	if err := h.WriteUnder("/var/lib/bunkhouse/admin-homes/gone-admin", ".profile", []byte("x"), 0o644, uid, gid); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing home: %v", err)
	}

	// Removing.
	if err := h.RemoveUnder(admin, ".config/nvim/init.vim"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(home, ".config/nvim/init.vim")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
	for _, rel := range []string{".config/nvim/init.vim", "nowhere/at/all"} {
		if err := h.RemoveUnder(admin, rel); err != nil {
			t.Errorf("remove %s, which is not there: %v", rel, err)
		}
	}
	if err := h.RemoveUnder("/var/lib/bunkhouse/admin-homes/gone-admin", ".profile"); err != nil {
		t.Errorf("remove from a missing home: %v", err)
	}

	// Paths that are not clean and relative are refused.
	for _, rel := range []string{"", "/etc/passwd", "../x", "a/../b", "a//b"} {
		if err := h.WriteUnder(admin, rel, nil, 0o644, uid, gid); err == nil {
			t.Errorf("wrote %q", rel)
		}
	}
	if entries, _ := os.ReadDir(home); len(entries) != 3 {
		t.Errorf("the home holds %v", entries)
	}
}

// The agent's own directories are made when missing, with their modes.
func TestWriteUnderAgentDirs(t *testing.T) {
	h, _, dir := newHost(t, nil)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if err := h.WriteUnder(accountview.ReplacedDir, "tim-admin/22/.bashrc", []byte("mine\n"), 0o600, uid, gid); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]fs.FileMode{
		accountview.ReplacedDir:                           fs.ModeDir | 0o700,
		accountview.ReplacedDir + "/tim-admin":            fs.ModeDir | 0o700,
		accountview.ReplacedDir + "/tim-admin/22":         fs.ModeDir | 0o700,
		accountview.ReplacedDir + "/tim-admin/22/.bashrc": 0o600,
	} {
		if m, _, _ := stat(t, filepath.Join(dir, p)); m != want {
			t.Errorf("%s: %v, want %v", p, m, want)
		}
	}
	if err := h.WriteUnder(accountview.TeamDir, ".bashrc", []byte("team\n"), 0o644, uid, gid); err != nil {
		t.Fatal(err)
	}
	if m, _, _ := stat(t, filepath.Join(dir, accountview.TeamDir)); m != fs.ModeDir|0o755 {
		t.Errorf("team directory %v", m)
	}
}

func TestWriteView(t *testing.T) {
	h, _, dir := newHost(t, nil)
	gid := uint32(os.Getgid())
	if err := h.WriteView("sarah", []byte("{}\n"), []byte("HF_TOKEN=/run/bunkhouse/secrets/hf-token\n"), gid); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sarah.json", "sarah.env"} {
		p := filepath.Join(dir, accountview.Dir, name)
		if m, u, g := stat(t, p); m != 0o440 || u != uint32(os.Geteuid()) || g != gid {
			t.Errorf("%s: %v %d:%d", name, m, u, g)
		}
	}
	if m, _, _ := stat(t, filepath.Join(dir, accountview.Dir)); m != fs.ModeDir|0o755 {
		t.Errorf("view directory %v", m)
	}
	for _, name := range []string{"", "..", "a/b", ".hidden"} {
		if err := h.WriteView(name, nil, nil, gid); err == nil {
			t.Errorf("wrote the view %q", name)
		}
	}
}
