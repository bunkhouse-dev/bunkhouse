package system_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"bunkhouse.io/internal/agent/system"
)

// A file the agent replaces keeps its label: /etc/zprofile, /etc/subuid
// and the others have labels that a new file in /etc would not get. A user
// attribute stands in for security.selinux, which needs SELinux.
func TestReplacedFilesKeepLabel(t *testing.T) {
	const attr = "user.bunkhouse-test-label"
	defer system.SetLabelAttr(attr)()
	h, _, dir := newHost(t, nil)
	must(t, os.MkdirAll(filepath.Join(dir, "etc"), 0o755))
	label := []byte("system_u:object_r:shell_exec_t:s0")
	for _, name := range []string{"zprofile", "subuid"} {
		p := filepath.Join(dir, "etc", name)
		must(t, os.WriteFile(p, []byte("old\n"), 0o644))
		if err := unix.Setxattr(p, attr, label, 0); err != nil {
			t.Skipf("no user attributes here: %v", err)
		}
	}
	must(t, h.WriteFile("/etc/zprofile", []byte("new\n"), 0o644))
	must(t, h.EditShadowFile("/etc/subuid", func(old []byte) ([]byte, error) { return append(old, "new\n"...), nil }))
	for _, name := range []string{"zprofile", "subuid"} {
		buf := make([]byte, 256)
		n, err := unix.Getxattr(filepath.Join(dir, "etc", name), attr, buf)
		if err != nil || string(buf[:n]) != string(label) {
			t.Errorf("/etc/%s: label %q %v", name, buf[:max(n, 0)], err)
		}
	}
	// A file with no label gives none.
	must(t, h.WriteFile("/etc/fresh", []byte("new\n"), 0o644))
	if _, err := unix.Getxattr(filepath.Join(dir, "etc/fresh"), attr, make([]byte, 64)); !errors.Is(err, unix.ENODATA) {
		t.Errorf("/etc/fresh: %v", err)
	}
}

// With SELinux enabled, a home is labelled before it gets its name, as are
// an admin home and a shared folder the agent makes; without SELinux none
// is.
func TestRelabel(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{"semodule -l": {out: "bootloader\nbunkhouse\n"}})
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if _, err := h.CreateHome("/home/priya", uid, gid); err != nil {
		t.Fatal(err)
	}
	if enabled, _, err := h.SELinuxModule("bunkhouse"); err != nil || enabled {
		t.Errorf("without SELinux: %v %v", enabled, err)
	}
	if len(r.calls) != 0 {
		t.Errorf("without SELinux ran %q", r.calls)
	}

	must(t, os.MkdirAll(filepath.Join(dir, "sys/fs/selinux"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "sys/fs/selinux/enforce"), []byte("1"), 0o644))
	if _, err := h.CreateHome("/home/sarah", uid, gid); err != nil {
		t.Fatal(err)
	}
	// Making a shared folder gives it to root, so that part needs root, as
	// TestEnsureSharedFolder does.
	asRoot := os.Geteuid() == 0
	if asRoot {
		must(t, os.MkdirAll(filepath.Join(dir, "srv"), 0o755))
		if _, err := h.EnsureSharedFolder(system.SharedFolder{Path: "/srv/data", GID: gid}); err != nil {
			t.Fatal(err)
		}
	}
	if enabled, loaded, err := h.SELinuxModule("bunkhouse"); err != nil || !enabled || !loaded {
		t.Errorf("module: %v %v %v", enabled, loaded, err)
	}
	if _, loaded, _ := h.SELinuxModule("bunk"); loaded {
		t.Error("a module whose name only begins the line")
	}
	want := []string{restorecon + "-R " + filepath.Join(dir, "home/.bunkhouse-new-sarah")}
	if asRoot {
		want = append(want, restorecon+filepath.Join(dir, "srv/data"))
	}
	want = append(want, "semodule -l", "semodule -l")
	if !slices.Equal(r.calls, want) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}

	// A failing restorecon fails the home, and leaves nothing behind.
	h2, _, dir2 := newHost(t, map[string]answer{restorecon: {out: "restorecon: no policy\n", status: 255}})
	must(t, os.MkdirAll(filepath.Join(dir2, "sys/fs/selinux"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir2, "sys/fs/selinux/enforce"), []byte("1"), 0o644))
	if _, err := h2.CreateHome("/home/jlee", uid, gid); err == nil {
		t.Error("a home made though restorecon failed")
	}
	if names, _ := os.ReadDir(filepath.Join(dir2, "home")); len(names) != 0 {
		t.Errorf("left %v", names)
	}
}

// restorecon is how Relabel runs restorecon: through sh, with its
// complaints in its output.
const restorecon = `sh -c exec restorecon "$@" 2>&1 restorecon `

// A restorecon that fails only on files that went away as it walked the
// tree, which the agent replaces by renaming new files over them, runs
// again, up to five times; any other complaint fails at once.
func TestRelabelVanished(t *testing.T) {
	defer system.SetRelabelPause(0)()
	const gone = "restorecon: Could not set context for /var/lib/bunkhouse/keys/.tmp.AbC123: No such file or directory\n"
	for _, c := range []struct {
		name    string
		answers []answer
		calls   int
		fails   string
	}{
		{"gone twice", []answer{{out: gone, status: 255}, {out: gone + gone, status: 255}, {}}, 3, ""},
		{"gone every time", []answer{{out: gone, status: 255}}, 5, "exited with status 255: restorecon: Could not set context for /var/lib/bunkhouse/keys/.tmp.AbC123: No such file or directory"},
		{"another complaint", []answer{{out: gone + "restorecon: Could not set context for /var/lib/bunkhouse/nss: Read-only file system\n", status: 255}}, 1, ": Read-only file system"},
		{"no complaint", []answer{{status: 1}}, 1, "exited with status 1: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, _, dir := newHost(t, nil)
			must(t, os.MkdirAll(filepath.Join(dir, "sys/fs/selinux"), 0o755))
			must(t, os.WriteFile(filepath.Join(dir, "sys/fs/selinux/enforce"), []byte("1"), 0o644))
			var calls []string
			h.Run = func(name string, args ...string) ([]byte, int, error) {
				calls = append(calls, strings.Join(append([]string{name}, args...), " "))
				a := c.answers[min(len(calls), len(c.answers))-1]
				return []byte(a.out), a.status, a.err
			}
			err := h.Relabel("/var/lib/bunkhouse", true)
			if c.fails == "" && err != nil || c.fails != "" && (err == nil || !strings.HasSuffix(err.Error(), c.fails)) {
				t.Errorf("err %v, want one ending %q", err, c.fails)
			}
			want := restorecon + "-R " + filepath.Join(dir, "var/lib/bunkhouse")
			if len(calls) != c.calls || calls[0] != want {
				t.Errorf("ran %q, want %d of %q", calls, c.calls, want)
			}
		})
	}
}
