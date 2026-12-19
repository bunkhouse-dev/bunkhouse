package system_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"bunkhouse.io/internal/agent/system"
)

// The per-person limits live in user-UID.slice.d/50-bunkhouse.conf of
// /etc/systemd/system, only for UIDs of normal accounts. Removing the last
// one takes its directory; an admin's own drop-in, a slice of another UID
// and a slice of another kind are never the agent's.
func TestLimits(t *testing.T) {
	h, _, dir := newHost(t, nil)
	top := filepath.Join(dir, "etc/systemd/system")
	must(t, os.MkdirAll(top, 0o755))

	// Without systemd: nothing is written, and nothing is there.
	if err := h.WriteLimits(10042, []byte("x")); err == nil {
		t.Error("limits were written on a host without systemd")
	}
	if err := h.RemoveLimits(10042); err != nil {
		t.Errorf("remove without systemd: %v", err)
	}
	if got, err := h.Limits(); err != nil || len(got) != 0 {
		t.Errorf("limits without systemd: %v %v", got, err)
	}

	must(t, os.MkdirAll(filepath.Join(dir, "run/systemd/system"), 0o755))
	content := []byte("[Slice]\nMemoryMax=68719476736\n")
	must(t, h.WriteLimits(10042, content))
	must(t, h.WriteLimits(24999, []byte("[Slice]\nTasksMax=64\n")))
	p := filepath.Join(top, "user-10042.slice.d", "50-bunkhouse.conf")
	b, err := os.ReadFile(p)
	info, _ := os.Lstat(p)
	if err != nil || string(b) != string(content) || info.Mode() != 0o644 {
		t.Errorf("the drop-in: %q %v %v", b, info.Mode(), err)
	}
	if info, _ := os.Lstat(filepath.Join(top, "user-10042.slice.d")); info.Mode().Perm() != 0o755 {
		t.Errorf("the slice's directory: %v", info.Mode())
	}
	for _, other := range []string{"user-10042.slice.d/override.conf", "user-25001.slice.d/50-bunkhouse.conf", "user-0.slice.d/50-bunkhouse.conf", "user-010042.slice.d/50-bunkhouse.conf", "user.slice.d/50-bunkhouse.conf", "system.slice.d/50-bunkhouse.conf"} {
		must(t, os.MkdirAll(filepath.Dir(filepath.Join(top, other)), 0o755))
		must(t, os.WriteFile(filepath.Join(top, other), []byte("[Slice]\n"), 0o644))
	}
	want := map[uint32][]byte{10042: content, 24999: []byte("[Slice]\nTasksMax=64\n")}
	if got, err := h.Limits(); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("limits: %v %v, want %v", got, err, want)
	}

	must(t, h.RemoveLimits(24999))
	if _, err := os.Lstat(filepath.Join(top, "user-24999.slice.d")); !os.IsNotExist(err) {
		t.Errorf("the empty directory is left: %v", err)
	}
	must(t, h.RemoveLimits(10042))
	must(t, h.RemoveLimits(10042))
	must(t, h.RemoveLimits(10043))
	if _, err := os.Lstat(filepath.Join(top, "user-10042.slice.d", "override.conf")); err != nil {
		t.Errorf("the admin's drop-in went: %v", err)
	}
	if got, err := h.Limits(); err != nil || len(got) != 0 {
		t.Errorf("limits left: %v %v", got, err)
	}

	// No UID outside the normal range, and no slice directory that is a
	// link.
	for _, uid := range []uint32{0, 1000, 9999, 25000, 39999, 65534} {
		if err := h.WriteLimits(uid, content); err == nil {
			t.Errorf("limits written for UID %d", uid)
		}
		if err := h.RemoveLimits(uid); err == nil {
			t.Errorf("limits removed for UID %d", uid)
		}
	}
	must(t, os.Symlink(t.TempDir(), filepath.Join(top, system.SliceDir(10044))))
	if err := h.WriteLimits(10044, content); err == nil {
		t.Error("limits written through a link")
	}
	if err := h.RemoveLimits(10044); err == nil {
		t.Error("limits removed through a link")
	}
}
