package system_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/system"
)

func TestDropIns(t *testing.T) {
	h, r, dir := newHost(t, nil)
	top := filepath.Join(dir, "run/systemd/system")

	// Without systemd: nothing is written, and nothing is there.
	if h.SystemdRunning() {
		t.Fatal("systemd runs on an empty root")
	}
	if err := h.WriteDropIn("api.service", "db-password", []byte("x")); err == nil {
		t.Error("a drop-in was written on a host without systemd")
	}
	if _, err := os.Lstat(top); !os.IsNotExist(err) {
		t.Errorf("the agent made %s: %v", system.DropInDir, err)
	}
	if err := h.RemoveDropIn("api.service", "db-password"); err != nil {
		t.Errorf("remove without systemd: %v", err)
	}
	if got, err := h.DropIns(); err != nil || len(got) != 0 {
		t.Errorf("drop-ins without systemd: %v %v", got, err)
	}
	if err := h.DaemonReload(); err == nil || len(r.calls) != 0 {
		t.Errorf("reload without systemd: %v %v", err, r.calls)
	}

	must(t, os.MkdirAll(top, 0o755))
	if !h.SystemdRunning() {
		t.Fatal("systemd does not run")
	}
	content := []byte("[Service]\nLoadCredential=db-password:/run/bunkhouse/secrets/db-password\n")
	must(t, h.WriteDropIn("api.service", "db-password", content))
	must(t, h.WriteDropIn("api.service", "api-token", []byte("[Service]\n")))
	must(t, h.WriteDropIn("worker@gpu0.service", "db-password", content))
	p := filepath.Join(top, "api.service.d", "bunkhouse-secret-db-password.conf")
	b, err := os.ReadFile(p)
	info, _ := os.Lstat(p)
	if err != nil || !slices.Equal(b, content) || info.Mode() != 0o644 {
		t.Errorf("the drop-in: %q %v %v", b, info.Mode(), err)
	}
	if info, _ := os.Lstat(filepath.Join(top, "api.service.d")); info.Mode().Perm() != 0o755 {
		t.Errorf("the unit's directory: %v", info.Mode())
	}
	// An admin's own drop-in, and a directory of another kind, are not the
	// agent's.
	must(t, os.WriteFile(filepath.Join(top, "api.service.d", "override.conf"), nil, 0o644))
	must(t, os.MkdirAll(filepath.Join(top, "sockets.target.wants"), 0o755))
	want := map[string][]string{"api.service": {"api-token", "db-password"}, "worker@gpu0.service": {"db-password"}}
	if got, err := h.DropIns(); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("drop-ins: %v %v, want %v", got, err, want)
	}

	must(t, h.RemoveDropIn("worker@gpu0.service", "db-password"))
	if _, err := os.Lstat(filepath.Join(top, "worker@gpu0.service.d")); !os.IsNotExist(err) {
		t.Errorf("the empty directory is left: %v", err)
	}
	must(t, h.RemoveDropIn("api.service", "db-password"))
	must(t, h.RemoveDropIn("api.service", "api-token"))
	must(t, h.RemoveDropIn("api.service", "api-token"))
	must(t, h.RemoveDropIn("never.service", "api-token"))
	if _, err := os.Lstat(filepath.Join(top, "api.service.d", "override.conf")); err != nil {
		t.Errorf("the admin's drop-in went: %v", err)
	}
	if got, err := h.DropIns(); err != nil || len(got) != 0 {
		t.Errorf("drop-ins left: %v %v", got, err)
	}

	// Names that are not a unit, or not a secret, and a unit directory
	// that is a link.
	for _, bad := range [][2]string{{"../etc.service", "x"}, {"-x.service", "x"}, {"api.socket", "x"}, {"api.service", "../x"}, {"api.service", ".x"}} {
		if err := h.WriteDropIn(bad[0], bad[1], nil); err == nil {
			t.Errorf("wrote %q for %q", bad[1], bad[0])
		}
	}
	must(t, os.Symlink(t.TempDir(), filepath.Join(top, "linked.service.d")))
	if err := h.WriteDropIn("linked.service", "x", nil); err == nil {
		t.Error("wrote through a link")
	}
	must(t, os.Chmod(top, 0o777))
	if err := h.WriteDropIn("api.service", "x", nil); err == nil {
		t.Error("wrote into a directory others may write")
	}
}

func TestUnitCommands(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{
		"systemctl show --property=LoadState,ActiveState,InactiveExitTimestampMonotonic -- api.service": {
			out: "LoadState=loaded\nActiveState=active\nInactiveExitTimestampMonotonic=123456789\n"},
		"systemctl show --property=LoadState,ActiveState,InactiveExitTimestampMonotonic -- gone.service": {
			out: "LoadState=not-found\nActiveState=inactive\nInactiveExitTimestampMonotonic=0\n"},
		"systemctl try-restart -- broken.service": {status: 1},
	})
	must(t, os.MkdirAll(filepath.Join(dir, "run/systemd/system"), 0o755))

	u, err := h.UnitStatus("api.service")
	if err != nil || u != (system.UnitStatus{LoadState: "loaded", ActiveState: "active", Started: 123456789}) || !u.Running() {
		t.Errorf("api.service: %+v %v", u, err)
	}
	u, err = h.UnitStatus("gone.service")
	if err != nil || u.LoadState != "not-found" || u.Running() {
		t.Errorf("gone.service: %+v %v", u, err)
	}
	if _, err := h.UnitStatus("silent.service"); err == nil {
		t.Error("an answer without ActiveState")
	}
	must(t, h.DaemonReload())
	must(t, h.TryRestart("api.service"))
	if err := h.TryRestart("broken.service"); err == nil {
		t.Error("a failed restart is no error")
	}
	if err := h.TryRestart("--now.service"); err == nil {
		t.Error("an option for a unit")
	}
	want := []string{
		"systemctl show --property=LoadState,ActiveState,InactiveExitTimestampMonotonic -- api.service",
		"systemctl show --property=LoadState,ActiveState,InactiveExitTimestampMonotonic -- gone.service",
		"systemctl show --property=LoadState,ActiveState,InactiveExitTimestampMonotonic -- silent.service",
		"systemctl daemon-reload",
		"systemctl try-restart -- api.service",
		"systemctl try-restart -- broken.service",
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("ran %q\nwant %q", r.calls, want)
	}

	for _, s := range []string{"activating", "reloading", "deactivating", "active"} {
		if !(system.UnitStatus{ActiveState: s}).Running() {
			t.Errorf("%s is not running", s)
		}
	}
	for _, s := range []string{"inactive", "failed", ""} {
		if (system.UnitStatus{ActiveState: s}).Running() {
			t.Errorf("%q is running", s)
		}
	}
}

func TestClock(t *testing.T) {
	h, _, dir := newHost(t, nil)
	if _, _, err := h.Clock(); err == nil {
		t.Error("a clock with no boot ID")
	}
	p := filepath.Join(dir, "proc/sys/kernel/random")
	must(t, os.MkdirAll(p, 0o755))
	must(t, os.WriteFile(filepath.Join(p, "boot_id"), []byte("6f1c\n"), 0o644))
	boot, a, err := h.Clock()
	if err != nil || boot != "6f1c" || a == 0 {
		t.Fatalf("%q %d %v", boot, a, err)
	}
	if _, b, _ := h.Clock(); b < a {
		t.Errorf("the clock went back: %d then %d", a, b)
	}
}

func TestUnitName(t *testing.T) {
	for _, ok := range []string{"api.service", "worker@gpu0.service", "worker@.service", "a:b_c.d-e.service"} {
		if !system.UnitName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", ".service", "api", "api.timer", "-api.service", ".api.service", "a/b.service", "a b.service"} {
		if system.UnitName(bad) {
			t.Errorf("%q allowed", bad)
		}
	}
}
