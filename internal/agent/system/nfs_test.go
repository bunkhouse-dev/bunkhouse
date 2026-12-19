package system_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/system"
)

// run is how a program runs in a transient unit, with OUT for its output
// file (outFiles).
const run = `systemd-run --wait --collect --quiet --service-type=exec -p StandardInput=null -p StandardOutput=journal -p StandardError=journal -- sh -c out=$1; shift; exec "$@" >"$out" 2>&1 sh OUT `

// outFiles puts OUT in place of the output file's name in each call.
func outFiles(calls []string) {
	re := regexp.MustCompile(`/run/bunkhouse/outside/out-[0-9]+`)
	for i, c := range calls {
		calls[i] = re.ReplaceAllString(c, "OUT")
	}
}

// TestNFSHost: the packages follow the family; what changes the host runs
// in a transient unit where systemd runs, and directly where it does not;
// and nothing is written outside the NFS directories.
func TestNFSHost(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{
		"dpkg-query --show --showformat=${db:Status-Abbrev} nfs-common": {out: "ii "},
		"nfsconf --get mountd manage-gids":                              {out: "y\n"},
		"nfsconf --get nfsd vers3":                                      {status: 1},
		"getsebool use_nfs_home_dirs":                                   {out: "use_nfs_home_dirs --> off\n"},
		"firewall-cmd --state":                                          {err: exec.ErrNotFound},
	})
	if s, c := h.NFSPackages(); s != "nfs-kernel-server" || c != "nfs-common" {
		t.Errorf("debian: %s %s", s, c)
	}
	if ok, err := h.PackageInstalled("nfs-common"); !ok || err != nil {
		t.Errorf("installed: %v %v", ok, err)
	}
	if v, set, err := h.NFSConf("mountd", "manage-gids"); v != "y" || !set || err != nil {
		t.Errorf("manage-gids: %q %v %v", v, set, err)
	}
	if _, set, err := h.NFSConf("nfsd", "vers3"); set || err != nil {
		t.Errorf("vers3: %v %v", set, err)
	}
	if on, known, err := h.SEBool("use_nfs_home_dirs"); on || !known || err != nil {
		t.Errorf("boolean: %v %v %v", on, known, err)
	}
	if _, status, err := h.Firewalld("--state"); status != 252 || err != nil {
		t.Errorf("no firewall-cmd: %d %v", status, err)
	}

	// Without systemd: written in place.
	if err := h.WriteSystemFile("/etc/exports.d/bunkhouse.exports", []byte("/data/x 10.0.0.0/24(rw)\n")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "etc/exports.d/bunkhouse.exports")); err != nil || string(b) != "/data/x 10.0.0.0/24(rw)\n" {
		t.Errorf("%q %v", b, err)
	}
	for _, p := range []string{"/etc/passwd", "/etc/exports.d/../shadow", "/etc/exports.d/.hidden", "/etc/systemd/system/x/y.mount"} {
		if err := h.WriteSystemFile(p, nil); err == nil {
			t.Errorf("wrote %s", p)
		}
		if err := h.RemoveSystemFile(p); err == nil {
			t.Errorf("removed %s", p)
		}
	}
	if free, _, err := h.MountPointFree("/shared/projects"); !free || err != nil {
		t.Errorf("missing: %v %v", free, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "shared/projects"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shared/projects/notes"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if free, why, err := h.MountPointFree("/shared/projects"); free || !strings.Contains(why, "not empty") || err != nil {
		t.Errorf("not empty: %v %q %v", free, why, err)
	}
	if ok, err := h.IsDir("/shared/projects"); !ok || err != nil {
		t.Errorf("is a directory: %v %v", ok, err)
	}

	// With systemd: through systemd-run, from a staged copy.
	if err := os.MkdirAll(filepath.Join(dir, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if err := h.WriteSystemFile("/etc/systemd/system/shared-projects.mount", []byte("[Mount]\n")); err != nil {
		t.Fatal(err)
	}
	if err := h.RemoveSystemFile("/etc/exports.d/bunkhouse.exports"); err != nil {
		t.Fatal(err)
	}
	if err := h.ExportFS(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.InstallNow("nfs-kernel-server"); err != nil {
		t.Fatal(err)
	}
	outFiles(r.calls)
	want := []string{
		run + "install -D -o root -g root -m 0644 /var/lib/bunkhouse/staging/nfs-",
		run + "rm -f -- /etc/exports.d/bunkhouse.exports",
		run + "exportfs -ra",
		run + `sh -c exec env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends --no-remove "$0" 2>&1 nfs-kernel-server`,
	}
	if len(r.calls) != len(want) || !slices.ContainsFunc(r.calls, func(c string) bool {
		return strings.HasPrefix(c, want[0]) && strings.HasSuffix(c, " /etc/systemd/system/shared-projects.mount")
	}) ||
		!slices.Equal(r.calls[1:], want[1:]) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}
	if names, _ := os.ReadDir(filepath.Join(dir, "var/lib/bunkhouse/staging")); len(names) != 0 {
		t.Errorf("staged files left: %v", names)
	}
	if names, _ := os.ReadDir(filepath.Join(dir, "run/bunkhouse/outside")); len(names) != 0 {
		t.Errorf("output files left: %v", names)
	}

	// The RHEL family.
	if err := os.WriteFile(filepath.Join(dir, "etc/os-release"), []byte("NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s, c := h.NFSPackages(); s != "nfs-utils" || c != "nfs-utils" {
		t.Errorf("rhel: %s %s", s, c)
	}
	r.calls = nil
	h.PackageInstalled("nfs-utils")
	h.InstallNow("nfs-utils")
	outFiles(r.calls)
	want = []string{"rpm -q --quiet nfs-utils", run + `sh -c exec dnf install -y -q --setopt=install_weak_deps=False "$0" 2>&1 nfs-utils`}
	if !slices.Equal(r.calls, want) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}
}

// TestOutside: the transient unit gets no file descriptor of the agent's
// (no --pipe), and the program's standard output and error come back from
// its file, with its status; when systemd-run cannot start the unit, what
// it said is the reason. The script the unit runs is run here for real,
// on a program that prints to both and fails.
func TestOutside(t *testing.T) {
	h, _, dir := newHost(t, nil)
	must(t, os.MkdirAll(filepath.Join(dir, "run/systemd/system"), 0o755))
	var units [][]string
	refuse := false
	h.Run = func(name string, args ...string) ([]byte, int, error) {
		if name != "systemd-run" {
			t.Fatalf("ran %s %q", name, args)
		}
		units = append(units, args)
		if refuse {
			return []byte("Failed to start transient service unit: Connection reset by peer\n"), 1, nil
		}
		i := slices.Index(args, "--")
		if i < 0 || len(args) < i+6 || args[i+1] != "sh" || args[i+2] != "-c" || args[i+4] != "sh" {
			t.Fatalf("not the unit's command line: %q", args)
		}
		// What the unit itself prints goes to the journal, not to
		// systemd-run.
		local := filepath.Join(dir, args[i+5])
		_, status, err := system.Exec("sh", "-c", args[i+3], "sh", local, "sh", "-c", "echo to-stdout; echo to-stderr >&2; exit 3")
		return nil, status, err
	}
	out, err := h.InstallNow("nfs-kernel-server")
	if string(out) != "to-stdout\nto-stderr\n" || err == nil || !strings.HasSuffix(err.Error(), "exited with status 3: to-stderr") {
		t.Errorf("install: %q %v", out, err)
	}
	if err := h.ExportFS(); err == nil || !strings.HasSuffix(err.Error(), "exportfs -ra exited with status 3: to-stderr") {
		t.Errorf("exportfs: %v", err)
	}
	refuse = true
	if err := h.ExportFS(); err == nil || !strings.HasSuffix(err.Error(), "exited with status 1: Failed to start transient service unit: Connection reset by peer") {
		t.Errorf("systemd-run refused: %v", err)
	}
	for _, args := range units {
		if slices.Contains(args, "--pipe") || !slices.Contains(args, "--wait") || !slices.Contains(args, "StandardInput=null") {
			t.Errorf("unit %q", args)
		}
	}
	for p, mode := range map[string]os.FileMode{"run/bunkhouse": 0o755, "run/bunkhouse/outside": 0o700} {
		if info, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Error(err)
		} else if info.Mode().Perm() != mode {
			t.Errorf("/%s: mode %v", p, info.Mode())
		}
	}
	if names, _ := os.ReadDir(filepath.Join(dir, "run/bunkhouse/outside")); len(names) != 0 {
		t.Errorf("output files left: %v", names)
	}
}

// TestRemoveNFSDir: removing the agent's file in /etc/exports.d or
// /etc/nfs.conf.d removes the directory too when nothing else is in it and
// no package owns it, through a transient unit where systemd runs. A
// directory with something else in it, one a package owns, one whose owner
// cannot be told, and /etc/systemd/system stay.
func TestRemoveNFSDir(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{
		"dpkg-query -S /etc/nfs.conf.d":         {status: 1},
		"dpkg-query -S /etc/exports.d":          {out: "nfs-kernel-server: /etc/exports.d\n"},
		"rpm -q --quiet -f /etc/nfs.conf.d":     {status: 1},
		"rpm -q --quiet -f /etc/exports.d":      {status: 0},
		"dpkg-query -S /etc/systemd/system":     {status: 1},
		"systemd-run --wait --collect --quiet ": {},
	})
	write := func(p string) {
		t.Helper()
		must(t, h.WriteSystemFile(p, []byte("# Written by bunkhoused\n")))
	}
	gone := func(p string) bool {
		_, err := os.Lstat(filepath.Join(dir, p))
		return os.IsNotExist(err)
	}

	write("/etc/nfs.conf.d/bunkhouse.conf")
	write("/etc/exports.d/bunkhouse.exports")
	write("/etc/systemd/system/shared-projects.mount")
	must(t, os.WriteFile(filepath.Join(dir, "etc/exports.d/team.exports"), nil, 0o644))
	for _, p := range []string{"/etc/nfs.conf.d/bunkhouse.conf", "/etc/exports.d/bunkhouse.exports", "/etc/systemd/system/shared-projects.mount"} {
		must(t, h.RemoveSystemFile(p))
	}
	if !gone("etc/nfs.conf.d") || gone("etc/exports.d") || gone("etc/systemd/system") {
		t.Errorf("debian, with team.exports: nfs.conf.d gone %v, exports.d gone %v, systemd/system gone %v",
			gone("etc/nfs.conf.d"), gone("etc/exports.d"), gone("etc/systemd/system"))
	}
	must(t, os.Remove(filepath.Join(dir, "etc/exports.d/team.exports")))
	write("/etc/exports.d/bunkhouse.exports")
	must(t, h.RemoveSystemFile("/etc/exports.d/bunkhouse.exports"))
	if gone("etc/exports.d") {
		t.Error("removed /etc/exports.d, which nfs-kernel-server owns")
	}
	if want := []string{"dpkg-query -S /etc/nfs.conf.d", "dpkg-query -S /etc/exports.d"}; !slices.Equal(r.calls, want) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}

	// The RHEL family, with systemd: rpm answers, rmdir in a unit.
	must(t, os.WriteFile(filepath.Join(dir, "etc/os-release"), []byte("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"), 0o644))
	write("/etc/nfs.conf.d/bunkhouse.conf")
	write("/etc/exports.d/bunkhouse.exports")
	must(t, os.MkdirAll(filepath.Join(dir, "run/systemd/system"), 0o755))
	r.calls = nil
	h.Run = func(name string, args ...string) ([]byte, int, error) {
		// The unit removes what it is given.
		if n := len(args); name == "systemd-run" && n > 2 && args[n-2] == "--" {
			must(t, os.Remove(filepath.Join(dir, args[n-1])))
		}
		return r.run(name, args...)
	}
	must(t, h.RemoveSystemFile("/etc/nfs.conf.d/bunkhouse.conf"))
	must(t, h.RemoveSystemFile("/etc/exports.d/bunkhouse.exports"))
	outFiles(r.calls)
	want := []string{
		run + "rm -f -- /etc/nfs.conf.d/bunkhouse.conf",
		"rpm -q --quiet -f /etc/nfs.conf.d",
		run + "rmdir -- /etc/nfs.conf.d",
		run + "rm -f -- /etc/exports.d/bunkhouse.exports",
		"rpm -q --quiet -f /etc/exports.d",
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}

	// No package manager to ask: the directory stays.
	h2, _, dir2 := newHost(t, map[string]answer{"dpkg-query": {err: exec.ErrNotFound}})
	must(t, h2.WriteSystemFile("/etc/nfs.conf.d/bunkhouse.conf", nil))
	must(t, h2.RemoveSystemFile("/etc/nfs.conf.d/bunkhouse.conf"))
	if _, err := os.Stat(filepath.Join(dir2, "etc/nfs.conf.d")); err != nil {
		t.Errorf("without dpkg-query: %v", err)
	}
}
