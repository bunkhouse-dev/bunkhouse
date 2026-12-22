package system_test

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/paths"
)

// runner stands in for the host's programs: each call is recorded, and the
// answer is the first of answers whose key starts the command line.
type runner struct {
	calls   []string
	answers map[string]answer
}

type answer struct {
	out    string
	status int
	err    error
}

func (r *runner) run(name string, args ...string) ([]byte, int, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	r.calls = append(r.calls, line)
	keys := make([]string, 0, len(r.answers))
	for k := range r.answers {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return len(b) - len(a) })
	for _, k := range keys {
		if strings.HasPrefix(line, k) {
			a := r.answers[k]
			return []byte(a.out), a.status, a.err
		}
	}
	return nil, 0, nil
}

func newHost(t *testing.T, answers map[string]answer) (system.Host, *runner, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := paths.NewRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := &runner{answers: answers}
	return system.Host{Root: root, Run: r.run}, r, dir
}

func TestFiles(t *testing.T) {
	h, _, dir := newHost(t, nil)
	if _, err := h.ReadFile("/etc/shells"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	if names, err := h.ListDir("/var/lib/bunkhouse/keys"); err != nil || names != nil {
		t.Errorf("a missing directory: %v %v", names, err)
	}
	if err := h.RemoveFile("/var/lib/bunkhouse/keys", "sarah"); err != nil {
		t.Errorf("removing from a missing directory: %v", err)
	}
	if err := h.ReplaceFile("/var/lib/bunkhouse/keys", "sarah", []byte("k")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "var/lib/bunkhouse/keys"))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("the directory %v %v", info, err)
	}
	if b, err := h.ReadFile("/var/lib/bunkhouse/keys/sarah"); err != nil || string(b) != "k" {
		t.Errorf("read back %q %v", b, err)
	}
	if names, err := h.ListDir("/var/lib/bunkhouse/keys"); err != nil || !slices.Equal(names, []string{"sarah"}) {
		t.Errorf("listed %v %v", names, err)
	}
	if err := h.RemoveFile("/var/lib/bunkhouse/keys", "sarah"); err != nil {
		t.Fatal(err)
	}
	if names, _ := h.ListDir("/var/lib/bunkhouse/keys"); len(names) != 0 {
		t.Errorf("left %v", names)
	}
	for _, bad := range []string{"relative", "/a/../b"} {
		if _, err := h.ReadFile(bad); err == nil {
			t.Errorf("read %s", bad)
		}
		if _, err := h.ListDir(bad); err == nil {
			t.Errorf("listed %s", bad)
		}
		if err := h.ReplaceFile(bad, "x", nil); err == nil {
			t.Errorf("replaced in %s", bad)
		}
		if err := h.RemoveFile(bad, "x"); err == nil {
			t.Errorf("removed in %s", bad)
		}
		if _, err := h.CreateHome(bad, 1, 1); err == nil {
			t.Errorf("created %s", bad)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ListDir("/file"); err == nil {
		t.Error("listed a file")
	}
	if err := h.ReplaceFile("/file", "x", nil); err == nil {
		t.Error("replaced inside a file")
	}
}

func TestSudoers(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{"visudo": {}})
	if err := os.MkdirAll(filepath.Join(dir, "etc/sudoers.d"), 0o750); err != nil {
		t.Fatal(err)
	}
	rule := []byte("sarah ALL=(ALL:ALL) NOTAFTER=20261218095459Z NOPASSWD: ALL\n")
	if err := h.InstallSudoers("bunkhouse-sarah", rule); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "etc/sudoers.d/bunkhouse-sarah")
	b, err := os.ReadFile(p)
	if err != nil || string(b) != string(rule) {
		t.Fatalf("installed %q %v", b, err)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o440 {
		t.Errorf("mode %v", info.Mode())
	}
	if len(r.calls) != 1 || !strings.HasPrefix(r.calls[0], "visudo -c -q -f "+filepath.Join(dir, "etc/sudoers.d/.bunkhouse-sarah.")) {
		t.Errorf("calls %v", r.calls)
	}

	// visudo refuses: nothing is installed and nothing is left behind.
	r.answers["visudo"] = answer{out: "parse error\n", status: 1}
	if err := h.InstallSudoers("bunkhouse-tim", rule); err == nil || !strings.Contains(err.Error(), "parse error") {
		t.Errorf("a refused rule: %v", err)
	}
	r.answers["visudo"] = answer{err: errors.New("no visudo")}
	if err := h.InstallSudoers("bunkhouse-tim", rule); err == nil {
		t.Error("installed without visudo")
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "etc/sudoers.d"))
	if len(entries) != 1 {
		t.Errorf("the directory holds %v", entries)
	}

	if err := h.RemoveSudoers("bunkhouse-sarah"); err != nil {
		t.Fatal(err)
	}
	if err := h.RemoveSudoers("bunkhouse-sarah"); err != nil {
		t.Errorf("removing again: %v", err)
	}
	for _, bad := range []string{"a.b", "a/b", "", "x~"} {
		if err := h.InstallSudoers(bad, rule); err == nil {
			t.Errorf("installed %q", bad)
		}
		if err := h.RemoveSudoers(bad); err == nil {
			t.Errorf("removed %q", bad)
		}
	}
	// No directory.
	h2, _, _ := newHost(t, nil)
	if err := h2.InstallSudoers("bunkhouse-sarah", rule); err == nil {
		t.Error("installed into a missing directory")
	}
	if err := h2.RemoveSudoers("bunkhouse-sarah"); err == nil {
		t.Error("flushed a missing directory")
	}
}

func TestSudoIsClassic(t *testing.T) {
	cases := []struct {
		a    answer
		want bool
		err  bool
	}{
		{answer{out: "Sudo version 1.9.15p5\nSudoers policy plugin version 1.9.15p5\n"}, true, false},
		{answer{out: "sudo-rs 0.2.5\n"}, false, false},
		{answer{out: "Sudo version 1.9.15p5\n", status: 1}, false, false},
		{answer{err: &exec.Error{Name: "sudo", Err: exec.ErrNotFound}}, false, false},
		{answer{err: errors.New("timed out")}, false, true},
	}
	for _, tt := range cases {
		h, _, _ := newHost(t, map[string]answer{"sudo -V": tt.a})
		got, err := h.SudoIsClassic()
		if got != tt.want || (err != nil) != tt.err {
			t.Errorf("%+v: %v %v", tt.a, got, err)
		}
	}
}

func TestGetent(t *testing.T) {
	h, r, _ := newHost(t, map[string]answer{
		"getent -s files passwd": {out: "root:x:0:0:root:/root:/bin/bash\nlou:x:1000:1000::/home/lou:/bin/bash\n"},
		"getent group sarah":     {out: "", status: 2},
		"getent passwd broken":   {status: 3},
		"getent passwd gone":     {err: errors.New("gone")},
	})
	lines, err := h.Getent("passwd", "files")
	if err != nil || len(lines) != 2 || lines[1] != "lou:x:1000:1000::/home/lou:/bin/bash" {
		t.Errorf("%v %v", lines, err)
	}
	if lines, err := h.Getent("group", "", "sarah", "10042"); err != nil || lines != nil {
		t.Errorf("not found: %v %v", lines, err)
	}
	if r.calls[1] != "getent group sarah 10042" {
		t.Errorf("call %q", r.calls[1])
	}
	if _, err := h.Getent("passwd", "", "broken"); err == nil {
		t.Error("status 3 is an answer")
	}
	if _, err := h.Getent("passwd", "", "gone"); err == nil {
		t.Error("a failure to run is an answer")
	}
	if _, err := h.Getent("shadow", ""); err == nil {
		t.Error("getent of shadow")
	}
}

func TestCreateHome(t *testing.T) {
	h, _, dir := newHost(t, nil)
	skel := filepath.Join(dir, "etc/skel")
	must(t, os.MkdirAll(filepath.Join(skel, ".config/app"), 0o755))
	must(t, os.WriteFile(filepath.Join(skel, ".bashrc"), []byte("# bashrc\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(skel, ".config/app/run"), []byte("#!/bin/sh\n"), 0o4755))
	must(t, os.Symlink("/etc/passwd", filepath.Join(skel, "link")))
	must(t, syscall.Mkfifo(filepath.Join(skel, "fifo"), 0o644))

	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	created, err := h.CreateHome("/home/sarah", uid, gid)
	if err != nil || !created {
		t.Fatalf("%v %v", created, err)
	}
	home := filepath.Join(dir, "home/sarah")
	if info, err := os.Stat(home); err != nil || info.Mode().Perm() != system.HomeMode {
		t.Errorf("home %v %v", info, err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".bashrc")); string(b) != "# bashrc\n" {
		t.Errorf(".bashrc %q", b)
	}
	if info, err := os.Stat(filepath.Join(home, ".config/app/run")); err != nil || info.Mode() != 0o755 {
		t.Errorf("run %v %v: a set-ID bit is not copied", info, err)
	}
	if link, err := os.Readlink(filepath.Join(home, "link")); err != nil || link != "/etc/passwd" {
		t.Errorf("link %q %v", link, err)
	}
	if _, err := os.Lstat(filepath.Join(home, "fifo")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a FIFO was copied")
	}

	// Created once: a second call leaves the home alone.
	must(t, os.Remove(filepath.Join(home, ".bashrc")))
	if created, err := h.CreateHome("/home/sarah", uid, gid); err != nil || created {
		t.Errorf("again: %v %v", created, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".bashrc")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the home was filled again")
	}

	// No skel: an empty home.
	must(t, os.RemoveAll(skel))
	if created, err := h.CreateHome("/home/tim", uid, gid); err != nil || !created {
		t.Errorf("without skel: %v %v", created, err)
	}

	// A file where the parent should be.
	must(t, os.WriteFile(filepath.Join(dir, "srv"), nil, 0o644))
	if _, err := h.CreateHome("/srv/x", uid, gid); err == nil {
		t.Error("created under a file")
	}
	// An unreadable skel entry.
	must(t, os.MkdirAll(skel, 0o755))
	must(t, os.Symlink("x", filepath.Join(skel, "dangling")))
	must(t, os.Mkdir(filepath.Join(dir, "home/priya"), 0o755))
	if created, _ := h.CreateHome("/home/priya", uid, gid); created {
		t.Error("an existing directory was created")
	}

	// Something at the path that is not a directory the account owns is
	// not its home: it is left as it is, and refused.
	must(t, os.Symlink("/tmp", filepath.Join(dir, "home/lee")))
	must(t, os.WriteFile(filepath.Join(dir, "home/kim"), nil, 0o644))
	for _, name := range []string{"lee", "kim"} {
		if created, err := h.CreateHome("/home/"+name, uid, gid); created || !errors.Is(err, system.ErrNotHome) {
			t.Errorf("%s: %v %v", name, created, err)
		}
	}
	if link, err := os.Readlink(filepath.Join(dir, "home/lee")); err != nil || link != "/tmp" {
		t.Errorf("the link was changed: %q %v", link, err)
	}
	if os.Getuid() == 0 {
		// A home left by an account that had the name under another UID.
		old := filepath.Join(dir, "home/jo")
		must(t, os.Mkdir(old, 0o755))
		must(t, os.WriteFile(filepath.Join(old, ".bashrc"), []byte("planted\n"), 0o644))
		must(t, os.Chown(old, 1001, 1001))
		created, err := h.CreateHome("/home/jo", 10042, 10042)
		if created || !errors.Is(err, system.ErrNotHome) || !strings.Contains(err.Error(), "chown -R 10042:10042 /home/jo") {
			t.Errorf("another UID's home: %v %v", created, err)
		}
		if info, err := os.Lstat(old); err != nil || info.Sys().(*syscall.Stat_t).Uid != 1001 {
			t.Errorf("another UID's home was changed: %v %v", info, err)
		}
	}
}

func TestCreateAdminHome(t *testing.T) {
	h, _, dir := newHost(t, nil)
	skel := filepath.Join(dir, "etc/skel")
	must(t, os.MkdirAll(skel, 0o755))
	must(t, os.WriteFile(filepath.Join(skel, ".bashrc"), []byte("# bashrc\n"), 0o644))

	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	created, err := h.CreateAdminHome(system.AdminHomesDir+"/sarah-admin", uid, gid)
	if err != nil || !created {
		t.Fatalf("%v %v", created, err)
	}
	parent := filepath.Join(dir, "var/lib/bunkhouse/admin-homes")
	if info, err := os.Lstat(parent); err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
		t.Errorf("the admin homes directory %v %v", info, err)
	}
	home := filepath.Join(parent, "sarah-admin")
	info, err := os.Lstat(home)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("home %v %v", info, err)
	}
	if st := info.Sys().(*syscall.Stat_t); st.Uid != uid || st.Gid != gid {
		t.Errorf("home owned by %d:%d", st.Uid, st.Gid)
	}
	// Empty: nothing from skel.
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Errorf("the admin home has %v %v", entries, err)
	}
	if entries, _ := os.ReadDir(parent); len(entries) != 1 {
		t.Errorf("the admin homes directory has %v", entries)
	}

	// Created once, never filled again.
	must(t, os.WriteFile(filepath.Join(home, "notes"), nil, 0o600))
	if created, err := h.CreateAdminHome(system.AdminHomesDir+"/sarah-admin", uid, gid); err != nil || created {
		t.Errorf("again: %v %v", created, err)
	}
	if _, err := os.Stat(filepath.Join(home, "notes")); err != nil {
		t.Error("the home was made again")
	}

	// Something at the path that is not a directory the account owns is
	// moved aside, and the home is made new.
	must(t, os.Symlink("/tmp", filepath.Join(parent, "lee-admin")))
	if created, err := h.CreateAdminHome(system.AdminHomesDir+"/lee-admin", uid, gid); err != nil || !created {
		t.Errorf("over a link: %v %v", created, err)
	}
	if info, err := os.Lstat(filepath.Join(parent, "lee-admin")); err != nil || !info.IsDir() {
		t.Errorf("over a link: %v %v", info, err)
	}
	if os.Getuid() == 0 {
		// A home left by an account that had the name under another UID.
		must(t, os.Mkdir(filepath.Join(parent, "kim-admin"), 0o700))
		must(t, os.WriteFile(filepath.Join(parent, "kim-admin/.bashrc"), []byte("planted\n"), 0o644))
		must(t, os.Chown(filepath.Join(parent, "kim-admin"), 25099, 25099))
		if created, err := h.CreateAdminHome(system.AdminHomesDir+"/kim-admin", 25001, 25001); err != nil || !created {
			t.Errorf("over another UID's home: %v %v", created, err)
		}
		info, err := os.Lstat(filepath.Join(parent, "kim-admin"))
		if err != nil || info.Sys().(*syscall.Stat_t).Uid != 25001 {
			t.Errorf("over another UID's home: %v %v", info, err)
		}
		if entries, _ := os.ReadDir(filepath.Join(parent, "kim-admin")); len(entries) != 0 {
			t.Errorf("kim-admin has %v", entries)
		}
	}
	var aside int
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".bunkhouse-old-") {
			aside++
		}
	}
	if want := map[bool]int{false: 1, true: 2}[os.Getuid() == 0]; aside != want {
		t.Errorf("%d moved aside, want %d: %v", aside, want, entries)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".bunkhouse-old-") {
			must(t, os.RemoveAll(filepath.Join(parent, e.Name())))
		}
	}
	must(t, os.Remove(filepath.Join(parent, "lee-admin")))
	if os.Getuid() == 0 {
		must(t, os.Remove(filepath.Join(parent, "kim-admin")))
	}

	// What a crash left of an earlier try goes first.
	must(t, os.Mkdir(filepath.Join(parent, ".bunkhouse-new-tim-admin"), 0o755))
	must(t, os.WriteFile(filepath.Join(parent, ".bunkhouse-new-tim-admin/x"), nil, 0o644))
	if created, err := h.CreateAdminHome(system.AdminHomesDir+"/tim-admin", uid, gid); err != nil || !created {
		t.Errorf("after a crash: %v %v", created, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(parent, "tim-admin")); len(entries) != 0 {
		t.Errorf("tim-admin has %v", entries)
	}

	// The directory gets its mode back.
	must(t, os.Chmod(parent, 0o700))
	if _, err := h.CreateAdminHome(system.AdminHomesDir+"/priya-admin", uid, gid); err != nil {
		t.Error(err)
	}
	if info, _ := os.Lstat(parent); info.Mode().Perm() != 0o755 {
		t.Errorf("the admin homes directory has mode %v", info.Mode())
	}

	// Only a name directly in the admin homes directory.
	for _, home := range []string{"/home/sarah-admin", system.AdminHomesDir + "/a/b", system.AdminHomesDir + "/.x", system.AdminHomesDir + "/-x", system.AdminHomesDir} {
		if _, err := h.CreateAdminHome(home, uid, gid); err == nil {
			t.Errorf("created %s", home)
		}
	}
}

func TestCreateAdminHomeRefusesPaths(t *testing.T) {
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	for _, tt := range []struct {
		name  string
		setup func(dir string)
	}{
		{"a link for the admin homes directory", func(dir string) {
			must(t, os.MkdirAll(filepath.Join(dir, "var/lib/bunkhouse"), 0o755))
			must(t, os.Mkdir(filepath.Join(dir, "elsewhere"), 0o755))
			must(t, os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "var/lib/bunkhouse/admin-homes")))
		}},
		{"a link on the way", func(dir string) {
			must(t, os.MkdirAll(filepath.Join(dir, "elsewhere/bunkhouse"), 0o755))
			must(t, os.MkdirAll(filepath.Join(dir, "var"), 0o755))
			must(t, os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "var/lib")))
		}},
		{"a file for the admin homes directory", func(dir string) {
			must(t, os.MkdirAll(filepath.Join(dir, "var/lib/bunkhouse"), 0o755))
			must(t, os.WriteFile(filepath.Join(dir, "var/lib/bunkhouse/admin-homes"), nil, 0o644))
		}},
		{"a directory others may write", func(dir string) {
			must(t, os.MkdirAll(filepath.Join(dir, "var/lib/bunkhouse"), 0o755))
			must(t, os.Chmod(filepath.Join(dir, "var/lib"), 0o777))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, _, dir := newHost(t, nil)
			tt.setup(dir)
			if created, err := h.CreateAdminHome(system.AdminHomesDir+"/sarah-admin", uid, gid); err == nil || created {
				t.Errorf("%v %v", created, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "elsewhere/sarah-admin")); err == nil {
				t.Error("made through a link")
			}
			if _, err := os.Lstat(filepath.Join(dir, "elsewhere/bunkhouse/admin-homes")); err == nil {
				t.Error("made through a link")
			}
		})
	}
}

func TestGroupMembers(t *testing.T) {
	h, r, dir := newHost(t, nil)
	must(t, h.AddGroupMember("render", "sarah"))
	must(t, h.RemoveGroupMember("render", "sarah"))
	want := []string{"gpasswd -R " + dir + " -a sarah render", "gpasswd -R " + dir + " -d sarah render"}
	if !slices.Equal(r.calls, want) {
		t.Errorf("calls %q, want %q", r.calls, want)
	}

	// On the real root, no -R.
	sys := system.Host{Root: paths.SystemRoot(), Run: r.run}
	r.calls = nil
	must(t, sys.AddGroupMember("render", "sarah"))
	if !slices.Equal(r.calls, []string{"gpasswd -a sarah render"}) {
		t.Errorf("calls %q", r.calls)
	}

	// A status other than 0, as for a group that does not exist, and a
	// program that cannot run, are errors.
	r.answers = map[string]answer{"gpasswd": {status: 3}}
	if err := h.AddGroupMember("nogroup", "sarah"); err == nil {
		t.Error("status 3 is not an error")
	}
	r.answers = map[string]answer{"gpasswd": {status: -1, err: exec.ErrNotFound}}
	if err := h.RemoveGroupMember("render", "sarah"); err == nil {
		t.Error("no gpasswd is not an error")
	}

	// Names that are not names in the group files never reach gpasswd.
	r.calls = nil
	for _, pair := range [][2]string{{"render", "-R"}, {"-d", "sarah"}, {"render", "a,b"}, {"ren:der", "sarah"}, {"render", ""}, {"render", "a b"}, {"../x", "sarah"}} {
		if err := h.AddGroupMember(pair[0], pair[1]); err == nil {
			t.Errorf("added %q to %q", pair[1], pair[0])
		}
	}
	if len(r.calls) != 0 {
		t.Errorf("calls %q", r.calls)
	}
}

func TestEndSessions(t *testing.T) {
	defer system.SetEndPause(0)()
	h, r, _ := newHost(t, map[string]answer{
		"loginctl": {status: 1},
		"pkill":    {status: 1},
		"pgrep":    {status: 1},
	})
	left, err := h.EndSessions(10042)
	if err != nil || left {
		t.Errorf("%v %v", left, err)
	}
	want := []string{"loginctl terminate-user 10042", "loginctl kill-user 10042 --signal=SIGKILL",
		"pkill -KILL -U 10042", "pkill -KILL -u 10042", "pgrep -U 10042", "pgrep -u 10042"}
	if !slices.Equal(r.calls, want) {
		t.Errorf("calls %v", r.calls)
	}

	cases := map[string]map[string]answer{
		"a process is left": {"pgrep -u": {status: 0}, "pgrep -U": {status: 1}},
		"loginctl fails":    {"loginctl": {status: 5}},
		"loginctl breaks":   {"loginctl": {err: errors.New("boom")}},
		"pkill fails":       {"pkill -KILL -u": {status: 3}},
		"pkill breaks":      {"pkill -KILL -U": {err: errors.New("boom")}},
		"pgrep fails":       {"pgrep -U": {status: 3}},
		"pgrep breaks":      {"pgrep -U": {err: errors.New("boom")}},
	}
	for name, answers := range cases {
		t.Run(name, func(t *testing.T) {
			all := map[string]answer{"loginctl": {}, "pkill": {status: 1}, "pgrep": {status: 1}}
			for k, v := range answers {
				all[k] = v
			}
			h, _, _ := newHost(t, all)
			left, err := h.EndSessions(10042)
			if !left {
				t.Errorf("left %v, err %v", left, err)
			}
		})
	}
	// No loginctl: pkill still runs.
	h, r, _ = newHost(t, map[string]answer{"loginctl": {err: &exec.Error{Name: "loginctl", Err: exec.ErrNotFound}}, "pkill": {status: 1}, "pgrep": {status: 1}})
	if left, err := h.EndSessions(1); err != nil || left || len(r.calls) != 5 {
		t.Errorf("without loginctl: %v %v %v", left, err, r.calls)
	}
}

func TestExec(t *testing.T) {
	out, status, err := system.Exec("sh", "-c", "echo hi; exit 3")
	if err != nil || status != 3 || string(out) != "hi\n" {
		t.Errorf("%q %d %v", out, status, err)
	}
	if _, _, err := system.Exec("no-such-program-anywhere"); !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("a missing program: %v", err)
	}
	out, status, err = system.Exec("sh", "-c", "echo $PATH")
	if err != nil || status != 0 || string(out) != "/usr/sbin:/usr/bin:/sbin:/bin\n" {
		t.Errorf("the environment: %q %v", out, err)
	}
}

// TestExecStderr: a program that fails has the last three lines of its
// standard error after its standard output, at most 512 bytes of them; one
// that succeeds has none.
func TestExecStderr(t *testing.T) {
	out, status, err := system.Exec("sh", "-c", "printf hi; echo one >&2; echo two >&2; echo >&2; echo three >&2; echo four >&2; exit 1")
	if err != nil || status != 1 || string(out) != "hi\ntwo\nthree\nfour\n" {
		t.Errorf("a failure: %q %d %v", out, status, err)
	}
	out, _, err = system.Exec("sh", "-c", "echo ok; echo noise >&2")
	if err != nil || string(out) != "ok\n" {
		t.Errorf("a success: %q %v", out, err)
	}
	out, _, err = system.Exec("sh", "-c", "head -c 5000 /dev/zero | tr '\\0' x >&2; exit 4")
	if err != nil || len(out) != len("...")+512+1 || !strings.HasPrefix(string(out), "...x") || !strings.HasSuffix(string(out), "x\n") {
		t.Errorf("a long line: %d bytes, %v", len(out), err)
	}
	_, _, err = system.ExecFor(100*time.Millisecond)("sh", "-c", "echo slow >&2; exec sleep 5")
	if err == nil || !strings.HasSuffix(err.Error(), ": slow") {
		t.Errorf("a timeout: %v", err)
	}
}

// TestStatusErrorsSayWhy: an error for a program that failed ends with
// the last line of what it printed, which for Exec is its standard error.
func TestStatusErrorsSayWhy(t *testing.T) {
	h, _, dir := newHost(t, map[string]answer{
		"systemctl daemon-reload": {out: "Failed to reload daemon: Access denied\n", status: 1},
		"gpasswd":                 {out: "gpasswd: cannot lock /etc/group; try again later.\n", status: 1},
		"pkill":                   {out: "pkill: killing pid 7 failed: Operation not permitted\n", status: 3},
	})
	must(t, os.MkdirAll(filepath.Join(dir, "run/systemd/system"), 0o755))
	if err := h.DaemonReload(); err == nil || !strings.HasSuffix(err.Error(), "exited with status 1: Failed to reload daemon: Access denied") {
		t.Errorf("systemctl: %v", err)
	}
	if err := h.AddGroupMember("ml-research", "sarah"); err == nil || !strings.HasSuffix(err.Error(), ": gpasswd: cannot lock /etc/group; try again later.") {
		t.Errorf("gpasswd: %v", err)
	}
	if _, err := h.EndSessions(1001); err == nil || !strings.HasSuffix(err.Error(), ": pkill: killing pid 7 failed: Operation not permitted") {
		t.Errorf("pkill: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestSudoProgramID: the ID of a sudo program names every copy on
// ProgramDirs and changes with its content, and runs nothing.
func TestSudoProgramID(t *testing.T) {
	h, r, dir := newHost(t, nil)
	id := func(program string) string {
		t.Helper()
		got, err := h.SudoProgramID(program)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := id("sudo"); got != "" {
		t.Errorf("a host with no sudo: %q", got)
	}
	write := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("usr/bin/sudo", "one")
	if err := os.MkdirAll(filepath.Join(dir, "bin/sudo"), 0o755); err != nil {
		t.Fatal(err)
	}
	first := id("sudo")
	if !strings.HasPrefix(first, "/usr/bin/sudo ") || strings.Count(first, "\n") != 1 {
		t.Errorf("one copy, and a directory that is no program: %q", first)
	}
	write("usr/bin/sudo", "two")
	if id("sudo") == first {
		t.Error("the same ID for another build")
	}
	write("usr/local/bin/sudo", "three")
	if got := id("sudo"); strings.Count(got, "\n") != 2 {
		t.Errorf("two copies: %q", got)
	}
	if id("sudo-rs") != "" {
		t.Error("a program the host does not have")
	}
	if _, err := h.SudoProgramID("sh"); err == nil {
		t.Error("a program that is not sudo")
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %q", r.calls)
	}
}

// A process killed with SIGKILL is still listed until it has exited and
// been reaped, and logind stops the user manager after terminate-user has
// returned: the container test saw pgrep find sarah's processes once, just
// after pkill. EndSessions kills and looks again, a few times, before it
// reports a process left.
func TestEndSessionsWaitsForTheKilled(t *testing.T) {
	defer system.SetEndPause(0)()
	var calls []string
	pgreps := 0
	run := func(name string, args ...string) ([]byte, int, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		switch name {
		case "loginctl":
			return nil, 0, nil
		case "pkill":
			return nil, 0, nil
		case "pgrep":
			// The first look finds a process going away; the next finds none.
			pgreps++
			if pgreps == 1 {
				return []byte("4242\n"), 0, nil
			}
			return nil, 1, nil
		}
		return nil, -1, exec.ErrNotFound
	}
	h, _, _ := newHost(t, nil)
	h.Run = run
	left, err := h.EndSessions(10042)
	if err != nil || left {
		t.Errorf("left %v, err %v, calls %q", left, err, calls)
	}
	want := []string{"loginctl terminate-user 10042", "loginctl kill-user 10042 --signal=SIGKILL",
		"pkill -KILL -U 10042", "pkill -KILL -u 10042", "pgrep -U 10042",
		"pkill -KILL -U 10042", "pkill -KILL -u 10042", "pgrep -U 10042", "pgrep -u 10042"}
	if !slices.Equal(calls, want) {
		t.Errorf("calls %q", calls)
	}

	// A process that never goes is left, after a bounded number of rounds.
	calls = nil
	h.Run = func(name string, args ...string) ([]byte, int, error) {
		calls = append(calls, name)
		return nil, 0, nil
	}
	if left, err := h.EndSessions(10042); err != nil || !left {
		t.Errorf("a stubborn process: left %v, err %v", left, err)
	}
	if n := len(calls); n > 100 {
		t.Errorf("%d calls for a stubborn process", n)
	}
}

// On systemd 255 (Ubuntu 24.04), loginctl terminate-user leaves a session
// whose SSH connection has closed: its scope is abandoned, and a root
// process started there with sudo runs on. The container test found such a
// sudo sleep alive after sarah-admin's teardown. kill-user with SIGKILL
// signals every unit of the user, the abandoned scope too. C3: "Teardown
// ends the ones still inside the account's sessions."
func TestEndSessionsKillsAbandonedSessions(t *testing.T) {
	h, r, _ := newHost(t, map[string]answer{
		"loginctl terminate-user": {},
		"loginctl kill-user":      {},
		"pkill":                   {status: 1},
		"pgrep":                   {status: 1},
	})
	if left, err := h.EndSessions(25042); err != nil || left {
		t.Errorf("left %v, err %v", left, err)
	}
	if len(r.calls) < 2 || r.calls[1] != "loginctl kill-user 25042 --signal=SIGKILL" {
		t.Errorf("calls %q", r.calls)
	}

	// A user logind does not know (status 1) is nothing to act on; another
	// status is an error.
	for status, fails := range map[int]bool{1: false, 5: true} {
		h, _, _ := newHost(t, map[string]answer{
			"loginctl terminate-user": {status: 1},
			"loginctl kill-user":      {status: status},
			"pkill":                   {status: 1},
			"pgrep":                   {status: 1},
		})
		left, err := h.EndSessions(25042)
		if (err != nil) != fails || left != fails {
			t.Errorf("kill-user status %d: left %v, err %v", status, left, err)
		}
	}
}
