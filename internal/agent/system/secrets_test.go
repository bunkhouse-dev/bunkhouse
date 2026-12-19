package system_test

import (
	"errors"
	"fmt"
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

func TestSecretFiles(t *testing.T) {
	h, _, dir := newHost(t, nil)
	secrets := filepath.Join(dir, "run/bunkhouse/secrets")
	// A group of the test's user, which it may give a file to; root may
	// give one to any group.
	gid := uint32(os.Getgid())
	if gid == 0 {
		gid = 40107
	}

	if names, err := h.ListSecrets(); err != nil || len(names) != 0 {
		t.Errorf("no directory: %v %v", names, err)
	}
	if err := h.RemoveSecret("hf-token"); err != nil {
		t.Errorf("remove with no directory: %v", err)
	}
	must(t, h.WriteSecret("hf-token", []byte("hf_one"), gid))
	must(t, h.WriteSecret("models-deploy-key", []byte("key"), 0))

	info, err := os.Lstat(secrets)
	if err != nil || info.Mode().Perm() != 0o711 || !info.IsDir() {
		t.Fatalf("the directory: %v %v", info, err)
	}
	check := func(name, content string, mode os.FileMode, group int) uint64 {
		t.Helper()
		p := filepath.Join(secrets, name)
		b, err := os.ReadFile(p)
		info, _ := os.Lstat(p)
		if err != nil || string(b) != content || info.Mode() != mode {
			t.Errorf("%s: %q %v %v", name, b, info.Mode(), err)
			return 0
		}
		st := info.Sys().(*syscall.Stat_t)
		if int(st.Uid) != os.Geteuid() || int(st.Gid) != group {
			t.Errorf("%s is owned by %d:%d", name, st.Uid, st.Gid)
		}
		return st.Ino
	}
	first := check("hf-token", "hf_one", 0o440, int(gid))
	check("models-deploy-key", "key", 0o400, os.Getegid())

	// A new value is a new inode; a new file an earlier write left
	// behind is removed first, and never listed.
	must(t, os.WriteFile(filepath.Join(secrets, ".hf-token.new"), []byte("old"), 0o600))
	must(t, h.WriteSecret("hf-token", []byte("hf_two"), gid))
	if second := check("hf-token", "hf_two", 0o440, int(gid)); second == first {
		t.Error("a new value was written into the same inode")
	}
	must(t, os.WriteFile(filepath.Join(secrets, ".other.new"), nil, 0o600))
	if names, err := h.ListSecrets(); err != nil || !slices.Equal(names, []string{"hf-token", "models-deploy-key"}) {
		t.Errorf("list: %v %v", names, err)
	}

	must(t, h.RemoveSecret("hf-token"))
	must(t, h.RemoveSecret("hf-token"))
	if _, err := os.Lstat(filepath.Join(secrets, "hf-token")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("removed: %v", err)
	}
	for _, bad := range []string{"", ".hidden", "../etc/shadow", "a/b"} {
		if h.WriteSecret(bad, nil, 0) == nil || h.RemoveSecret(bad) == nil {
			t.Errorf("name %q accepted", bad)
		}
	}

	// A directory that others may write, or a link on the way, is refused.
	must(t, os.Chmod(secrets, 0o733))
	if err := h.WriteSecret("hf-token", []byte("x"), gid); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("a directory others may write: %v", err)
	}
	must(t, os.Chmod(secrets, 0o700))
	must(t, h.WriteSecret("hf-token", []byte("x"), gid))
	if info, _ := os.Lstat(secrets); info.Mode().Perm() != 0o711 {
		t.Errorf("the directory's mode is %v", info.Mode())
	}
	must(t, os.RemoveAll(filepath.Join(dir, "run/bunkhouse")))
	must(t, os.Symlink(t.TempDir(), filepath.Join(dir, "run/bunkhouse")))
	if err := h.WriteSecret("hf-token", []byte("x"), gid); err == nil {
		t.Error("written through a link")
	}
	if _, err := h.ListSecrets(); err == nil {
		t.Error("listed through a link")
	}
}

// writeProc writes a /proc entry for pid: its stat with start, and a task
// for each status given.
func writeProc(t *testing.T, root string, pid int, start uint64, tasks map[int]string) {
	t.Helper()
	d := filepath.Join(root, "proc", fmt.Sprint(pid))
	must(t, os.MkdirAll(filepath.Join(d, "task"), 0o755))
	// A command name with a space and a parenthesis, as a process may
	// choose.
	stat := fmt.Sprintf("%d (a) b) S 1 %d %d 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 %d 1000 100", pid, pid, pid, start)
	must(t, os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644))
	for tid, s := range tasks {
		must(t, os.MkdirAll(filepath.Join(d, "task", fmt.Sprint(tid)), 0o755))
		if s != "" {
			must(t, os.WriteFile(filepath.Join(d, "task", fmt.Sprint(tid), "status"), []byte(s), 0o644))
		}
	}
}

func procStatus(name, state string, uid int, gids, groups string) string {
	return fmt.Sprintf("Name:\t%s\nUmask:\t0022\nState:\t%s\nTgid:\t1\nUid:\t%d\t%d\t%d\t%d\nGid:\t%s\nFDSize:\t64\nGroups:\t%s\n", name, state, uid, uid, uid, uid, gids, groups)
}

func TestGIDHolders(t *testing.T) {
	h, _, dir := newHost(t, nil)
	// 10 holds 40107 as a supplementary group; 11 does not hold it; 12
	// holds it and is a zombie; 13's second task holds it as its saved
	// GID; 14's task holds it and is root's while another task, also
	// holding it, is not; 15 vanished while it was read.
	writeProc(t, dir, 10, 1000, map[int]string{10: procStatus("bash", "S (sleeping)", 10042, "10042\t10042\t10042\t10042", "10042 40000 40107")})
	writeProc(t, dir, 11, 1100, map[int]string{11: procStatus("vim", "S (sleeping)", 10007, "10007\t10007\t10007\t10007", "10007 40000")})
	writeProc(t, dir, 12, 1200, map[int]string{12: procStatus("zombie", "Z (zombie)", 10007, "40107\t40107\t40107\t40107", "")})
	writeProc(t, dir, 13, 1300, map[int]string{
		13: procStatus("python3", "S (sleeping)", 10007, "10007\t10007\t10007\t10007", "10007"),
		16: procStatus("python3", "R (running)", 10007, "10007\t10007\t40107\t10007", "10007"),
	})
	writeProc(t, dir, 14, 1400, map[int]string{
		14: procStatus("sudo", "S (sleeping)", 0, "0\t0\t0\t40107", ""),
		17: procStatus("sudo", "S (sleeping)", 10007, "10007\t10007\t10007\t10007", "40107"),
	})
	writeProc(t, dir, 15, 1500, map[int]string{15: ""})
	must(t, os.MkdirAll(filepath.Join(dir, "proc/self"), 0o755))

	got, err := h.GIDHolders(40107)
	if err != nil {
		t.Fatal(err)
	}
	want := []system.Proc{
		{PID: 10, Start: 1000, UID: 10042, Name: "bash"},
		{PID: 13, Start: 1300, UID: 10007, Name: "python3"},
		{PID: 14, Start: 1400, UID: 10007, Name: "sudo"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("holders\n got %+v\nwant %+v", got, want)
	}

	// A status without its credentials is an error, not a process that
	// holds nothing.
	writeProc(t, dir, 18, 1800, map[int]string{18: "Name:\tx\nState:\tS\n"})
	if _, err := h.GIDHolders(40107); err == nil {
		t.Error("a status without Uid and Gid passed")
	}
}

// TestHostKill starts a process with a reader group's GID among its groups,
// finds it in the real /proc and ends it. It needs root, to start a process
// with other credentials.
func TestHostKill(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep program")
	}
	cmd := exec.Command(sleep, "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 12345, Gid: 12345, Groups: []uint32{45678}}}
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { cmd.Process.Kill() })

	h := system.Host{Root: paths.SystemRoot(), Run: system.Exec}
	got, err := h.GIDHolders(45678)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(got, func(p system.Proc) bool { return p.PID == cmd.Process.Pid })
	if i < 0 || got[i].UID != 12345 || got[i].Name != "sleep" || got[i].Start == 0 {
		t.Fatalf("holders %+v", got)
	}

	// A start that is not the process's is another process: left alone.
	other := got[i]
	other.Start++
	must(t, h.Kill(other))
	select {
	case err := <-done:
		t.Fatalf("killed by the wrong start: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	must(t, h.Kill(got[i]))
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not killed")
	}
	// It has ended: killing it again is not an error.
	must(t, h.Kill(got[i]))
}
