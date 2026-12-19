package system_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/osrelease"
)

func TestSetupFiles(t *testing.T) {
	h, _, dir := newHost(t, nil)
	if _, err := h.Stat("/etc/bunkhouse"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing path: %v", err)
	}
	if err := h.MakeDir("/etc/bunkhouse", 0o700); err == nil {
		t.Error("made a directory whose parent is missing")
	}
	for _, d := range []string{"/etc", "/etc/bunkhouse"} {
		if err := h.MakeDir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Again, with another mode: the mode is set on the existing one.
	if err := h.MakeDir("/etc/bunkhouse", 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := h.Stat("/etc/bunkhouse")
	if err != nil || !info.Mode.IsDir() || info.Mode.Perm() != 0o700 || info.UID != uint32(os.Getuid()) {
		t.Errorf("the directory %+v %v", info, err)
	}

	if err := h.WriteFile("/etc/bunkhouse/agent.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteFile("/etc/bunkhouse/agent.json", []byte(`{"a":1}`), 0o640); err != nil {
		t.Fatal(err)
	}
	info, err = h.Stat("/etc/bunkhouse/agent.json")
	if err != nil || !info.Mode.IsRegular() || info.Mode.Perm() != 0o640 {
		t.Errorf("the file %+v %v", info, err)
	}
	if b, _ := h.ReadFile("/etc/bunkhouse/agent.json"); string(b) != `{"a":1}` {
		t.Errorf("read back %q", b)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "etc/bunkhouse"))
	if len(entries) != 1 {
		t.Errorf("left behind %v", entries)
	}
	if err := h.WriteFile("/etc/missing/x", nil, 0o644); err == nil {
		t.Error("wrote into a missing directory")
	}
	if err := h.MakeDir("/etc/bunkhouse/agent.json", 0o755); err == nil {
		t.Error("made a directory over a file")
	}
	if err := os.Symlink("/tmp", filepath.Join(dir, "etc/link")); err != nil {
		t.Fatal(err)
	}
	if err := h.MakeDir("/etc/link", 0o755); err == nil {
		t.Error("took a symbolic link for a directory")
	}
	if info, err := h.Stat("/etc/link"); err != nil || info.Mode&fs.ModeSymlink == 0 {
		t.Errorf("the link %+v %v", info, err)
	}

	if err := h.Remove("/etc/bunkhouse/agent.json"); err != nil {
		t.Fatal(err)
	}
	if err := h.Remove("/etc/bunkhouse/agent.json"); err != nil {
		t.Errorf("removing a missing file: %v", err)
	}
	if err := h.WriteFile("/etc/bunkhouse/key", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.RemoveAll("/etc/bunkhouse"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Stat("/etc/bunkhouse"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the tree is still there: %v", err)
	}
	if err := h.RemoveAll("/etc/bunkhouse"); err != nil {
		t.Errorf("removing a missing tree: %v", err)
	}
	if err := h.RemoveAll("/"); err == nil {
		t.Error("removed the root")
	}
	for _, bad := range []string{"relative", "/a/../b"} {
		if _, err := h.Stat(bad); err == nil {
			t.Errorf("examined %s", bad)
		}
		if err := h.WriteFile(bad, nil, 0o644); err == nil {
			t.Errorf("wrote %s", bad)
		}
		if err := h.Remove(bad); err == nil {
			t.Errorf("removed %s", bad)
		}
		if err := h.MakeDir(bad, 0o755); err == nil {
			t.Errorf("made %s", bad)
		}
		if err := h.RemoveAll(bad); err == nil {
			t.Errorf("removed the tree %s", bad)
		}
	}
}

func TestSetupPrograms(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{
		"useradd":                  {},
		"userdel":                  {out: "userdel: user x does not exist\n", status: 6},
		"sh -c exec sshd":          {out: "line 3: Bad configuration option\n", status: 255},
		"systemctl is-active":      {status: 3},
		"systemctl daemon-reload":  {},
		"systemctl try-reload-or-": {},
	})
	if err := h.AddSystemUser("_bunkhouse-keys"); err != nil {
		t.Fatal(err)
	}
	if err := h.RemoveSystemUser("x"); err == nil {
		t.Error("a failed userdel passed")
	}
	if _, _, err := h.SSHD("-t"); err == nil {
		t.Error("sshd ran without /run")
	}
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, status, err := h.SSHD("-t")
	if err != nil || status != 255 || string(out) != "line 3: Bad configuration option\n" {
		t.Errorf("sshd -t: %q %d %v", out, status, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "run/sshd")); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("/run/sshd: %v %v", info, err)
	}

	// No systemd: Systemctl refuses, and ReloadSSH signals the listener
	// named in /run/sshd.pid if there is one.
	if _, err := h.Systemctl("daemon-reload", ""); err == nil {
		t.Error("systemctl ran without systemd")
	}
	if err := h.ReloadSSH(); err != nil {
		t.Errorf("no sshd to reload: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run/sshd.pid"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := h.ReloadSSH(); err == nil {
		t.Error("signalled process 1")
	}
	// A process number that no process has is an sshd that is gone.
	if err := os.WriteFile(filepath.Join(dir, "run/sshd.pid"), []byte(strconv.Itoa(1<<22+12345)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := h.ReloadSSH(); err != nil {
		t.Errorf("an sshd that is gone: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(dir, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	if status, err := h.Systemctl("is-active", "bunkhoused.service"); err != nil || status != 3 {
		t.Errorf("is-active: %d %v", status, err)
	}
	if status, err := h.Systemctl("daemon-reload", ""); err != nil || status != 0 {
		t.Errorf("daemon-reload: %d %v", status, err)
	}
	if err := h.ReloadSSH(); err != nil {
		t.Errorf("reload with systemd: %v", err)
	}
	want := []string{
		"useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment Bunkhouse key lookup _bunkhouse-keys",
		"userdel x",
		`sh -c exec sshd "$@" 2>&1 sshd -t`,
		"systemctl is-active bunkhoused.service",
		"systemctl daemon-reload",
		"systemctl try-reload-or-restart ssh.service",
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}
}

// On the RHEL family sshd needs no /run/sshd, and its service is
// sshd.service.
func TestSetupProgramsRHEL(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{
		"sh -c exec sshd":          {},
		"systemctl try-reload-or-": {},
	})
	for _, d := range []string{"etc", "run/systemd/system"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "etc/os-release"), []byte("NAME=\"AlmaLinux\"\nVERSION_ID=\"9.7\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, status, err := h.SSHD("-T"); err != nil || status != 0 {
		t.Errorf("sshd -T: %d %v", status, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "run/sshd")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("/run/sshd on the RHEL family: %v", err)
	}
	if err := h.ReloadSSH(); err != nil {
		t.Fatal(err)
	}
	if want := []string{`sh -c exec sshd "$@" 2>&1 sshd -T`, "systemctl try-reload-or-restart sshd.service"}; !slices.Equal(r.calls, want) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}
}

func TestSetupSudoPrograms(t *testing.T) {
	h, r, _ := newHost(t, map[string]answer{
		"update-alternatives --query sudo":                          {out: "Name: sudo\nStatus: auto\n"},
		"update-alternatives --query other":                         {out: "update-alternatives: error: no alternatives for other\n", status: 2},
		"sh -c exec \"$0\" -c 2>&1 /usr/sbin/visudo.ws":             {out: "/etc/sudoers.d/x:1:1: syntax error\n", status: 1},
		"dpkg-query --show --showformat=${db:Status-Abbrev} sudo":   {out: "rc \n"},
		"dpkg-query --show --showformat=${db:Status-Abbrev} nosuch": {status: 1},
		"sh -c exec env DEBIAN_FRONTEND":                            {out: "Reading package lists...\nE: Unable to locate package nosuch\n", status: 100},
		"sh -c exec env SUDO_FORCE_REMOVE":                          {},
	})
	if out, found, err := h.Alternatives("sudo"); err != nil || !found || string(out) != "Name: sudo\nStatus: auto\n" {
		t.Errorf("sudo: %q %v %v", out, found, err)
	}
	if _, found, err := h.Alternatives("other"); err != nil || found {
		t.Errorf("other: %v %v", found, err)
	}
	if err := h.SetAlternative("sudo", "/usr/bin/sudo.ws"); err != nil {
		t.Fatal(err)
	}
	if err := h.SetAlternative("sudo", ""); err != nil {
		t.Fatal(err)
	}
	if out, ok, err := h.CheckSudoers("/usr/sbin/visudo.ws"); err != nil || ok || string(out) != "/etc/sudoers.d/x:1:1: syntax error\n" {
		t.Errorf("visudo: %q %v %v", out, ok, err)
	}
	if st, err := h.PackageState("sudo"); err != nil || st != "rc" {
		t.Errorf("sudo: %q %v", st, err)
	}
	if st, err := h.PackageState("nosuch"); err != nil || st != "" {
		t.Errorf("nosuch: %q %v", st, err)
	}
	if _, err := h.InstallPackage("nosuch"); err == nil || !strings.Contains(err.Error(), "E: Unable to locate package nosuch") {
		t.Errorf("install: %v", err)
	}
	if err := h.RemovePackage("sudo", true); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func() error{
		func() error { return h.SetAlternative("-x", "") },
		func() error { return h.SetAlternative("sudo", "relative") },
		func() error { _, _, err := h.CheckSudoers("visudo"); return err },
		func() error { _, err := h.PackageState("--all"); return err },
		func() error { _, err := h.InstallPackage("Sudo"); return err },
		func() error { return h.RemovePackage("a b", false) },
	} {
		if bad() == nil {
			t.Error("a bad argument passed")
		}
	}
	want := []string{
		"update-alternatives --query sudo",
		"update-alternatives --query other",
		"update-alternatives --set sudo /usr/bin/sudo.ws",
		"update-alternatives --auto sudo",
		`sh -c exec "$0" -c 2>&1 /usr/sbin/visudo.ws`,
		"dpkg-query --show --showformat=${db:Status-Abbrev} sudo",
		"dpkg-query --show --showformat=${db:Status-Abbrev} nosuch",
		`sh -c exec env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends --no-remove "$0" 2>&1 nosuch`,
		`sh -c exec env SUDO_FORCE_REMOVE=yes dpkg "$0" "$1" 2>&1 --purge sudo`,
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}
}

// On a host of the RHEL family the package manager is rpm and dnf: rpm
// knows a package as installed ("ii") or not (""), and removing is rpm -e
// whether or not purge is asked.
func TestSetupPackagesRPM(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{
		"rpm -q --quiet sudo":   {},
		"rpm -q --quiet nosuch": {status: 1},
		"sh -c exec dnf":        {out: "Error: Unable to find a match: nosuch\n", status: 1},
		"sh -c exec rpm -e":     {},
	})
	os.MkdirAll(filepath.Join(dir, "etc"), 0o755)
	os.WriteFile(filepath.Join(dir, "etc/os-release"), []byte("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.9\"\n"), 0o644)
	if f := h.Family(); f != osrelease.RHEL {
		t.Fatalf("family %q", f)
	}
	if st, err := h.PackageState("sudo"); err != nil || st != "ii" {
		t.Errorf("sudo: %q %v", st, err)
	}
	if st, err := h.PackageState("nosuch"); err != nil || st != "" {
		t.Errorf("nosuch: %q %v", st, err)
	}
	if _, err := h.InstallPackage("nosuch"); err == nil || !strings.Contains(err.Error(), "Unable to find a match: nosuch") {
		t.Errorf("install: %v", err)
	}
	for _, purge := range []bool{false, true} {
		if err := h.RemovePackage("sudo", purge); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"rpm -q --quiet sudo",
		"rpm -q --quiet nosuch",
		`sh -c exec dnf install -y -q --setopt=install_weak_deps=False "$0" 2>&1 nosuch`,
		`sh -c exec rpm -e "$0" 2>&1 sudo`,
		`sh -c exec rpm -e "$0" 2>&1 sudo`,
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("ran\n%q\nwant\n%q", r.calls, want)
	}
}

// InstallPackage runs apt-get with Install where it is set, and nothing
// else does; ExecFor's limit is the one it is given.
func TestInstallRunner(t *testing.T) {
	h, r, _ := newHost(t, nil)
	installs := &runner{}
	h.Install = installs.run
	if _, err := h.InstallPackage("sudo"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.PackageState("sudo"); err != nil {
		t.Fatal(err)
	}
	if len(installs.calls) != 1 || !strings.Contains(installs.calls[0], "apt-get install") || len(r.calls) != 1 || strings.Contains(r.calls[0], "apt-get") {
		t.Errorf("install ran %q, run ran %q", installs.calls, r.calls)
	}

	if _, _, err := system.ExecFor(50*time.Millisecond)("sleep", "2"); err == nil {
		t.Error("a 2 s program finished within a 50 ms limit")
	}
	if _, status, err := system.ExecFor(10*time.Second)("sleep", "0.1"); err != nil || status != 0 {
		t.Errorf("within the limit: %d %v", status, err)
	}
}
