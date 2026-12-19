package system

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"bunkhouse.io/internal/osrelease"
)

// Setup is what enrolling and unenrolling a host do to it, beyond what the
// running agent does: the files and directories that set the host up, the
// key lookup's system account, sshd and systemd. Every path is a host path,
// absolute. Host implements it, and so does fakesystem.Fake.
type Setup interface {
	// Stat describes the thing at path without following a symbolic link
	// in its last part. A missing path is an error that wraps
	// fs.ErrNotExist.
	Stat(path string) (FileInfo, error)

	// WriteFile makes content the file at path, owned by root with mode:
	// a file whose name starts with a dot, flushed, renamed over the old
	// one, and the directory flushed. The directory must exist.
	WriteFile(path string, content []byte, mode fs.FileMode) error

	// Remove removes the file at path. A file that is not there is not an
	// error.
	Remove(path string) error

	// MakeDir creates the directory at path if it is missing, and then
	// gives it to root with mode. Its parent must exist. Something at the
	// path that is not a directory, a symbolic link included, is an
	// error.
	MakeDir(path string, mode fs.FileMode) error

	// RemoveAll removes the directory at path and everything in it. A
	// directory that is not there is not an error.
	RemoveAll(path string) error

	// AddSystemUser creates a local system account named name with its
	// own group, no password, no home and a nologin shell.
	AddSystemUser(name string) error

	// RemoveSystemUser removes the local account name and its group.
	RemoveSystemUser(name string) error

	// SSHD runs sshd with args, as `sshd -t` and `sshd -T -C ...` are
	// run, and returns its standard output, with its standard error after
	// it, and its exit status.
	SSHD(args ...string) (out []byte, status int, err error)

	// ReloadSSH has a running sshd read its configuration again, and does
	// nothing when sshd is not running.
	ReloadSSH() error

	// Systemctl runs `systemctl <verb> <unit>`, or `systemctl <verb>`
	// when unit is "", and returns its exit status. It is an error when
	// systemd is not running on the host.
	Systemctl(verb, unit string) (status int, err error)

	// Alternatives returns what `update-alternatives --query <group>`
	// prints. found is false when the host has no such group.
	Alternatives(group string) (out []byte, found bool, err error)

	// SetAlternative runs `update-alternatives --set <group> <path>`, or
	// `update-alternatives --auto <group>` when path is "".
	SetAlternative(group, path string) error

	// CheckSudoers runs `<visudo> -c`, the visudo at that absolute path,
	// which checks every file that sudo reads. It returns what visudo
	// printed, its standard error included, and whether it passed.
	CheckSudoers(visudo string) (out []byte, ok bool, err error)

	// PackageState returns the status of the package name in dpkg's
	// short form, such as "ii" (installed) or "rc" (removed, its
	// configuration files left), and "" when the package manager knows no
	// such package. rpm knows only "ii" and "".
	PackageState(name string) (string, error)

	// InstallPackage installs the package name from the host's configured
	// package sources, without the packages it recommends and removing
	// none. It returns what the installer printed, for a failure.
	InstallPackage(name string) (out []byte, err error)

	// RemovePackage removes the package name, and with purge its
	// configuration files too (rpm removes them with the package). It
	// fails when another package needs it.
	RemovePackage(name string, purge bool) error

	// SELinuxModule reports whether SELinux is enabled on the host, in
	// enforcing or permissive mode, and if it is, whether the policy
	// module name is in the host's policy.
	SELinuxModule(name string) (enabled, loaded bool, err error)

	// Relabel gives path, and with recursive everything below it, the
	// label that the host's SELinux policy says for its path. Without
	// SELinux it does nothing.
	Relabel(path string, recursive bool) error
}

// FileInfo is what Stat tells of a file.
type FileInfo struct {
	// Mode holds the type bits and the permissions.
	Mode fs.FileMode
	UID  uint32
	GID  uint32
}

var _ Setup = Host{}

// Stat runs lstat.
func (h Host) Stat(path string) (FileInfo, error) {
	p, err := h.path(path)
	if err != nil {
		return FileInfo{}, err
	}
	info, err := os.Lstat(p)
	if err != nil {
		return FileInfo{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return FileInfo{}, fmt.Errorf("system: no owner for %s", path)
	}
	return FileInfo{Mode: info.Mode(), UID: st.Uid, GID: st.Gid}, nil
}

// WriteFile writes the file under a dot name in the same directory and
// renames it into place.
func (h Host) WriteFile(path string, content []byte, mode fs.FileMode) (err error) {
	p, err := h.path(path)
	if err != nil {
		return err
	}
	dir, name := filepath.Split(p)
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(content); err != nil {
		return err
	}
	if err = tmp.Chmod(mode.Perm()); err != nil {
		return err
	}
	if err = h.chownRoot(tmp.Name()); err != nil {
		return err
	}
	// A file of /etc may have a label of its own, such as /etc/zprofile's.
	if err = keepLabel(p, tmp); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	return syncDir(dir)
}

// chownRoot gives a path to root when the agent runs as root. A test that
// runs without root keeps its own UID, which is the owner its checks expect.
func (h Host) chownRoot(p string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return os.Lchown(p, 0, 0)
}

// Remove removes the file and flushes its directory.
func (h Host) Remove(path string) error {
	p, err := h.path(path)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncDir(filepath.Dir(p))
}

// MakeDir makes the directory and sets its owner and mode.
func (h Host) MakeDir(path string, mode fs.FileMode) error {
	p, err := h.path(path)
	if err != nil {
		return err
	}
	if err := os.Mkdir(p, mode.Perm()); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("system: %s is not a directory", path)
	}
	if err := h.chownRoot(p); err != nil {
		return err
	}
	return os.Chmod(p, mode.Perm())
}

// RemoveAll removes the tree.
func (h Host) RemoveAll(path string) error {
	p, err := h.path(path)
	if err != nil {
		return err
	}
	if p == h.Root.Prefix() {
		return errors.New("system: will not remove the root")
	}
	return os.RemoveAll(p)
}

// NologinShell is the shell of the system account AddSystemUser creates, and
// of a locked entry, where Debian and Ubuntu install it.
const NologinShell = "/usr/sbin/nologin"

// AddSystemUser runs useradd. --system takes the UID from the system range
// and leaves the password locked; the home, /nonexistent, is not created.
func (h Host) AddSystemUser(name string) error {
	return h.runOK("useradd", "--system", "--user-group", "--no-create-home",
		"--home-dir", "/nonexistent", "--shell", NologinShell, "--comment", "Bunkhouse key lookup", name)
}

// RemoveSystemUser runs userdel, which also removes the account's own
// group.
func (h Host) RemoveSystemUser(name string) error {
	return h.runOK("userdel", name)
}

func (h Host) runOK(name string, args ...string) error {
	out, status, err := h.Run(name, args...)
	if err != nil {
		return err
	}
	if status != 0 {
		return fmt.Errorf("system: %s %s exited with status %d: %s", name, strings.Join(args, " "), status, lastLine(out))
	}
	return nil
}

// SSHD runs sshd through sh, so that its standard error comes after its
// standard output and a refusal says why. On Debian and Ubuntu sshd will
// not even check its configuration without its privilege separation
// directory, /run/sshd, which systemd makes only when ssh.service starts:
// on Ubuntu 24.04 that is at the first connection, since a socket starts
// it. So SSHD makes the directory there as the service would, root's with
// mode 0755, when it is missing. The RHEL family's sshd uses
// /usr/share/empty.sshd, which its package ships.
func (h Host) SSHD(args ...string) ([]byte, int, error) {
	if h.Family() == osrelease.Debian {
		dir, err := h.path("/run/sshd")
		if err != nil {
			return nil, -1, err
		}
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return nil, -1, err
			}
		}
	}
	return h.Run("sh", append([]string{"-c", `exec sshd "$@" 2>&1`, "sshd"}, args...)...)
}

// ReloadSSH asks systemd to reload the ssh service when systemd runs the
// host, which on a host where sshd is started by its socket does nothing
// until a connection comes. The service is ssh.service on Debian and
// Ubuntu and sshd.service on the RHEL family. Without systemd it sends SIGHUP to the process
// that /run/sshd.pid names, the listener; never to every sshd, since the
// others are sessions. A reload that systemctl reports as failed is an
// error: the drop-in that closes managed logins is not in force.
func (h Host) ReloadSSH() error {
	if h.systemd() {
		unit := "ssh.service"
		if h.Family() == osrelease.RHEL {
			unit = "sshd.service"
		}
		status, err := h.Systemctl("try-reload-or-restart", unit)
		if err == nil && status != 0 {
			err = fmt.Errorf("system: systemctl try-reload-or-restart %s exited with status %d", unit, status)
		}
		return err
	}
	b, err := h.ReadFile("/run/sshd.pid")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return fmt.Errorf("system: /run/sshd.pid does not hold a process number")
	}
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// systemd reports whether systemd runs the host: sd_booted(3).
func (h Host) systemd() bool {
	p, err := h.path("/run/systemd/system")
	if err != nil {
		return false
	}
	info, err := os.Lstat(p)
	return err == nil && info.IsDir()
}

// Systemctl runs systemctl.
func (h Host) Systemctl(verb, unit string) (int, error) {
	if !h.systemd() {
		return -1, errors.New("system: systemd is not running on this host")
	}
	args := []string{verb}
	if unit != "" {
		args = append(args, unit)
	}
	_, status, err := h.Run("systemctl", args...)
	if errors.Is(err, exec.ErrNotFound) {
		return -1, errors.New("system: systemctl is not installed")
	}
	return status, err
}

// Alternatives runs update-alternatives --query. Its status 2 is "no
// alternatives for" the group.
func (h Host) Alternatives(group string) ([]byte, bool, error) {
	if !plainName(group) || strings.HasPrefix(group, "-") {
		return nil, false, fmt.Errorf("system: not an alternatives group: %q", group)
	}
	out, status, err := h.Run("update-alternatives", "--query", group)
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	case status == 2:
		return nil, false, nil
	case status != 0:
		return nil, false, fmt.Errorf("system: update-alternatives --query %s exited with status %d: %s", group, status, lastLine(out))
	}
	return out, true, nil
}

// SetAlternative runs update-alternatives --set or --auto.
func (h Host) SetAlternative(group, path string) error {
	if !plainName(group) || strings.HasPrefix(group, "-") {
		return fmt.Errorf("system: not an alternatives group: %q", group)
	}
	if path == "" {
		return h.runOK("update-alternatives", "--auto", group)
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("system: not an absolute path: %q", path)
	}
	return h.runOK("update-alternatives", "--set", group, path)
}

// CheckSudoers runs visudo through sh, so that its standard error, where
// it says what it refuses, comes after its standard output.
func (h Host) CheckSudoers(visudo string) ([]byte, bool, error) {
	if !filepath.IsAbs(visudo) || filepath.Clean(visudo) != visudo {
		return nil, false, fmt.Errorf("system: not an absolute path: %q", visudo)
	}
	out, status, err := h.Run("sh", "-c", `exec "$0" -c 2>&1`, visudo)
	if err != nil {
		return nil, false, err
	}
	return out, status == 0, nil
}

// PackageState asks the host's package manager (packages).
func (h Host) PackageState(name string) (string, error) {
	if !packageName(name) {
		return "", fmt.Errorf("system: not a package name: %q", name)
	}
	return h.packages().state(name)
}

// InstallPackage has the host's package manager install the package from
// the host's package sources.
func (h Host) InstallPackage(name string) ([]byte, error) {
	if !packageName(name) {
		return nil, fmt.Errorf("system: not a package name: %q", name)
	}
	return h.packages().install(name)
}

// RemovePackage has the host's package manager remove the package.
func (h Host) RemovePackage(name string, purge bool) error {
	if !packageName(name) {
		return fmt.Errorf("system: not a package name: %q", name)
	}
	return h.packages().remove(name, purge)
}

// packageName reports whether name is a Debian package name: lower-case
// letters, digits and + - . , at least two long, starting with a letter or
// digit.
func packageName(name string) bool {
	if len(name) < 2 {
		return false
	}
	for i, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}

// lastLine is the last line of b that is not empty.
func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return lines[len(lines)-1]
}
