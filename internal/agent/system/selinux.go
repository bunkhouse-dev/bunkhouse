package system

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// SELinux keeps a label on every file, and a confined program reads only
// files whose label its policy names. The RHEL family runs it enforcing.
// The agent runs unconfined, and a file it makes gets the label of the
// directory it is made in, which for a home or a file of /etc is not the
// one policy expects. So the agent gives what it makes the label policy
// says for its path (Relabel), and a file it replaces keeps the label it
// had (keepLabel). Without SELinux both do nothing.

// selinuxEnforce is where the kernel shows SELinux's mode; it is there
// only when SELinux is enabled.
const selinuxEnforce = "/sys/fs/selinux/enforce"

// labelAttr is the extended attribute that holds a file's label. The
// tests use a user attribute in its place, which needs no SELinux.
var labelAttr = "security.selinux"

// SELinuxEnabled reports whether SELinux is enabled on the host, in
// enforcing or permissive mode.
func (h Host) SELinuxEnabled() bool {
	p, err := h.path(selinuxEnforce)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// Relabel gives path, and with recursive everything below it, the label
// that the host's policy says for its path, with restorecon, when SELinux
// is enabled. restorecon does not follow symbolic links.
//
// The agent may be replacing files in the tree as restorecon walks it, by
// writing a new file and renaming it over the old one: restorecon then
// fails on a file it listed that is gone by the time it labels it. It
// labels the rest all the same, and the new file has the old one's label
// (keepLabel), so Relabel runs it again, up to relabelTries times, while
// every complaint is of a file that is not there: a run that succeeds has
// labelled every file it found.
func (h Host) Relabel(path string, recursive bool) error {
	if !h.SELinuxEnabled() {
		return nil
	}
	p, err := h.path(path)
	if err != nil {
		return err
	}
	args := []string{"-c", `exec restorecon "$@" 2>&1`, "restorecon", p}
	if recursive {
		args = []string{"-c", `exec restorecon "$@" 2>&1`, "restorecon", "-R", p}
	}
	for try := 1; ; try++ {
		out, status, err := h.Run("sh", args...)
		if err != nil {
			return fmt.Errorf("system: restorecon %s: %w", path, err)
		}
		if status == 0 {
			return nil
		}
		if try == relabelTries || !onlyVanished(out) {
			return fmt.Errorf("system: restorecon %s exited with status %d: %s", path, status, lastLine(out))
		}
		time.Sleep(relabelPause)
	}
}

// relabelTries is how many times Relabel runs restorecon while it fails
// only on files that went away, and relabelPause the wait between runs.
var (
	relabelTries = 5
	relabelPause = 200 * time.Millisecond
)

// onlyVanished reports whether restorecon complained of something, and
// only of files that were not there when it came to label them.
func onlyVanished(out []byte) bool {
	vanished := false
	for line := range strings.SplitSeq(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasSuffix(line, ": No such file or directory") {
			return false
		}
		vanished = true
	}
	return vanished
}

// SELinuxModule reports whether SELinux is enabled, and if it is, whether
// semodule -l lists the policy module name.
func (h Host) SELinuxModule(name string) (enabled, loaded bool, err error) {
	if !h.SELinuxEnabled() {
		return false, false, nil
	}
	out, status, err := h.Run("semodule", "-l")
	if err != nil {
		return true, false, fmt.Errorf("system: semodule -l: %w", err)
	}
	if status != 0 {
		return true, false, fmt.Errorf("system: semodule -l exited with status %d: %s", status, lastLine(out))
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == name {
			return true, true, nil
		}
	}
	return true, false, nil
}

// keepLabel gives the open file tmp, which is about to replace the file at
// old, old's label. A file system without labels, or an old file that is
// not there, leaves tmp as it is.
func keepLabel(old string, tmp *os.File) error {
	buf := make([]byte, 1024)
	n, err := unix.Lgetxattr(old, labelAttr, buf)
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP):
		return nil
	case err != nil:
		return &os.PathError{Op: "getxattr", Path: old, Err: err}
	}
	if err := unix.Fsetxattr(int(tmp.Fd()), labelAttr, buf[:n], 0); err != nil && !errors.Is(err, unix.ENOTSUP) {
		return &os.PathError{Op: "setxattr", Path: tmp.Name(), Err: err}
	}
	return nil
}
