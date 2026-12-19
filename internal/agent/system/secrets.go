package system

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The modes of the directories on the way to SecretsDir. SecretsDir is
// root's, and others may pass through it but not list it, so the names of
// the secrets a host has are not shown to its accounts; each account's view
// lists those it reads.
const (
	runDirMode     = 0o755
	SecretsDirMode = 0o711
)

// secretName reports whether name can be a file in SecretsDir: one path
// element, not hidden, which is where WriteSecret keeps its new files.
func secretName(name string) bool {
	return name != "" && !strings.HasPrefix(name, ".") && !strings.ContainsAny(name, "/\x00")
}

// secretsDir returns SecretsDir under the root after checking every
// directory from the root's /run down to it: each must be a directory and
// not a symbolic link, owned by the agent's user and writable by nobody
// else, so that nothing another user controls lies on the way to a secret.
// With create, missing ones are made, and SecretsDir is given
// SecretsDirMode when it has another; without, a missing one is reported
// as fs.ErrNotExist.
func (h Host) secretsDir(create bool) (string, error) {
	euid := os.Geteuid()
	var host string
	for part := range strings.SplitSeq(strings.TrimPrefix(SecretsDir, "/"), "/") {
		host += "/" + part
		last := host == SecretsDir
		mode := fs.FileMode(runDirMode)
		if last {
			mode = SecretsDirMode
		}
		p, err := h.path(host)
		if err != nil {
			return "", err
		}
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) && create {
			if err := os.Mkdir(p, mode); err != nil && !errors.Is(err, fs.ErrExist) {
				return "", err
			}
			if err := os.Chmod(p, mode); err != nil {
				return "", err
			}
			info, err = os.Lstat(p)
		}
		if err != nil {
			return "", err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		switch {
		case !info.IsDir():
			return "", fmt.Errorf("system: %s is not a directory", host)
		case !ok || int(st.Uid) != euid:
			return "", fmt.Errorf("system: %s is not owned by the agent's user", host)
		case info.Mode().Perm()&0o022 != 0:
			return "", fmt.Errorf("system: %s is writable by others than its owner", host)
		}
		if last {
			if create && info.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != SecretsDirMode {
				if err := os.Chmod(p, SecretsDirMode); err != nil {
					return "", err
				}
			}
			return p, nil
		}
	}
	return "", errors.New("system: no secrets directory")
}

// WriteSecret writes content to a new file beside the old one, mode 0400
// while it is written, flushes it, gives it to root and the group gid with
// mode 0440 (root's own group, mode 0400, when gid is 0), renames it over
// the old one and flushes the directory. A reader that opened the old file
// keeps the old inode. The new file's name starts with a dot, so ListSecrets
// does not list it, and one that an earlier write left behind is removed
// first.
func (h Host) WriteSecret(name string, content []byte, gid uint32) (err error) {
	if !secretName(name) {
		return fmt.Errorf("system: not a secret name: %q", name)
	}
	dir, err := h.secretsDir(true)
	if err != nil {
		return err
	}
	group, mode := int(gid), fs.FileMode(0o440)
	if gid == 0 {
		// root:root in production, where the agent runs as root.
		group, mode = os.Getegid(), 0o400
	}
	tmp := filepath.Join(dir, "."+name+".new")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o400)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(content); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Chown(os.Geteuid(), group); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}

// RemoveSecret removes the file and flushes the directory. A missing file,
// or a missing SecretsDir, is not an error.
func (h Host) RemoveSecret(name string) error {
	if !secretName(name) {
		return fmt.Errorf("system: not a secret name: %q", name)
	}
	dir, err := h.secretsDir(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, name)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncDir(dir)
}

// ListSecrets lists the names in SecretsDir, sorted, but not the new files
// WriteSecret writes, whose names start with a dot. A missing SecretsDir has
// none.
func (h Host) ListSecrets() ([]string, error) {
	dir, err := h.secretsDir(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// GIDHolders reads the credentials of every task of every process in /proc
// (the Gid line of /proc/<pid>/task/<tid>/status, with the real, effective,
// saved and file-system GIDs, and the Groups line with the supplementary
// ones) and returns, sorted by PID, each process with a task that holds
// gid. A process or task that ends during the scan is passed over: it holds
// nothing any more. So is a task that has exited and waits to be reaped,
// which holds a GID and can no longer use it. A process's UID is the real
// UID of a task that holds gid, one that is not root's when there is such a
// task, so that a process is treated as root's only when every task that
// holds the group is root's.
func (h Host) GIDHolders(gid uint32) ([]Proc, error) {
	procDir, err := h.path("/proc")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	want := strconv.FormatUint(uint64(gid), 10)
	var out []Proc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		tasks, err := os.ReadDir(filepath.Join(procDir, e.Name(), "task"))
		if gone(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		p := Proc{PID: pid}
		holds := false
		for _, t := range tasks {
			b, err := os.ReadFile(filepath.Join(procDir, e.Name(), "task", t.Name(), "status"))
			if gone(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			s, err := parseStatus(b)
			if err != nil {
				return nil, fmt.Errorf("system: /proc/%d/task/%s/status: %w", pid, t.Name(), err)
			}
			if s.dead || !slices.Contains(s.gids, want) {
				continue
			}
			if !holds || p.UID == 0 {
				p.UID, p.Name = s.uid, s.name
			}
			holds = true
		}
		if !holds {
			continue
		}
		start, err := h.startOf(pid)
		if gone(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		p.Start = start
		out = append(out, p)
	}
	return out, nil
}

// gone reports whether err says that a process or task has ended while it
// was being read.
func gone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// status is what GIDHolders reads of a task's status file.
type status struct {
	name string
	uid  uint32
	dead bool     // a zombie, or one that is being reaped
	gids []string // every GID of the Gid and Groups lines
}

// parseStatus reads the Name, State, Uid, Gid and Groups lines of a status
// file. A status file without a Uid or a Gid line is refused: the task's
// credentials would be unknown.
func parseStatus(b []byte) (status, error) {
	var s status
	var sawUID, sawGID bool
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		switch key {
		case "Name":
			s.name = strings.TrimSpace(value)
		case "State":
			s.dead = len(fields) > 0 && (fields[0] == "Z" || fields[0] == "X")
		case "Uid":
			if len(fields) != 4 {
				return status{}, errors.New("the Uid line does not have four IDs")
			}
			uid, err := strconv.ParseUint(fields[0], 10, 32)
			if err != nil {
				return status{}, fmt.Errorf("the Uid line: %w", err)
			}
			s.uid, sawUID = uint32(uid), true
		case "Gid":
			if len(fields) != 4 {
				return status{}, errors.New("the Gid line does not have four IDs")
			}
			s.gids, sawGID = append(s.gids, fields...), true
		case "Groups":
			s.gids = append(s.gids, fields...)
		}
	}
	if !sawUID || !sawGID {
		return status{}, errors.New("no Uid or no Gid line")
	}
	return s, nil
}

// startOf returns field 22 of /proc/<pid>/stat, when the process started,
// in clock ticks after boot. The fields are counted after the command name,
// which is in parentheses and may hold spaces and parentheses itself.
func (h Host) startOf(pid int) (uint64, error) {
	p, err := h.path("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, fmt.Errorf("system: /proc/%d/stat has no command name", pid)
	}
	// Field 3, the state, is the first after the name.
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 22-2 {
		return 0, fmt.Errorf("system: /proc/%d/stat has %d fields", pid, len(fields)+2)
	}
	return strconv.ParseUint(fields[22-3], 10, 64)
}

// Kill opens a pidfd for the process, which keeps naming that process from
// then on, checks that it started when p says, and sends SIGKILL through the
// pidfd. A process that has ended, or whose PID now names a process that
// started at another time, is left alone and is not an error. On a kernel
// without pidfds the start is checked and the signal sent by PID, which
// leaves the moment between the two for the PID to be reused.
func (h Host) Kill(p Proc) error {
	if p.PID <= 0 {
		return fmt.Errorf("system: not a process ID: %d", p.PID)
	}
	fd, err := unix.PidfdOpen(p.PID, 0)
	switch {
	case errors.Is(err, unix.ESRCH):
		return nil
	case errors.Is(err, unix.ENOSYS):
		if same, err := h.sameProcess(p); err != nil || !same {
			return err
		}
		if err := unix.Kill(p.PID, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("system: kill %d: %w", p.PID, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("system: pidfd_open %d: %w", p.PID, err)
	}
	defer unix.Close(fd)
	if same, err := h.sameProcess(p); err != nil || !same {
		return err
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("system: kill %d: %w", p.PID, err)
	}
	return nil
}

// sameProcess reports whether p's PID still names the process that started
// at p.Start. One that has ended is not.
func (h Host) sameProcess(p Proc) (bool, error) {
	start, err := h.startOf(p.PID)
	if gone(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return start == p.Start, nil
}
