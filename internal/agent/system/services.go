package system

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// DropInDir is where the agent writes its drop-ins: systemd's runtime unit
// directory, which is on /run and so empty after a reboot. C3, "Services".
const DropInDir = "/run/systemd/system"

// The name of a drop-in is DropInPrefix, the secret's name and
// DropInSuffix.
const (
	DropInPrefix = "bunkhouse-secret-"
	DropInSuffix = ".conf"
)

// DropInName is the name of the drop-in that hands the secret to a unit.
func DropInName(secret string) string { return DropInPrefix + secret + DropInSuffix }

// BootIDPath is where the kernel gives the ID of the current boot.
const BootIDPath = "/proc/sys/kernel/random/boot_id"

// unitPattern is C1's pattern of a unit name in services.
var unitPattern = regexp.MustCompile(`^[A-Za-z0-9:_.@-]{1,200}\.service$`)

// UnitName reports whether unit is a name C1 allows in services that is
// also safe as a path element and as an argument: it does not start with a
// dot or a dash.
func UnitName(unit string) bool {
	return unitPattern.MatchString(unit) && !strings.HasPrefix(unit, ".") && !strings.HasPrefix(unit, "-")
}

// SystemdRunning reports whether DropInDir is a directory, which is how
// systemd's own sd_booted tells a host that systemd runs. The agent never
// creates it: on another host it would make programs believe systemd runs.
func (h Host) SystemdRunning() bool { return h.systemd() }

// ownDir checks that the directory at p, the host path host, is a
// directory and not a symbolic link, owned by the agent's user and
// writable by nobody else.
func ownDir(p, host string) error {
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.IsDir():
		return fmt.Errorf("system: %s is not a directory", host)
	case !ok || int(st.Uid) != os.Geteuid():
		return fmt.Errorf("system: %s is not owned by the agent's user", host)
	case info.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("system: %s is writable by others than its owner", host)
	}
	return nil
}

// unitDir returns the drop-in directory of unit under the root, after
// checking DropInDir and, when it is there, the unit's directory with
// ownDir. With create, a missing unit directory is made; without, a missing
// one is reported as fs.ErrNotExist.
func (h Host) unitDir(unit string, create bool) (string, error) {
	if !UnitName(unit) {
		return "", fmt.Errorf("system: not a unit name: %q", unit)
	}
	if !h.systemd() {
		return "", errors.New("system: systemd is not running on this host")
	}
	top, err := h.path(DropInDir)
	if err != nil {
		return "", err
	}
	if err := ownDir(top, DropInDir); err != nil {
		return "", err
	}
	host := DropInDir + "/" + unit + ".d"
	dir := filepath.Join(top, unit+".d")
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) && create {
		if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			return "", err
		}
	}
	if err := ownDir(dir, host); err != nil {
		return "", err
	}
	return dir, nil
}

// WriteDropIn writes the drop-in to a new file beside the old one, whose
// name starts with a dot and does not end in DropInSuffix, so systemd never
// reads it; flushes it, renames it over the old one and flushes the
// directory.
func (h Host) WriteDropIn(unit, secret string, content []byte) (err error) {
	if !secretName(secret) {
		return fmt.Errorf("system: not a secret name: %q", secret)
	}
	dir, err := h.unitDir(unit, true)
	if err != nil {
		return err
	}
	name := DropInName(secret)
	tmp := filepath.Join(dir, "."+name+".new")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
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
	if err = f.Chmod(0o644); err != nil {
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

// RemoveDropIn removes the drop-in and flushes the directory, and then
// removes the unit's drop-in directory if nothing else is in it. A host
// without systemd has no drop-in.
func (h Host) RemoveDropIn(unit, secret string) error {
	if !secretName(secret) {
		return fmt.Errorf("system: not a secret name: %q", secret)
	}
	if !h.systemd() {
		return nil
	}
	dir, err := h.unitDir(unit, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, DropInName(secret))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	// A directory that still holds something is left.
	if err := os.Remove(dir); err == nil {
		return syncDir(filepath.Dir(dir))
	}
	return nil
}

// DropIns reads the directories in DropInDir whose names end in
// ".service.d", and lists the secrets of the drop-ins there whose names
// start with DropInPrefix and end in DropInSuffix. A host without systemd
// has none.
func (h Host) DropIns() (map[string][]string, error) {
	if !h.systemd() {
		return nil, nil
	}
	top, err := h.path(DropInDir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(top)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, e := range entries {
		unit, ok := strings.CutSuffix(e.Name(), ".d")
		if !ok || !e.IsDir() || !UnitName(unit) {
			continue
		}
		files, err := os.ReadDir(filepath.Join(top, e.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			rest, ok := strings.CutPrefix(f.Name(), DropInPrefix)
			if !ok {
				continue
			}
			if secret, ok := strings.CutSuffix(rest, DropInSuffix); ok && secretName(secret) {
				out[unit] = append(out[unit], secret)
			}
		}
	}
	return out, nil
}

// systemctl runs systemctl with args and fails unless it exits with 0.
func (h Host) systemctl(args ...string) ([]byte, error) {
	if !h.systemd() {
		return nil, errors.New("system: systemd is not running on this host")
	}
	out, status, err := h.Run("systemctl", args...)
	if err != nil {
		return nil, err
	}
	if status != 0 {
		return nil, fmt.Errorf("system: systemctl %s exited with status %d: %s", strings.Join(args, " "), status, lastLine(out))
	}
	return out, nil
}

// DaemonReload runs `systemctl daemon-reload`.
func (h Host) DaemonReload() error {
	_, err := h.systemctl("daemon-reload")
	return err
}

// UnitStatus runs `systemctl show` for the unit's LoadState, ActiveState and
// InactiveExitTimestampMonotonic. A unit the host does not have is
// "not-found" and inactive, and not an error.
func (h Host) UnitStatus(unit string) (UnitStatus, error) {
	if !UnitName(unit) {
		return UnitStatus{}, fmt.Errorf("system: not a unit name: %q", unit)
	}
	out, err := h.systemctl("show", "--property=LoadState,ActiveState,InactiveExitTimestampMonotonic", "--", unit)
	if err != nil {
		return UnitStatus{}, err
	}
	var u UnitStatus
	for line := range strings.SplitSeq(string(out), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "LoadState":
			u.LoadState = value
		case "ActiveState":
			u.ActiveState = value
		case "InactiveExitTimestampMonotonic":
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return UnitStatus{}, fmt.Errorf("system: systemctl show %s: InactiveExitTimestampMonotonic=%q", unit, value)
			}
			u.Started = n
		}
	}
	if u.ActiveState == "" {
		return UnitStatus{}, fmt.Errorf("system: systemctl show %s gave no ActiveState", unit)
	}
	return u, nil
}

// TryRestart runs `systemctl try-restart`, which waits for the restart, for
// a minute at most (Exec).
func (h Host) TryRestart(unit string) error {
	if !UnitName(unit) {
		return fmt.Errorf("system: not a unit name: %q", unit)
	}
	_, err := h.systemctl("try-restart", "--", unit)
	return err
}

// Clock reads the boot ID from BootIDPath under the root and the monotonic
// clock, CLOCK_MONOTONIC, which systemd's monotonic timestamps are read
// from.
func (h Host) Clock() (string, uint64, error) {
	p, err := h.path(BootIDPath)
	if err != nil {
		return "", 0, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", 0, err
	}
	boot := strings.TrimSpace(string(b))
	if boot == "" {
		return "", 0, fmt.Errorf("system: %s is empty", BootIDPath)
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return "", 0, err
	}
	return boot, uint64(ts.Nano()) / 1000, nil
}
