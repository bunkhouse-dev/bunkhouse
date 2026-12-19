package system

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// LimitsDir is where the agent keeps the per-person limits: systemd's unit
// directory in /etc, so that a limit holds from boot. C3, "Per-person
// limits".
const LimitsDir = "/etc/systemd/system"

// LimitsName is the name of the agent's drop-in in a user slice's drop-in
// directory. It sorts after the 10-defaults.conf that systemd ships for
// every user slice.
const LimitsName = "50-bunkhouse.conf"

// The UIDs whose slices may hold the agent's drop-in: those of normal
// accounts, C1's 10000-24999.
const (
	MinLimitsUID = 10000
	MaxLimitsUID = 24999
)

// SliceDir is the name of the drop-in directory of the user slice of uid.
func SliceDir(uid uint32) string { return "user-" + strconv.FormatUint(uint64(uid), 10) + ".slice.d" }

// limitsUID reports whether the agent keeps limits for uid.
func limitsUID(uid uint32) bool { return uid >= MinLimitsUID && uid <= MaxLimitsUID }

// sliceUID returns the UID of a directory named by SliceDir, and false for
// any other name or a UID outside MinLimitsUID-MaxLimitsUID.
func sliceUID(name string) (uint32, bool) {
	rest, ok := strings.CutPrefix(name, "user-")
	if !ok {
		return 0, false
	}
	digits, ok := strings.CutSuffix(rest, ".slice.d")
	if !ok || digits == "" || digits[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(digits, 10, 32)
	if err != nil || !limitsUID(uint32(n)) {
		return 0, false
	}
	return uint32(n), true
}

// limitsTop returns LimitsDir under the root after checking it: a
// directory, not a link, owned by the agent's user and writable by nobody
// else.
func (h Host) limitsTop() (string, error) {
	if !h.systemd() {
		return "", errors.New("system: systemd is not running on this host")
	}
	top, err := h.path(LimitsDir)
	if err != nil {
		return "", err
	}
	if err := ownDir(top, LimitsDir); err != nil {
		return "", err
	}
	return top, nil
}

// WriteLimits writes the drop-in to a new file beside the old one, whose
// name starts with a dot and so is never read by systemd; flushes it,
// renames it over the old one and flushes the directory. The slice's
// drop-in directory is made, mode 0755, when it is missing.
func (h Host) WriteLimits(uid uint32, content []byte) (err error) {
	if !limitsUID(uid) {
		return fmt.Errorf("system: no limits for UID %d", uid)
	}
	top, err := h.limitsTop()
	if err != nil {
		return err
	}
	dir := filepath.Join(top, SliceDir(uid))
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			return err
		}
		if err := syncDir(top); err != nil {
			return err
		}
	}
	if err := ownDir(dir, LimitsDir+"/"+SliceDir(uid)); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+LimitsName+".new")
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
	if err = os.Rename(tmp, filepath.Join(dir, LimitsName)); err != nil {
		return err
	}
	return syncDir(dir)
}

// RemoveLimits removes the drop-in of uid and flushes the directory, and
// then removes the directory if nothing else is in it. A drop-in that is
// not there, and a host without systemd, are not errors.
func (h Host) RemoveLimits(uid uint32) error {
	if !limitsUID(uid) {
		return fmt.Errorf("system: no limits for UID %d", uid)
	}
	if !h.systemd() {
		return nil
	}
	top, err := h.limitsTop()
	if err != nil {
		return err
	}
	dir := filepath.Join(top, SliceDir(uid))
	if err := ownDir(dir, LimitsDir+"/"+SliceDir(uid)); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, LimitsName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	// A directory that still holds something is left.
	if err := os.Remove(dir); err == nil {
		return syncDir(top)
	}
	return nil
}

// Limits returns, by UID, the content of every drop-in named LimitsName in
// a directory of LimitsDir named by SliceDir with a UID in
// MinLimitsUID-MaxLimitsUID. A host without systemd has none.
func (h Host) Limits() (map[uint32][]byte, error) {
	if !h.systemd() {
		return nil, nil
	}
	top, err := h.path(LimitsDir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(top)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[uint32][]byte{}
	for _, e := range entries {
		uid, ok := sliceUID(e.Name())
		if !ok || !e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(top, e.Name(), LimitsName))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[uid] = b
	}
	return out, nil
}
