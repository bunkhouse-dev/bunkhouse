package system

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Waiting for the lock of a shadow file: this many tries, this far apart.
const (
	shadowLockTries = 10
	shadowLockPause = 200 * time.Millisecond
)

// EditShadowFile edits the file under the lock that the shadow suite
// (useradd, usermod, newusers) takes on it, so that neither overwrites what
// the other wrote: a file named path+".lock" that holds its holder's PID,
// made as a hard link to a file of the holder's own, which only one holder
// can do. A lock whose holder is no longer running is taken over, as the
// suite does. The new content goes to a new file in the same directory with
// the old file's owner and mode (0644 for a new file), which is flushed and
// renamed over the old one, and the directory is flushed. A crash leaves the
// old file or the new one.
func (h Host) EditShadowFile(path string, edit func([]byte) ([]byte, error)) error {
	p, err := h.path(path)
	if err != nil {
		return err
	}
	unlock, err := lockShadowFile(p)
	if err != nil {
		return err
	}
	defer unlock()

	old, err := os.ReadFile(p)
	mode, owner := fs.FileMode(0o644), (*syscall.Stat_t)(nil)
	switch info, statErr := os.Lstat(p); {
	case statErr == nil && !info.Mode().IsRegular():
		return fmt.Errorf("system: %s is not a regular file", path)
	case statErr == nil:
		mode = info.Mode().Perm()
		owner, _ = info.Sys().(*syscall.Stat_t)
	case errors.Is(statErr, fs.ErrNotExist):
		old, err = nil, nil
	default:
		return statErr
	}
	if err != nil {
		return err
	}
	next, err := edit(old)
	if err != nil {
		return err
	}
	if bytes.Equal(next, old) {
		return nil
	}
	dir := filepath.Dir(p)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(p)+".bunkhouse-*")
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(next); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if owner != nil {
		if err := tmp.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
			return err
		}
	}
	if err := keepLabel(p, tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	renamed = true
	return syncDir(dir)
}

// lockShadowFile takes the shadow suite's lock on the file p and returns
// what releases it.
func lockShadowFile(p string) (unlock func(), err error) {
	lock := p + ".lock"
	own := p + "." + strconv.Itoa(os.Getpid())
	for try := 0; try < shadowLockTries; try++ {
		if try > 0 {
			time.Sleep(shadowLockPause)
		}
		os.Remove(own)
		f, err := os.OpenFile(own, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		_, werr := f.WriteString(strconv.Itoa(os.Getpid()))
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(own)
			return nil, werr
		}
		err = os.Link(own, lock)
		os.Remove(own)
		if err == nil {
			return func() { os.Remove(lock) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		if stale(lock) {
			os.Remove(lock)
		}
	}
	return nil, fmt.Errorf("system: %s is locked by another program; the edit is tried again at the next reconcile", p)
}

// stale reports whether the lock file names a process that is not running,
// or no process at all.
func stale(lock string) bool {
	b, err := os.ReadFile(lock)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return true
	}
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}
