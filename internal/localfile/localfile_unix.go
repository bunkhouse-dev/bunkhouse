//go:build unix

package localfile

import (
	"fmt"
	"os"
	"syscall"
)

// PrivateDir makes dir, with any parent it lacks, and gives dir mode 0700.
func PrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// CreatePrivate creates name, which must not exist, with mode 0600, for
// reading and writing.
func CreatePrivate(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

// CheckPrivate returns nil when nobody but the owner of f may read or write
// it, and otherwise an error that says how to make it so.
func CheckPrivate(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s can be read or written by others (mode %04o): run chmod 600 %s", f.Name(), perm, f.Name())
	}
	return nil
}

// Lock takes an exclusive lock on f and waits for it. The lock goes with
// the open file, so it is released if the process dies.
func Lock(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			return err
		}
	}
}

// Unlock releases the lock that Lock took.
func Unlock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// SyncDir flushes dir's entries to disk, so that a file just renamed into
// it is there after a crash.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// OpenNoFollow opens a file for reading without following a symbolic link
// at its last element, and without blocking on a FIFO.
func OpenNoFollow(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
