//go:build !unix && !windows

package localfile

import (
	"errors"
	"os"
)

var errUnsupported = errors.New("files private to their owner are not supported on this system")

// PrivateDir refuses: there is no way here to keep a directory private.
func PrivateDir(string) error { return errUnsupported }

// CreatePrivate refuses: there is no way here to keep a file private.
func CreatePrivate(string) (*os.File, error) { return nil, errUnsupported }

// CheckPrivate refuses: there is no way here to tell who may read a file.
func CheckPrivate(*os.File) error { return errUnsupported }

// Lock refuses: without a file lock, two commands at once could undo each
// other's work.
func Lock(*os.File) error {
	return errors.New("file locks are not supported on this system")
}

// Unlock does nothing, since Lock took no lock.
func Unlock(*os.File) error { return nil }

// SyncDir does nothing here.
func SyncDir(string) error { return nil }

// OpenNoFollow refuses: there is no way here to open a file without
// following a link.
func OpenNoFollow(string) (*os.File, error) { return nil, errUnsupported }
