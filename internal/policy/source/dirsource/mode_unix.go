//go:build !windows

package dirsource

import (
	"io/fs"
	"syscall"
)

// nonblock opens a named pipe without waiting for a writer.
const nonblock = syscall.O_NONBLOCK

// indexModes is nil: the file system has the executable bit.
func indexModes(string) map[string]bool { return nil }

// executable is the file's own executable bit.
func (d *Dir) executable(_ string, info fs.FileInfo) (exec, unknown bool) {
	return info.Mode().Perm()&0o111 != 0, false
}
