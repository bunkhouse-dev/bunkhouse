//go:build unix

package dirsync

import (
	"os"
	"syscall"
)

// limitAndExec sets this process's data limit (RLIMIT_DATA), the memory it
// can write to, and runs the
// program again with args and an empty environment, so that the Go runtime
// starts under the limit. It returns only when that fails.
func limitAndExec(n uint64, args []string) error {
	if err := syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: n, Max: n}); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, args, []string{})
}
