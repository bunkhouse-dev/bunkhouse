//go:build unix

package accountview

import (
	"fmt"
	"os"
	"syscall"
)

// openOwned opens path without following a symbolic link, and refuses a file
// that is not a regular file owned by owner or that anyone but its owner may
// write.
func openOwned(path string, owner uint32) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || st.Uid != owner || info.Mode().Perm()&0o022 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s must be a regular file owned by UID %d that nobody else may write", path, owner)
	}
	return f, nil
}
