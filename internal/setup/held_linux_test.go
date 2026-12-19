package setup

import (
	"os"
	"path/filepath"
	"strings"
)

// heldIn lists what this process holds in dir or under it: its working
// directory, and each file or directory it has open. On Windows any of them
// keeps dir from being removed. Linux tells it, in /proc/self; ok is false
// where it cannot be told.
func heldIn(dir string) (held []string, ok bool) {
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	under := func(path string) bool {
		path = strings.TrimSuffix(path, " (deleted)")
		return path == dir || strings.HasPrefix(path, dir+string(filepath.Separator))
	}
	if cwd, err := os.Readlink("/proc/self/cwd"); err == nil && under(cwd) {
		held = append(held, "the working directory, "+cwd)
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, false
	}
	for _, fd := range fds {
		if target, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil && under(target) {
			held = append(held, "descriptor "+fd.Name()+", "+target)
		}
	}
	return held, true
}
