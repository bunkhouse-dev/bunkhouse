package dirsource

import (
	"bytes"
	"io/fs"
	"os/exec"
	"strings"
)

// nonblock is nothing: Windows has no named pipes in a directory.
const nonblock = 0

// indexModes reads, from Git's index, the executable bit of every file Git
// tracks under dir, by slash path from dir: `git ls-files --stage`, whose
// paths are relative to the directory it runs in. It is empty outside a Git
// working copy, or where there is no git.
func indexModes(dir string) map[string]bool {
	modes := map[string]bool{}
	out, err := exec.Command("git", "-C", dir, "ls-files", "--stage", "-z").Output()
	if err != nil {
		return modes
	}
	for rec := range bytes.SplitSeq(out, []byte{0}) {
		// <mode> SP <object> SP <stage> TAB <path>
		meta, path, ok := strings.Cut(string(rec), "\t")
		if !ok {
			continue
		}
		mode, _, _ := strings.Cut(meta, " ")
		modes[path] = mode == "100755"
	}
	return modes
}

// executable is what Git's index says of the file: Windows has no
// executable bit. A file Git does not track is unknown.
func (d *Dir) executable(name string, _ fs.FileInfo) (exec, unknown bool) {
	exec, ok := d.index[name]
	return exec, !ok
}
