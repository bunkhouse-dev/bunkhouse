//go:build !windows

package secrets

import (
	"context"
	"os"
	"os/exec"
)

// PrivateFile says where Edit puts the value: in memory.
const PrivateFile = "in a private file in memory"

// defaultEditor is the editor when neither $VISUAL nor $EDITOR is set.
const defaultEditor = "vi"

// editorCommand runs command, a shell command line, with sh, with path as
// its last argument.
func editorCommand(ctx context.Context, command, path string) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, "/bin/sh", "-c", command+` "$1"`, "sh", path), nil
}

// HasPrivateDir reports whether Edit has a directory in memory for its
// private file: $XDG_RUNTIME_DIR (runtimeDir), else /dev/shm, on tmpfs or
// ramfs. macOS has none.
func HasPrivateDir(runtimeDir string) bool {
	_, err := privateBase(runtimeDir)
	return err == nil
}

// privateBase is the directory the private one is made in: $XDG_RUNTIME_DIR,
// else /dev/shm, and only when it is in memory.
func privateBase(runtimeDir string) (string, error) {
	for _, d := range []string{runtimeDir, "/dev/shm"} {
		if d == "" {
			continue
		}
		if info, err := os.Stat(d); err != nil || !info.IsDir() {
			continue
		}
		if inMemory(d) {
			return d, nil
		}
	}
	return "", ErrNoPrivateDir
}
