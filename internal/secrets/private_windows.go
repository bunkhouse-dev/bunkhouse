package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"

	"bunkhouse.io/internal/localfile"
)

// PrivateFile says where Edit puts the value: on disk, since Windows has
// no directory in memory.
const PrivateFile = `in a private file on disk (under %LOCALAPPDATA%\bunkhouse\tmp, readable by you alone)`

// defaultEditor is the editor when neither %VISUAL% nor %EDITOR% is set.
const defaultEditor = "notepad.exe"

// editorCommand runs command with path as its last argument, without a
// shell: command is split as Windows splits a command line, so a program
// whose path has spaces is quoted, "C:\Program Files\...\editor.exe" -w.
func editorCommand(ctx context.Context, command, path string) (*exec.Cmd, error) {
	args, err := windows.DecomposeCommandLine(command)
	if err != nil {
		return nil, fmt.Errorf("the editor %q: %v", command, err)
	}
	if len(args) == 0 {
		return nil, errors.New("the editor is empty")
	}
	return exec.CommandContext(ctx, args[0], append(args[1:], path)...), nil
}

// HasPrivateDir reports whether Edit has a directory for its private file:
// always on Windows, where it is on disk.
func HasPrivateDir(string) bool { return true }

// privateBase is %LOCALAPPDATA%\bunkhouse\tmp, readable by the person
// alone. Windows has no directory in memory, so the value is on disk while
// the editor runs, and is overwritten and removed after.
func privateBase(string) (string, error) {
	local, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("%%LOCALAPPDATA%%: %w", err)
	}
	dir := filepath.Join(local, "bunkhouse", "tmp")
	if err := localfile.PrivateDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}
