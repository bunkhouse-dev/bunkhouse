package secrets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/sopsfile"
)

// Editor is how a value is edited: the command and where the private file
// may go.
type Editor struct {
	// Command is the editor, $VISUAL or $EDITOR: a shell command line on
	// Unix, a program and its arguments on Windows. The file's path is
	// given to it as its last argument.
	Command string

	// RuntimeDir is $XDG_RUNTIME_DIR, or "". Windows does not use it.
	RuntimeDir string

	// Stdin, Stdout and Stderr are the editor's: the terminal.
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// ErrInterrupted is an edit that a signal ended. The private file is gone.
var ErrInterrupted = errors.New("interrupted: the private file was overwritten with zeros and removed, and nothing was written")

// ErrNoPrivateDir is a machine with no memory-backed directory for the
// private file.
var ErrNoPrivateDir = errors.New("there is no private directory in memory here ($XDG_RUNTIME_DIR or /dev/shm on tmpfs): give the value with --from-file, or on standard input")

// Edit puts initial into a private file, runs the editor on it, and returns
// what the file holds when the editor exits. PLAN, section 1.3: the file is
// "on tmpfs ($XDG_RUNTIME_DIR, else /dev/shm, directory 0700, file 0600)",
// and is overwritten with zeros and removed, "also on interrupt". Every
// file in the private directory is, so that a swap or backup file the
// editor leaves beside it goes too; one it keeps elsewhere does not, which
// the caller says.
//
// Windows has no directory in memory, so there the file is on disk, under
// %LOCALAPPDATA%\bunkhouse\tmp, readable by the person alone (localfile);
// PrivateFile says which.
//
// An interrupt, a termination or a hang-up while the editor runs ends the
// editor, and Edit returns ErrInterrupted after cleaning up.
func Edit(ctx context.Context, e Editor, initial []byte) (value []byte, err error) {
	base, err := privateBase(e.RuntimeDir)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(base, "bunkhouse-secret-")
	if err != nil {
		return nil, err
	}
	defer wipeDir(dir)
	if err := localfile.PrivateDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "value")
	f, err := localfile.CreatePrivate(path)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(initial)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	interrupted := make(chan struct{})
	go func() {
		select {
		case <-signals:
			close(interrupted)
			cancel()
		case <-runCtx.Done():
		}
	}()
	command := e.Command
	if command == "" {
		command = defaultEditor
	}
	cmd, err := editorCommand(runCtx, command, path)
	if err != nil {
		return nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = e.Stdin, e.Stdout, e.Stderr
	runErr := cmd.Run()
	select {
	case <-interrupted:
		return nil, ErrInterrupted
	default:
	}
	if runErr != nil {
		return nil, fmt.Errorf("the editor (%s) failed: %v; nothing was written", command, runErr)
	}
	r, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the editor left no file: %v; nothing was written", err)
	}
	defer r.Close()
	value, err = io.ReadAll(io.LimitReader(r, sopsfile.MaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(value) > sopsfile.MaxFile {
		clear(value)
		return nil, fmt.Errorf("the value is more than 1 MiB, and a secret file is at most 1 MiB")
	}
	return value, nil
}

// wipeDir overwrites every regular file under dir with zeros and removes
// dir.
func wipeDir(dir string) {
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			zeros := make([]byte, 32<<10)
			for left := info.Size(); left > 0; {
				n := min(left, int64(len(zeros)))
				if _, err := f.Write(zeros[:n]); err != nil {
					break
				}
				left -= n
			}
			f.Sync()
			f.Close()
		}
		return nil
	})
	os.RemoveAll(dir)
}
