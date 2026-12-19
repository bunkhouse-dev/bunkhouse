//go:build !windows

package dirsource_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
)

// mkfifo makes a named pipe at path.
func mkfifo(t *testing.T, path string) bool {
	must(t, syscall.Mkfifo(path, 0o644))
	return true
}

// plainFile is the entry of a regular file, with its own executable bit.
func plainFile(name string, exec bool) source.Entry {
	return source.Entry{Name: name, Kind: source.File, Executable: exec}
}

// Review cli M11: reading a named pipe is refused at once; it does not wait
// for a writer.
func TestReviewCliM11(t *testing.T) {
	root := t.TempDir()
	must(t, syscall.Mkfifo(filepath.Join(root, "retired-ids"), 0o644))
	d, err := dirsource.Open(root)
	must(t, err)
	defer d.Close()
	done := make(chan error, 1)
	go func() {
		_, err := d.ReadFile("retired-ids", 100)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, source.ErrNotRegular) {
			t.Errorf("ReadFile of a named pipe: %v, want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		// Open a writer so that the reader returns, and fail.
		if f, err := os.OpenFile(filepath.Join(root, "retired-ids"), os.O_WRONLY, 0); err == nil {
			f.Close()
		}
		t.Fatal("ReadFile of a named pipe waited for a writer")
	}
}
