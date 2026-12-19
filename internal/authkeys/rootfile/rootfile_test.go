package rootfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

// me is the owner the tests expect: whoever runs them. Run as root, it is
// RootUID.
var me = uint32(os.Getuid())

const limit = 64

// good writes a file that passes every rule and returns its path.
func good(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := Replace(dir, "sarah", []byte(content)); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "sarah")
}

func TestReadGood(t *testing.T) {
	for _, content := range []string{"", "x", strings.Repeat("y", limit)} {
		got, err := Read(good(t, content), limit, me)
		if err != nil {
			t.Fatalf("Read of %d bytes: %v", len(content), err)
		}
		if string(got) != content {
			t.Errorf("Read = %q, want %q", got, content)
		}
	}
}

// One test for each rule of C4, "Rules for both kinds of file", each by
// changing one thing in a good file.
func TestReadRefuses(t *testing.T) {
	tests := []struct {
		name  string
		owner uint32
		make  func(t *testing.T) string
		want  error
	}{
		{"missing", me, func(t *testing.T) string {
			return filepath.Join(t.TempDir(), "sarah")
		}, ErrMissing},
		{"owned by someone else", me + 1, func(t *testing.T) string {
			return good(t, "x")
		}, ErrOwner},
		{"writable by its group", me, func(t *testing.T) string {
			p := good(t, "x")
			chmod(t, p, 0o664)
			return p
		}, ErrWritable},
		{"writable by others", me, func(t *testing.T) string {
			p := good(t, "x")
			chmod(t, p, 0o646)
			return p
		}, ErrWritable},
		{"a symbolic link to a good file", me, func(t *testing.T) string {
			target := good(t, "x")
			link := filepath.Join(filepath.Dir(target), "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, ErrSymlink},
		{"a directory", me, func(t *testing.T) string {
			return t.TempDir()
		}, ErrNotRegular},
		{"a FIFO, which must not block the reader", me, func(t *testing.T) string {
			p := filepath.Join(t.TempDir(), "fifo")
			if err := syscall.Mkfifo(p, 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		}, ErrNotRegular},
		{"one byte too large", me, func(t *testing.T) string {
			return good(t, strings.Repeat("y", limit+1))
		}, ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Read(tt.make(t), limit, tt.owner)
			if !errors.Is(err, tt.want) {
				t.Errorf("Read error = %v, want %v", err, tt.want)
			}
			if got != nil {
				t.Errorf("Read returned %q with its error", got)
			}
		})
	}
}

// A symbolic link earlier in the path is followed: C4 asks only about the
// last part, and the directories are root's.
func TestReadFollowsDirectoryLinks(t *testing.T) {
	p := good(t, "x")
	link := filepath.Join(t.TempDir(), "dir")
	if err := os.Symlink(filepath.Dir(p), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(filepath.Join(link, "sarah"), limit, me); err != nil {
		t.Errorf("Read through a linked directory: %v", err)
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestReplace(t *testing.T) {
	dir := t.TempDir()
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	for _, content := range []string{"first", "second, longer", ""} {
		if err := Replace(dir, "sarah", []byte(content)); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(filepath.Join(dir, "sarah"))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode() != Mode {
			t.Errorf("mode = %v, want %v whatever the umask", st.Mode(), os.FileMode(Mode))
		}
		got, err := Read(filepath.Join(dir, "sarah"), limit, me)
		if err != nil || string(got) != content {
			t.Errorf("Read after Replace = %q, %v, want %q", got, err, content)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("directory holds %d entries after Replace, want only the file", len(entries))
	}

	for _, bad := range []string{"", ".sarah", "a/b", "..", "a\x00b"} {
		if err := Replace(dir, bad, nil); err == nil {
			t.Errorf("Replace(%q) succeeded", bad)
		}
		if err := Remove(dir, bad); err == nil {
			t.Errorf("Remove(%q) succeeded", bad)
		}
	}
}

func TestRemove(t *testing.T) {
	p := good(t, "x")
	dir := filepath.Dir(p)
	for range 2 { // the second time it is already gone
		if err := Remove(dir, "sarah"); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(p, limit, me); !errors.Is(err, ErrMissing) {
			t.Errorf("Read after Remove: %v, want ErrMissing", err)
		}
	}
}

// C4: "A reader therefore sees the old file or the new one, never a
// mixture." Readers run while the file is replaced again and again with
// contents of different sizes.
func TestReaderDuringReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sarah")
	a := bytes.Repeat([]byte("a"), 4000)
	b := bytes.Repeat([]byte("b"), 9000)
	const big = 1 << 16
	if err := Replace(dir, "sarah", a); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	var reads atomic.Int64
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				got, err := Read(path, big, me)
				if err != nil {
					t.Errorf("Read during Replace: %v", err)
					return
				}
				if !bytes.Equal(got, a) && !bytes.Equal(got, b) {
					t.Errorf("Read during Replace saw %d bytes that are neither file", len(got))
					return
				}
				reads.Add(1)
			}
		}()
	}
	for i := range 300 {
		content := a
		if i%2 == 0 {
			content = b
		}
		if err := Replace(dir, "sarah", content); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	wg.Wait()
	if reads.Load() == 0 {
		t.Error("no read finished while the file was being replaced")
	}
}

// A path that cannot be opened for a reason other than the ones Read names:
// a regular file used as a directory.
func TestReadCannotOpen(t *testing.T) {
	p := good(t, "x")
	if _, err := Read(filepath.Join(p, "sarah"), limit, me); err == nil || errors.Is(err, ErrMissing) {
		t.Errorf("Read through a file: %v, want that it cannot be opened", err)
	}
}

// A file that holds more than fstat said when it was opened is refused.
// /proc/self/status is such a file: regular, of size 0, owned by whoever
// runs the test and not writable by others, yet it has content.
func TestReadRefusesAFileThatChanged(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("no /proc")
	}
	if _, err := Read("/proc/self/status", limit, me); !errors.Is(err, ErrChanged) {
		t.Errorf("Read of /proc/self/status: %v, want ErrChanged", err)
	}
}

func TestReplaceFails(t *testing.T) {
	dir := t.TempDir()
	if err := Replace(filepath.Join(dir, "missing"), "sarah", nil); err == nil {
		t.Error("Replace into a missing directory succeeded")
	}
	// The name is taken by a directory: the rename fails, and the temporary
	// file is cleaned up.
	if err := os.Mkdir(filepath.Join(dir, "sarah"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Replace(dir, "sarah", []byte("x")); err == nil {
		t.Error("Replace over a directory succeeded")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("a failed Replace left %d entries, want only the directory", len(entries))
	}
}

func TestRemoveFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sarah", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir, "sarah"); err == nil {
		t.Error("Remove of a directory that is not empty succeeded")
	}
	if err := Remove(filepath.Join(dir, "missing"), "sarah"); err == nil {
		t.Error("Remove in a missing directory succeeded: it cannot flush it")
	}
	long := strings.Repeat("a/", 40)
	if err := Remove(dir, long); err == nil || !strings.HasSuffix(err.Error(), "...") {
		t.Errorf("Remove(%q) = %v, want a refusal with the name cut short", long, err)
	}
}
