package dirloc_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/build/location/dirloc"
)

var ctx = context.Background()

func newFile(t *testing.T) (*dirloc.File, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.json")
	f, err := dirloc.New(path)
	if err != nil {
		t.Fatal(err)
	}
	return f, path
}

// Create, read, replace with the token read, and the errors of each.
func TestSteps(t *testing.T) {
	f, path := newFile(t)
	if _, _, err := f.Read(ctx, 100); !errors.Is(err, location.ErrNotFound) {
		t.Fatalf("read before any: %v", err)
	}
	if err := f.Replace(ctx, []byte("x"), "sha256:00"); !errors.Is(err, location.ErrChanged) {
		t.Fatalf("replace before any: %v", err)
	}
	if err := f.Create(ctx, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := f.Create(ctx, []byte("two")); !errors.Is(err, location.ErrExists) {
		t.Fatalf("create over one: %v", err)
	}
	data, token, err := f.Read(ctx, 100)
	if err != nil || string(data) != "one" {
		t.Fatalf("read: %q %v", data, err)
	}
	if err := f.Replace(ctx, []byte("two"), token); err != nil {
		t.Fatal(err)
	}
	if err := f.Replace(ctx, []byte("three"), token); !errors.Is(err, location.ErrChanged) {
		t.Fatalf("replace with a stale token: %v", err)
	}
	data, _, _ = f.Read(ctx, 100)
	if string(data) != "two" {
		t.Fatalf("after the refused write: %q", data)
	}
	if _, _, err := f.Read(ctx, 2); !errors.Is(err, location.ErrTooLarge) {
		t.Fatalf("read over max: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o644) {
		t.Fatalf("mode: %v %v", info, err)
	}
	os.Remove(path)
	if err := f.Replace(ctx, []byte("four"), token); !errors.Is(err, location.ErrChanged) {
		t.Fatalf("replace when gone: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if e.Name() != "bundle.json.lock" {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

// Of many writers that read the same token, exactly one replaces the object.
func TestConcurrentWriters(t *testing.T) {
	f, _ := newFile(t)
	if err := f.Create(ctx, []byte("0")); err != nil {
		t.Fatal(err)
	}
	_, token, err := f.Read(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make([]error, 16)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = f.Replace(ctx, []byte(fmt.Sprint(i+1)), token)
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range results {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, location.ErrChanged):
			t.Errorf("a writer failed: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d writers replaced the object", won)
	}
}

// Of many writers that create the first object, exactly one does.
func TestConcurrentCreate(t *testing.T) {
	f, _ := newFile(t)
	var wg sync.WaitGroup
	results := make([]error, 16)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = f.Create(ctx, []byte(fmt.Sprint(i)))
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range results {
		if err == nil {
			won++
		} else if !errors.Is(err, location.ErrExists) {
			t.Errorf("a writer failed: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d writers created the object", won)
	}
}

// The directory must exist.
func TestNoDirectory(t *testing.T) {
	if _, err := dirloc.New(filepath.Join(t.TempDir(), "missing", "bundle.json")); err == nil {
		t.Fatal("opened")
	}
}

// A directory names bundle.json in it.
func TestDirectory(t *testing.T) {
	dir := t.TempDir()
	f, err := dirloc.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Create(ctx, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(dir, dirloc.DefaultName)); err != nil || string(data) != "one" {
		t.Fatalf("bundle.json: %q %v", data, err)
	}
	if want := "dir:" + filepath.Join(dir, dirloc.DefaultName); f.String() != want {
		t.Errorf("String() = %q, want %q", f.String(), want)
	}
}
