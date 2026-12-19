package state_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bunkhouse.io/internal/agent/state"
)

// TestReviewAgentC1: a second store on the same records is refused while
// the first is open, so that the service and bunkhoused -once cannot both
// write them.
func TestReviewAgentC1(t *testing.T) {
	dir := newDir(t)
	first := open(t, dir)
	if _, err := state.Open(dir, owner); !errors.Is(err, state.ErrBusy) {
		t.Fatalf("a second store on the same records: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	open(t, dir).Close()
}

// TestReviewAgentC4: records in a directory that others may read or write,
// or reached through a symbolic link, are refused.
func TestReviewAgentC4(t *testing.T) {
	t.Run("mode", func(t *testing.T) {
		dir := newDir(t)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := state.Open(dir, owner); err == nil {
			t.Error("opened a directory others may read")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		real := newDir(t)
		link := filepath.Join(t.TempDir(), "agent")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if _, err := state.Open(link, owner); err == nil {
			t.Error("opened records through a symbolic link")
		}
	})
}

// TestReviewAgentH5: records without state.json are not a first
// enrollment to the agent; it refuses them. Only Create makes them.
func TestReviewAgentH5(t *testing.T) {
	dir := newDir(t)
	if _, err := state.Open(dir, owner); !errors.Is(err, state.ErrNoRecords) {
		t.Fatalf("opened records with no state.json: %v", err)
	}
	if _, err := state.Open(filepath.Join(dir, "missing"), owner); !errors.Is(err, state.ErrNoRecords) {
		t.Fatalf("opened records with no directory: %v", err)
	}
	s, err := state.Create(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = state.Open(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}
