package filesource_test

import (
	"context"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/filesource"
)

// TestReviewAgentH7: a FIFO at the bundle's path is refused at once, not
// waited on until something writes to it.
func TestReviewAgentH7(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := filesource.Source{Path: path}.Fetch(context.Background(), source.Version{})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("read a bundle from a FIFO")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the fetch waits on a FIFO")
	}
}
