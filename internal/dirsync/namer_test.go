package dirsync_test

import (
	"os"
	"testing"

	"bunkhouse.io/internal/dirsync"
)

// TestMain makes the test binary the child when its last argument says so,
// as `bunkhouse sync --username-child` is in the real program.
func TestMain(m *testing.M) {
	if dirsync.IsChild(os.Args) {
		os.Exit(dirsync.ChildMain(os.Args, os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}
