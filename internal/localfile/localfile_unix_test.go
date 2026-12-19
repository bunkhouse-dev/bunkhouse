//go:build unix

package localfile_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/localfile"
)

// A file that others may read is refused, with the command that fixes it.
func TestCheckPrivateRefusesAReadableFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(name, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = localfile.CheckPrivate(f)
	if err == nil || !strings.Contains(err.Error(), "chmod 600 "+name) {
		t.Errorf("CheckPrivate on mode 0644: %v", err)
	}
}
