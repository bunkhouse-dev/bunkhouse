package system_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestEditShadowFile: the edit keeps the file's mode, takes and releases
// the shadow suite's lock, waits for nobody whose lock is stale, and
// refuses to edit while a running program holds the lock.
func TestEditShadowFile(t *testing.T) {
	h, _, dir := newHost(t, nil)
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "etc", "subuid")
	if err := os.WriteFile(p, []byte("lou:100000:65536\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	add := func(old []byte) ([]byte, error) { return append(old, "sarah:1881800704:65536\n"...), nil }
	if err := h.EditShadowFile("/etc/subuid", add); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "lou:100000:65536\nsarah:1881800704:65536\n" {
		t.Errorf("content %q", b)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", info.Mode())
	}
	if _, err := os.Stat(p + ".lock"); !os.IsNotExist(err) {
		t.Errorf("the lock is left: %v", err)
	}

	// A lock that names no running process is stale and taken over.
	if err := os.WriteFile(p+".lock", []byte("2147483646"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.EditShadowFile("/etc/subuid", func(old []byte) ([]byte, error) { return old[:17], nil }); err != nil {
		t.Fatalf("a stale lock: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "lou:100000:65536\n" {
		t.Errorf("content %q", b)
	}

	// A lock held by a running program is waited for, then refused.
	if err := os.WriteFile(p+".lock", []byte(strconv.Itoa(os.Getppid())), 0o600); err != nil {
		t.Fatal(err)
	}
	err := h.EditShadowFile("/etc/subuid", add)
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("a held lock: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "lou:100000:65536\n" {
		t.Errorf("edited under another's lock: %q", b)
	}
	os.Remove(p + ".lock")

	// A missing file is edited from nothing, and nothing is written for no
	// content.
	if err := h.EditShadowFile("/etc/subgid", func(old []byte) ([]byte, error) { return old, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "etc", "subgid")); !os.IsNotExist(err) {
		t.Errorf("an empty subgid was written: %v", err)
	}
	if err := h.EditShadowFile("/etc/subgid", add); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, "etc", "subgid")); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("a new subgid: %v %v", info, err)
	}
}
