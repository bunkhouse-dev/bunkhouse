package anchors_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/signing"
)

func anchor(t *testing.T, org string, version, serial int64) signing.Anchor {
	t.Helper()
	return signing.Anchor{OrgID: org, Version: version, RecordHash: signing.HashOf([]byte("r")), PolicySerial: serial, SnapshotHash: signing.HashOf([]byte("s"))}
}

func TestConfigured(t *testing.T) {
	s := anchors.Store{Dir: t.TempDir()}
	a1 := anchor(t, "org-aaaaaaaaaa", 1, 1)
	a2 := anchor(t, "org-aaaaaaaaaa", 2, 5)
	a3 := anchor(t, "org-aaaaaaaaaa", 3, 9)

	// Nowhere: tools do not run.
	if _, err := s.Configured("", ""); !errors.Is(err, anchors.ErrNoAnchor) {
		t.Errorf("Configured with nothing: %v", err)
	}
	if where, err := s.AnyConfigured("", ""); where != "" || err != nil {
		t.Errorf("AnyConfigured with nothing: %q, %v", where, err)
	}

	if err := s.Configure(a1); err != nil {
		t.Fatal(err)
	}
	if err := s.Configure(a2); err == nil {
		t.Error("Configure replaced an anchor")
	}
	// The option, then the variable, then the file.
	for _, tt := range []struct {
		option, env string
		want        signing.Anchor
		from        string
	}{
		{"", "", a1, s.ConfigFile()},
		{"", a2.String(), a2, anchors.EnvAnchor},
		{a3.String(), a2.String(), a3, "--anchor"},
	} {
		got, err := s.Configured(tt.option, tt.env)
		if err != nil || got.Anchor != tt.want || got.From != tt.from {
			t.Errorf("Configured(%q, %q) = %+v, %v; want %v from %s", tt.option, tt.env, got, err, tt.want, tt.from)
		}
		if where, _ := s.AnyConfigured(tt.option, tt.env); where != tt.from {
			t.Errorf("AnyConfigured(%q, %q) = %q, want %q", tt.option, tt.env, where, tt.from)
		}
	}
	// A value that is not an anchor is an error, never passed over.
	if _, err := s.Configured("", "bha1:nope"); err == nil {
		t.Error("a broken BUNKHOUSE_ANCHOR was passed over")
	}
	os.WriteFile(s.ConfigFile(), []byte(a1.String()+"\n"+a2.String()+"\n"), 0o600)
	if _, err := s.Configured("", ""); err == nil {
		t.Error("a file with two lines was read")
	}
}

func TestMemory(t *testing.T) {
	s := anchors.Store{Dir: t.TempDir()}
	org := "org-aaaaaaaaaa"
	if got, err := s.Remembered(org); got != nil || err != nil {
		t.Errorf("Remembered with nothing: %v, %v", got, err)
	}
	a := anchor(t, org, 2, 7)
	if err := s.Remember(a); err != nil {
		t.Fatal(err)
	}
	got, err := s.Remembered(org)
	if err != nil || got == nil || *got != a {
		t.Errorf("Remembered: %v, %v", got, err)
	}
	// Per org_id: another org has no memory.
	if got, _ := s.Remembered("org-bbbbbbbbbb"); got != nil {
		t.Errorf("another org remembers %v", got)
	}
	// Only its owner reads it.
	if err := private(s.MemoryFile(org)); err != nil {
		t.Errorf("memory file: %v", err)
	}
	// A memory file that names another org is refused.
	os.WriteFile(s.MemoryFile("org-cccccccccc"), []byte(a.String()+"\n"), 0o600)
	if _, err := s.Remembered("org-cccccccccc"); err == nil || !strings.Contains(err.Error(), org) {
		t.Errorf("Remembered of a file for another org: %v", err)
	}
}

func TestSnapshots(t *testing.T) {
	s := anchors.Store{Dir: t.TempDir()}
	org := "org-aaaaaaaaaa"
	payload := []byte(`{"policy_serial":1}`)
	h := signing.HashOf(payload)
	if _, ok := s.Find(org, h); ok {
		t.Error("found a snapshot that was never kept")
	}
	if err := s.Keep(org, payload); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Find(org, h); !ok || string(got) != string(payload) {
		t.Errorf("Find: %q, %v", got, ok)
	}
	// "Each is checked by its hash": a copy with other bytes is not found.
	matches, _ := filepath.Glob(filepath.Join(s.Dir, "snapshots", org, "*"))
	os.WriteFile(matches[0], []byte("{}"), 0o600)
	if _, ok := s.Find(org, h); ok {
		t.Error("found a copy whose bytes do not have its hash")
	}
}

// private is nil when only its owner can read path: C2's mode 0600, or on
// Windows an access list that grants nobody else.
func private(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return localfile.CheckPrivate(f)
}
