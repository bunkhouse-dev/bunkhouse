package filesource_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/filesource"
)

func TestFetch(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := filesource.Source{Path: p}.Fetch(context.Background(), source.Version{})
	if err != nil || string(r.Bundle) != "{}" || r.NotModified {
		t.Errorf("%+v %v", r, err)
	}

	if _, err := (filesource.Source{Path: filepath.Join(dir, "missing")}).Fetch(context.Background(), source.Version{}); err == nil {
		t.Error("a missing file")
	}
	if _, err := (filesource.Source{Path: dir}).Fetch(context.Background(), source.Version{}); err == nil {
		t.Error("a directory")
	}
	big := filepath.Join(dir, "big")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(source.MaxBundle + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := (filesource.Source{Path: big}).Fetch(context.Background(), source.Version{}); err == nil {
		t.Error("a file over the limit")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (filesource.Source{Path: p}).Fetch(ctx, source.Version{}); err == nil {
		t.Error("a cancelled fetch")
	}
}
