package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"bunkhouse.io/internal/cli/cliref"
)

// referenceDir is where TestCommandReference writes the website's command
// reference. site/build.sh sets it:
//
//	go test ./cmd/bunkhouse -run '^TestCommandReference$' -args -reference DIR
var referenceDir = flag.String("reference", "", "write the website's command reference into this directory")

// The website's command reference is made from the command tree: every
// command's -h must succeed, and every command gets its page. The commands run
// with an empty home, from a directory that holds only an empty admins.yaml,
// so that the reference shows each command as it is used in a policy
// directory: bunkhouse status shows the policy's help there, not the host's.
func TestCommandReference(t *testing.T) {
	dir := t.TempDir()
	if *referenceDir != "" {
		abs, err := filepath.Abs(*referenceDir)
		if err != nil {
			t.Fatal(err)
		}
		dir = abs
	}

	work := t.TempDir()
	t.Setenv("HOME", work)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(work, ".config"))
	t.Chdir(work)
	if err := os.WriteFile("admins.yaml", nil, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := cliref.Write(t.Context(), program(), dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range append([]string{"_index"}, v1Commands...) {
		if _, err := os.Stat(filepath.Join(dir, name+".md")); err != nil {
			t.Errorf("no page for %s: %v", name, err)
		}
	}
}
