//go:build !windows

// The sync job runs on Linux, in CI: these run its wait command under sh,
// and check out its Git store with Linux line endings.

package dirsync

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/dirsync/fakedir"
	"bunkhouse.io/internal/dirsync/idp"
)

// TestCommandPush: both phases are commits by bunkhouse sync, pushed, with
// the wait command between them seeing the phase-one commit.
func TestCommandPush(t *testing.T) {
	dir, remote := policyDir(t)
	fd := fakedir.New()
	fd.User(idp.User{ID: "u-tim", Email: "ana@example.com", Name: "Tim", GivenName: "Ana", FamilyName: "Okafor", Suspended: true})
	fd.User(idp.User{ID: "u-sarah", Email: "sarah@example.com", Name: "Sarah Chen", GivenName: "Sarah", FamilyName: "Chen"})
	fd.Group(idp.Group{ID: "g-1", Name: "ml-research", Email: "ml-research@example.com"}, "u-sarah")
	waited := filepath.Join(t.TempDir(), "waited")
	code, out := runCommand(t, testDeps(fd), "--policy", dir, "--push", "--wait", "git log -1 --format=%H > "+waited+" && test \"$(cat "+waited+")\" = \"$BUNKHOUSE_SYNC_COMMIT\"")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	log := remoteLog(t, remote)
	if !strings.HasPrefix(log, "bunkhouse sync|sync: add and update people and groups\nbunkhouse sync|sync: remove 1 person") {
		t.Errorf("remote log:\n%s", log)
	}
	if _, err := os.Stat(waited); err != nil {
		t.Error("the wait command did not run")
	}
}

func TestGitStoreWriter(t *testing.T) {
	dir, remote := policyDir(t)
	fd := fakedir.New()
	fd.User(idp.User{ID: "u-tim", Email: "ana@example.com", Name: "Tim", Suspended: true})
	fd.User(idp.User{ID: "u-sarah", Email: "sarah@example.com", Name: "Sarah Chen", GivenName: "Sarah", FamilyName: "Chen"})
	start := gitIn(t, dir, nil, "rev-parse", "HEAD")
	w := &writer{env: []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=push.pushOption", "GIT_CONFIG_VALUE_0=x"}}
	d := testDeps(fd)
	d.writer = func(way string, _ func(string) string) (Writer, error) { return w, nil }
	// The remote takes push options, and records each push's option.
	gitIn(t, remote, nil, "config", "receive.advertisePushOptions", "true")
	hook := filepath.Join(remote, "hooks", "pre-receive")
	os.WriteFile(hook, []byte("#!/bin/sh\necho \"$GIT_PUSH_OPTION_0\" >> \"$GIT_DIR/options\"\n"), 0o755)
	code, out := runCommand(t, d, "--policy", dir, "--push", "--writer", "github-token", "--wait", "true")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if len(w.pushed) != 2 || w.pushed[0][0] != start || w.pushed[1][0] != w.pushed[0][1] {
		t.Errorf("Pushed: %v; want each push with the commit it followed", w.pushed)
	}
	if opts, _ := os.ReadFile(filepath.Join(remote, "options")); string(opts) != "x\nx\n" {
		t.Errorf("the writer's git environment reached %q pushes", opts)
	}

	// A rule refuses the push: the commit is undone and the hint given.
	os.WriteFile(hook, []byte("#!/bin/sh\necho 'GH013: Repository rule violations found' >&2\nexit 1\n"), 0o755)
	fd.Suspend("u-sarah", true)
	head := gitIn(t, dir, nil, "rev-parse", "HEAD")
	code, out = runCommand(t, d, "--policy", dir, "--push", "--writer", "github-token")
	if code != 1 || !strings.Contains(out, "run bunkhouse init --repair") {
		t.Errorf("refused: exit %d\n%s", code, out)
	}
	if now := gitIn(t, dir, nil, "rev-parse", "HEAD"); now != head {
		t.Error("the refused commit was kept")
	}
	s := &GitStore{Dir: dir, Push: true, Writer: w}
	if _, err := s.Accept(context.Background(), mustRemoval(t, dir, fd)); !errors.Is(err, ErrRefused) {
		t.Errorf("Accept: %v; want ErrRefused", err)
	}
}
