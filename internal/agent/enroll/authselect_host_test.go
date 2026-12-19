package enroll

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/osrelease"
	"bunkhouse.io/internal/paths"
)

// TestAuthselectOnHost sets up and restores authselect on the real host it
// runs on, as root, and checks that every file under /etc is as it was,
// byte for byte, with its mode, owner and link target, apart from what
// authselect generates in /etc/authselect. It runs only with
// BUNKHOUSE_AUTHSELECT_HOST=1, in the throwaway containers of
// packaging/install/container-test-authselect.sh; with
// BUNKHOUSE_AUTHSELECT_REFUSE set it expects enrollment's check to refuse
// the host with that text, and nothing to change.
func TestAuthselectOnHost(t *testing.T) {
	if os.Getenv("BUNKHOUSE_AUTHSELECT_HOST") != "1" {
		t.Skip("changes the host: set BUNKHOUSE_AUTHSELECT_HOST=1 in a throwaway container")
	}
	before := snapshotEtc(t)
	var out bytes.Buffer
	e := &Enroller{
		Host:       system.Host{Root: paths.SystemRoot(), Run: system.Exec},
		Out:        &out,
		Clock:      time.Now,
		Authselect: ExecAuthselect,
		family:     osrelease.RHEL,
	}
	_, hadConfig := os.Lstat(ConfigDir)
	if refuse := os.Getenv("BUNKHOUSE_AUTHSELECT_REFUSE"); refuse != "" {
		err := e.checkAuthselect()
		if err == nil || !strings.Contains(err.Error(), refuse) {
			t.Fatalf("check: %v, want %q", err, refuse)
		}
		t.Logf("refused: %v", err)
		compareEtc(t, before, snapshotEtc(t))
		return
	}
	if err := e.checkAuthselect(); err != nil {
		t.Fatal(err)
	}
	if err := e.setUpAuthselect(); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	cur, _, _ := ExecAuthselect("current")
	t.Logf("set up:\n%s%s", out.String(), cur)
	ns, err := os.ReadFile(NsswitchPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkModuleListed(ns); err != nil {
		t.Errorf("%s: %v\n%s", NsswitchPath, err, ns)
	}
	for _, s := range authselectStacks {
		b, err := os.ReadFile("/etc/pam.d/" + s)
		if err != nil || !bytes.Contains(b, []byte(AgentPath+" session-open")) {
			t.Errorf("/etc/pam.d/%s: %v\n%s", s, err, b)
		}
	}
	out.Reset()
	if err := e.restoreAuthselect(); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	t.Logf("restored:\n%s", out.String())
	if os.IsNotExist(hadConfig) {
		os.Remove(ConfigDir)
	}
	compareEtc(t, before, snapshotEtc(t))
}

// snapshotEtc describes every file under /etc but /etc/authselect.
func snapshotEtc(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir("/etc", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == AuthselectDir {
			return filepath.SkipDir
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		desc := fmt.Sprintf("%v %d:%d", info.Mode(), st.Uid, st.Gid)
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			desc += " -> " + target
		case info.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			desc += fmt.Sprintf(" %x", sha256.Sum256(b))
		}
		out[p] = desc
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func compareEtc(t *testing.T, before, after map[string]string) {
	t.Helper()
	var diffs []string
	for p, d := range before {
		if a, ok := after[p]; !ok {
			diffs = append(diffs, "gone: "+p+" "+d)
		} else if a != d {
			diffs = append(diffs, "changed: "+p+"\n  was "+d+"\n  now "+a)
		}
	}
	for p, a := range after {
		if _, ok := before[p]; !ok {
			diffs = append(diffs, "new: "+p+" "+a)
		}
	}
	slices.Sort(diffs)
	if len(diffs) > 0 {
		t.Errorf("/etc is not as it was:\n%s", strings.Join(diffs, "\n"))
	} else {
		t.Logf("/etc outside /etc/authselect is as it was: %d paths compared", len(before))
	}
}
