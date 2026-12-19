package system_test

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestReviewLoginpathC1: a reload that systemctl reports as failed is a
// failure, not a reload.
func TestReviewLoginpathC1(t *testing.T) {
	h, _, dir := newHost(t, map[string]answer{
		"systemctl try-reload-or-": {out: "Job for ssh.service failed.\n", status: 1},
	})
	if err := os.MkdirAll(filepath.Join(dir, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := h.ReloadSSH(); err == nil {
		t.Error("a failed reload passed")
	}
}

// TestReviewLoginpathH6: EndScheduled removes the account's crontab and at
// jobs, and nobody else's, and turns its linger off.
func TestReviewLoginpathH6(t *testing.T) {
	h, r, dir := newHost(t, map[string]answer{"loginctl disable-linger": {}})
	uid := uint32(os.Getuid())
	files := map[string]bool{
		"var/spool/cron/crontabs/sarah": true,  // hers
		"var/spool/cron/crontabs/tim":   false, // another name
		"var/spool/cron/atjobs/a0001":   true,  // hers by owner
		"var/lib/systemd/linger/sarah":  true,  // logind removes it
	}
	for p := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// loginctl has not removed the linger record: a failure.
	if err := h.EndScheduled(uid, "sarah"); err == nil {
		t.Error("linger that stayed passed")
	}
	if want := "loginctl disable-linger " + strconv.FormatUint(uint64(uid), 10); !slices.Contains(r.calls, want) {
		t.Errorf("ran %q", r.calls)
	}
	os.Remove(filepath.Join(dir, "var/lib/systemd/linger/sarah"))
	delete(files, "var/lib/systemd/linger/sarah")
	if err := h.EndScheduled(uid, "sarah"); err != nil {
		t.Fatal(err)
	}
	for p, gone := range files {
		if _, err := os.Stat(filepath.Join(dir, p)); gone != errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: removed %v, want %v", p, !gone, gone)
		}
	}
	// Another UID owns nothing here.
	os.WriteFile(filepath.Join(dir, "var/spool/cron/crontabs/sarah"), nil, 0o600)
	if err := h.EndScheduled(uid+1, "sarah"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "var/spool/cron/crontabs/sarah")); err != nil {
		t.Error("removed a crontab of another owner")
	}
	if err := h.EndScheduled(uid, "../x"); err == nil {
		t.Error("a name with a slash")
	}
}

// On the RHEL family cronie keeps a crontab as /var/spool/cron/<name>, and
// at its jobs in /var/spool/at, beside the directory spool and .SEQ.
func TestEndScheduledRHEL(t *testing.T) {
	h, _, dir := newHost(t, nil)
	uid := uint32(os.Getuid())
	files := map[string]bool{
		"etc/os-release":              false,
		"var/spool/cron/sarah":        true,
		"var/spool/cron/tim":          false,
		"var/spool/at/a0000101a3f8c1": true,
		"var/spool/at/.SEQ":           false,
		"var/spool/at/spool/x":        false,
	}
	for p := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "etc/os-release"), []byte("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10.1\"\n"), 0o644)
	if err := h.EndScheduled(uid, "sarah"); err != nil {
		t.Fatal(err)
	}
	for p, gone := range files {
		if _, err := os.Stat(filepath.Join(dir, p)); gone != errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: removed %v, want %v", p, !gone, gone)
		}
	}
}

// TestReviewLoginpathH9: SudoList asks a sudo program about one account,
// and a program the host does not have is not installed.
func TestReviewLoginpathH9(t *testing.T) {
	h, r, _ := newHost(t, map[string]answer{
		"sudo -n -l -U sarah": {out: "User sarah is not allowed to run sudo on h.\n"},
		"sudo-rs":             {err: exec.ErrNotFound},
	})
	out, status, installed, err := h.SudoList("sudo", "sarah")
	if err != nil || !installed || status != 0 || !strings.Contains(string(out), "not allowed") {
		t.Errorf("sudo: %q %d %v %v", out, status, installed, err)
	}
	if _, _, installed, err := h.SudoList("sudo-rs", "sarah"); installed || err != nil {
		t.Errorf("sudo-rs: %v %v", installed, err)
	}
	if _, _, _, err := h.SudoList("sh", "sarah"); err == nil {
		t.Error("ran a program that is not sudo")
	}
	if _, _, _, err := h.SudoList("sudo", "-h"); err == nil {
		t.Error("passed an option as a name")
	}
	if len(r.calls) != 2 {
		t.Errorf("ran %q", r.calls)
	}
}

// TestReviewLoginpathM12: a home whose creation failed part way is not
// left at its path, so a later call does not take it for a home that was
// made.
func TestReviewLoginpathM12(t *testing.T) {
	h, _, dir := newHost(t, nil)
	name := "u" + strings.Repeat("x", 200)
	// A skel entry whose path fits within PATH_MAX under /etc/skel and not
	// under the longer home, so that copying it fails.
	rel := ""
	for len(filepath.Join(dir, "etc/skel", rel)) < 3990 {
		rel = filepath.Join(rel, strings.Repeat("d", min(100, 3990-len(filepath.Join(dir, "etc/skel", rel)))))
	}
	must(t, os.MkdirAll(filepath.Join(dir, "etc/skel", rel), 0o755))
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if _, err := h.CreateHome("/home/"+name, uid, gid); err == nil {
		t.Fatal("the copy did not fail")
	}
	if created, err := h.CreateHome("/home/"+name, uid, gid); err == nil {
		t.Errorf("a second call took the half-made home for one: created %v", created)
	}
	if _, err := os.Lstat(filepath.Join(dir, "home", name)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a half-made home is left: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "home"))
	if len(entries) != 0 {
		t.Errorf("left in /home: %v", entries)
	}
}
