package dotfiles

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

func TestClean(t *testing.T) {
	for _, c := range []struct{ name, want, err string }{
		{".bashrc", ".bashrc", ""},
		{"./.config/git/config", ".config/git/config", ""},
		{"/home/sarah/.vimrc", ".vimrc", ""},
		{"~/.vimrc", ".vimrc", ""},
		{"/etc/passwd", "", "outside your home"},
		{"../x", "", "leaves your home"},
		{"/home/sarah", "", "your home itself"},
	} {
		got, err := Clean("/home/sarah", c.name)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v", c.name, got, err)
		}
	}
}

// PLAN.md 1.2: each error names the file and the fix.
func TestCheckPathMessages(t *testing.T) {
	for _, c := range []struct{ path, want string }{
		{".ssh/authorized_keys", ".ssh/authorized_keys is never installed: an account accepts only policy keys. Your keys go in people/keys/tim.pub (or people/admin-keys/tim.pub for your admin account)"},
		{"a b/.x", `a b/.x has the segment "a b", which Bunkhouse cannot carry`},
		{"a/b/c/d/e/f/g/h/i", "a/b/c/d/e/f/g/h/i is 9 directories deep"},
	} {
		err := CheckPath(c.path, "tim")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.path, err)
		}
	}
	if err := CheckPath(".config/nvim/init.lua", "tim"); err != nil {
		t.Error(err)
	}
}

func TestSizeMessages(t *testing.T) {
	if s := Size(64<<10 + 1); s != "65 KiB" {
		t.Errorf("one byte over 64 KiB is %s", s)
	}
	if s := Size(81 << 10); s != "81 KiB" {
		t.Error(s)
	}
	if s := Size(4<<20 + 100<<10); s != "4.1 MiB" {
		t.Error(s)
	}
	err := CheckSize(Admin, ".vimrc", 81<<10)
	if err == nil || err.Error() != ".vimrc is 81 KiB; an admin dotfile is at most 64 KiB (C1). Trim it, or keep it out of your admin account's files" {
		t.Errorf("%v", err)
	}
	if err := CheckSize(Own, ".vimrc", 64<<10); err != nil {
		t.Error(err)
	}
}

func TestLimits(t *testing.T) {
	p := &load.Policy{
		People:        []load.Person{{Username: "sarah", Status: "active"}, {Username: "bob", Status: "removed"}},
		OwnDotfiles:   map[string][]load.FileEntry{},
		AdminDotfiles: map[string][]load.FileEntry{},
	}
	for i := range 64 {
		p.OwnDotfiles["sarah"] = append(p.OwnDotfiles["sarah"], load.FileEntry{Path: ".f" + string(rune('a'+i/26)) + string(rune('a'+i%26)), Data: []byte("x")})
	}
	errs := CheckLimits(p, Own, "sarah", map[string][]byte{".new": []byte("y")}, nil)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "people/dotfiles/sarah/ would hold 65 files (now 64); your own dotfiles are at most 64 (C1). Stop managing one first: bunkhouse dotfiles rm FILE") {
		t.Errorf("%v", errs)
	}
	// Replacing a file keeps the count.
	if errs := CheckLimits(p, Own, "sarah", map[string][]byte{".faa": []byte("y")}, nil); len(errs) != 0 {
		t.Errorf("%v", errs)
	}

	// 8 MiB together, active people only.
	p.Dotfiles = []load.FileEntry{{Path: ".big", Data: make([]byte, 4<<20-10)}}
	p.OwnDotfiles["bob"] = []load.FileEntry{{Path: ".huge", Data: make([]byte, 4<<20-300<<10)}}
	if errs := CheckLimits(p, Own, "sarah", map[string][]byte{".faa": make([]byte, 400<<10)}, nil); len(errs) != 0 {
		t.Errorf("a removed person's files counted: %v", errs)
	}
	p.People[1].Status = "active"
	errs = CheckLimits(p, Own, "sarah", map[string][]byte{".faa": make([]byte, 400<<10)}, nil)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "the team's dotfiles and every active person's own would hold 8.1 MiB together (now 7.8 MiB); C1 allows at most 8 MiB") {
		t.Errorf("%v", errs)
	}

	// Admin: 4 MiB of distinct content, 68 files of 60 KiB now.
	for i := range 68 {
		p.AdminDotfiles["tim"] = append(p.AdminDotfiles["tim"], load.FileEntry{Path: ".a" + string(rune('a'+i/26)) + string(rune('a'+i%26)), Data: bytes.Repeat([]byte{byte(i)}, 60<<10)})
	}
	errs = CheckLimits(p, Admin, "priya", map[string][]byte{".bashrc": bytes.Repeat([]byte{200}, 64<<10)}, nil)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "the admin dotfiles of every admin account would hold 4.1 MiB together, each distinct file counted once (now 4 MiB); C1 allows at most 4 MiB in a bundle") {
		t.Errorf("%v", errs)
	}
	// The same content as another's counts once.
	if errs := CheckLimits(p, Admin, "priya", map[string][]byte{".bashrc": p.AdminDotfiles["tim"][0].Data}, nil); len(errs) != 0 {
		t.Errorf("%v", errs)
	}
}

func TestDirHome(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".config", "nvim"), 0o755)
	os.WriteFile(filepath.Join(home, ".bashrc"), []byte("hi\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".config", "run.sh"), []byte("#!/bin/sh\n"), 0o755)
	os.Symlink(filepath.Join(home, ".bashrc"), filepath.Join(home, ".profile"))
	os.Symlink(filepath.Join(home, ".config"), filepath.Join(home, ".cfg"))
	os.WriteFile(filepath.Join(home, ".big"), make([]byte, 100), 0o644)
	h := DirHome{Dir: home}
	read := func(p string, max int64) HomeFile {
		t.Helper()
		f, err := h.Read(p, max)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := read(".bashrc", 100); f.Kind != Regular || string(f.Data) != "hi\n" || f.Mode != 420 {
		t.Errorf("%+v", f)
	}
	if f := read(".config/run.sh", 100); (runtime.GOOS != "windows" && f.Mode != 493) || f.ModeUnknown != (runtime.GOOS == "windows") {
		t.Errorf("%+v", f)
	}
	if f := read(".profile", 100); f.Kind != Link || f.Problem(".profile").Error() != ".profile is a symbolic link; Bunkhouse carries regular files. Push the file it points to by name" {
		t.Errorf("%+v", f)
	}
	if f := read(".cfg/run.sh", 100); f.Kind != Link || f.Path != ".cfg" {
		t.Errorf("a link on the way: %+v", f)
	}
	if f := read(".config/nvim", 100); f.Kind != Dir || !strings.Contains(f.Problem(".config/nvim").Error(), "is a directory") {
		t.Errorf("%+v", f)
	}
	if f := read(".nothing", 100); f.Kind != Missing {
		t.Errorf("%+v", f)
	}
	if f := read(".bashrc/x", 100); f.Kind != Missing {
		t.Errorf("%+v", f)
	}
	if f := read(".big", 10); f.Kind != Regular || f.Data != nil || f.Size != 100 {
		t.Errorf("%+v", f)
	}
}

func TestUnified(t *testing.T) {
	a := "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\neleven\ntwelve\n"
	b := strings.Replace(strings.Replace(a, "two\n", "TWO\n", 1), "eleven\n", "eleven\nand a half\n", 1)
	want := `--- a
+++ b
@@ -1,5 +1,5 @@
 one
-two
+TWO
 three
 four
 five
@@ -9,4 +9,5 @@
 nine
 ten
 eleven
+and a half
 twelve
`
	if got := Unified("a", "b", []byte(a), []byte(b)); got != want {
		t.Errorf("got\n%s", got)
	}
	if got := Unified("a", "b", []byte("x\n"), []byte("x")); !strings.Contains(got, "-x\n+x\n\\ No newline at end of file\n") {
		t.Errorf("got\n%s", got)
	}
	if got := Unified("a", "b", []byte(""), []byte("new\n")); got != "--- a\n+++ b\n@@ -0,0 +1 @@\n+new\n" {
		t.Errorf("got\n%s", got)
	}
	if got := Unified("a", "b", []byte("\x00\x01"), []byte("x")); !strings.HasPrefix(got, "Binary files a (2 bytes, sha256:") {
		t.Errorf("got\n%s", got)
	}
	if Unified("a", "b", []byte("same"), []byte("same")) != "" {
		t.Error("equal files differ")
	}
	var many, other strings.Builder
	for i := range 3000 {
		many.WriteString("line\n")
		other.WriteString(strings.Repeat("x", i%7+1) + "\n")
	}
	if got := Unified("a", "b", []byte(many.String()), []byte(other.String())); !strings.Contains(got, "differ in too many lines to show") {
		t.Errorf("got %.200s", got)
	}
}

func TestRecordAndRestore(t *testing.T) {
	home := t.TempDir()
	if rec, err := ReadRecord(home); err != nil || len(rec.Files) != 0 {
		t.Fatal(rec, err)
	}
	// The hook's record: its links and notices are kept.
	os.MkdirAll(filepath.Join(home, ".local/state/bunkhouse"), 0o700)
	data, _ := accountview.MarshalHome(accountview.HomeRecord{
		Files:   map[string]accountview.HomeFile{".bashrc": {Hash: "sha256:old", Source: "team", Changed: true, Notified: "sha256:n"}},
		Links:   map[string]string{".hf-token": "/run/bunkhouse/secrets/hf-token"},
		Pending: []string{"bunkhouse: a notice"},
	})
	os.WriteFile(filepath.Join(home, RecordFile), data, 0o600)
	if err := Recorded(home, map[string]accountview.HomeFile{".vimrc": {Hash: "sha256:new", Source: "own"}, ".bashrc": {Hash: "sha256:newer", Source: "team"}}); err != nil {
		t.Fatal(err)
	}
	rec, err := ReadRecord(home)
	if err != nil || rec.Files[".bashrc"] != (accountview.HomeFile{Hash: "sha256:newer", Source: "team"}) || rec.Files[".vimrc"].Hash != "sha256:new" ||
		rec.Links[".hf-token"] == "" || len(rec.Pending) != 1 {
		t.Fatalf("%+v %v", rec, err)
	}
	if h := Hashes(rec); h[".vimrc"] != "sha256:new" {
		t.Error(h)
	}

	os.WriteFile(filepath.Join(home, ".vimrc"), []byte("mine\n"), 0o640)
	backup := BackupName(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	if backup != ".local/state/bunkhouse/backup/2026-12-17T10-00-00Z" {
		t.Error(backup)
	}
	kept, err := Restore(home, ".vimrc", []byte("policy\n"), 493, backup)
	if err != nil || kept != backup+"/.vimrc" {
		t.Fatal(kept, err)
	}
	if data, _ := os.ReadFile(filepath.Join(home, kept)); string(data) != "mine\n" {
		t.Errorf("backup %q", data)
	}
	info, _ := os.Stat(filepath.Join(home, ".vimrc"))
	if data, _ := os.ReadFile(filepath.Join(home, ".vimrc")); string(data) != "policy\n" || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o755) {
		t.Errorf("restored %q %v", data, info.Mode())
	}
	// A new file has nothing to keep; a link is not written through.
	if kept, err := Restore(home, ".config/git/config", []byte("g\n"), 420, backup); err != nil || kept != "" {
		t.Error(kept, err)
	}
	os.Symlink("/etc/passwd", filepath.Join(home, ".link"))
	if _, err := Restore(home, ".link", []byte("x"), 420, backup); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Error(err)
	}
}

func TestFromPolicyAndView(t *testing.T) {
	p := &load.Policy{
		Dotfiles:      []load.FileEntry{{Path: ".bashrc", Mode: 420, Data: []byte("team\n")}, {Path: ".vimrc", Mode: 420, Data: []byte("team vim\n")}},
		OwnDotfiles:   map[string][]load.FileEntry{"sarah": {{Path: ".vimrc", Mode: 420, Data: []byte("mine\n")}}},
		AdminDotfiles: map[string][]load.FileEntry{"tim": {{Path: ".bashrc", Mode: 493, Data: []byte("admin\n")}}},
	}
	files := FromPolicy(p, "sarah", false)
	if len(files) != 2 || files[0].Kind != Team || files[1].Kind != Own || !files[1].OverTeam || string(files[1].Data) != "mine\n" {
		t.Errorf("%+v", files)
	}
	if files := FromPolicy(p, "tim", true); len(files) != 1 || files[0].Kind != Admin || files[0].Mode != 493 {
		t.Errorf("%+v", files)
	}

	dir := t.TempDir()
	team, own := filepath.Join(dir, "team"), filepath.Join(dir, "own")
	os.MkdirAll(team, 0o755)
	os.MkdirAll(own, 0o755)
	os.WriteFile(filepath.Join(team, ".bashrc"), []byte("team\n"), 0o644)
	os.WriteFile(filepath.Join(own, ".vimrc"), []byte("tampered\n"), 0o644)
	v := &accountview.View{
		Team: []accountview.ViewFile{{Path: ".bashrc", Mode: 420, Hash: signing.HashOf([]byte("team\n")).String()}, {Path: ".inputrc", Mode: 420, Hash: "sha256:00"}},
		Own:  []accountview.ViewFile{{Path: ".vimrc", Mode: 420, Hash: signing.HashOf([]byte("mine\n")).String()}},
	}
	files = FromView(v, Dirs{Team: team, Own: own})
	if len(files) != 3 || string(files[0].Data) != "team\n" || files[1].Data != nil || !strings.Contains(files[1].Unavailable, "does not have its content") ||
		files[2].Data != nil || !strings.Contains(files[2].Unavailable, "does not match the policy's hash") {
		t.Errorf("%+v", files)
	}

	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".bashrc"), []byte("team\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".vimrc"), []byte("changed\n"), 0o644)
	rows, err := Compare(DirHome{Dir: home}, files, map[string]string{".vimrc": "sha256:x"})
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].Status != Same || rows[1].Status != Absent || rows[2].Status != Changed || rows[2].Recorded != "sha256:x" {
		t.Errorf("%+v", rows)
	}
}
