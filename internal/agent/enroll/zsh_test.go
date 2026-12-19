package enroll_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/session"
)

// debianZprofile is /etc/zsh/zprofile as Debian's zsh package ships it.
const debianZprofile = "# /etc/zsh/zprofile: system-wide .zprofile file for zsh(1).\n#\n" +
	"# This file is sourced only for login shells (i.e. shells\n" +
	"# invoked with \"-\" as the first character of argv[0], and\n" +
	"# shells invoked with the -l flag.)\n#\n# Global Order: zshenv, zprofile, zshrc, zlogin\n"

func TestZshLine(t *testing.T) {
	line := session.ZshLine + "\n"
	for _, c := range []struct{ name, in, out string }{
		{"Debian's file", debianZprofile, debianZprofile + line},
		{"empty", "", line},
		{"no final newline", "export A=1", "export A=1\n" + line},
	} {
		got, changed := enroll.AddZshLine([]byte(c.in))
		if !changed || string(got) != c.out {
			t.Errorf("%s: add: %v\n%s", c.name, changed, got)
		}
		if again, changed := enroll.AddZshLine(got); changed || string(again) != c.out {
			t.Errorf("%s: added twice: %v\n%s", c.name, changed, again)
		}
		back, changed := enroll.RemoveZshLine(got)
		want := c.in
		if c.name == "no final newline" {
			want = c.in + "\n"
		}
		if !changed || string(back) != want {
			t.Errorf("%s: remove: %v\n%q", c.name, changed, back)
		}
	}
	if got, changed := enroll.RemoveZshLine([]byte(debianZprofile)); changed || string(got) != debianZprofile {
		t.Errorf("remove from a file without the line: %v", changed)
	}
	// A line that only looks like it, such as one the admin edited, is
	// theirs.
	edited := strings.Replace(line, "emulate sh", "emulate ksh", 1)
	if _, changed := enroll.RemoveZshLine([]byte(debianZprofile + edited)); changed {
		t.Error("an edited line was removed")
	}
}

// Enrolling adds the line to zsh's login profile where zsh is installed,
// keeping the file's mode; unenrolling takes it out and leaves the rest. A
// host without zsh is not touched.
func TestEnrollZsh(t *testing.T) {
	w := newWorld(t)
	f := w.fake
	f.Dirs["/etc/zsh"] = 0o755
	f.Files[session.ZshProfilePath] = []byte(debianZprofile)
	f.Modes[session.ZshProfilePath] = 0o644
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	if got := string(f.Files[session.ZshProfilePath]); got != debianZprofile+session.ZshLine+"\n" || f.Modes[session.ZshProfilePath] != 0o644 {
		t.Errorf("zprofile %o\n%s", f.Modes[session.ZshProfilePath], got)
	}
	if !strings.Contains(w.out.String(), "Added a line to /etc/zsh/zprofile so that zsh login shells read /etc/profile.d/bunkhouse.sh.") {
		t.Errorf("enroll said\n%s", w.out.String())
	}
	f.Ops = nil
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(f.Ops, "write "+session.ZshProfilePath) {
		t.Errorf("enrolling again writes the file again: %q", f.Ops)
	}
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatal(err)
	}
	if got := string(f.Files[session.ZshProfilePath]); got != debianZprofile {
		t.Errorf("after unenroll\n%s", got)
	}

	w = newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.fake.Files[session.ZshProfilePath]; ok || slices.Contains(w.fake.Ops, "write "+session.ZshProfilePath) {
		t.Error("a host without zsh got a zprofile")
	}
}
