package termfmt

import (
	"bytes"
	"strings"
	"testing"
)

func TestForNonTTY(t *testing.T) {
	var b bytes.Buffer
	s := For(&b)
	if s.Active() || s.Width != 0 || s.Color {
		t.Fatalf("buffer got active style: %+v", s)
	}
	if got := ProseWriter(&b); got != &b {
		t.Error("ProseWriter wrapped a non-TTY buffer")
	}
}

func TestWrapIndent(t *testing.T) {
	s := Style{Width: 40}
	got := s.WrapIndent("  1. ", "     ", "GitHub protects the main branch, runs the build job and publishes the bundle.")
	want := strings.Join([]string{
		"  1. GitHub protects the main branch,",
		"     runs the build job and publishes",
		"     the bundle.",
	}, "\n")
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}

	// A single token longer than width is never split mid-word.
	long := "https://github.com/bunkhouse-dev/bunkhouse/releases/latest/download/install.sh"
	got = s.WrapIndent("  ", "  ", "Download "+long+" now.")
	if !strings.Contains(got, "\n  "+long+"\n") {
		t.Errorf("long URL was broken:\n%s", got)
	}

	// Zero width leaves text unwrapped.
	if plain := (Style{}).WrapIndent("  ", "  ", "one two three"); plain != "  one two three" {
		t.Errorf("zero width: %q", plain)
	}
}

func TestProsePreservesCommandsAndWrapsParagraphs(t *testing.T) {
	s := Style{Width: 50, Color: true}
	in := strings.Join([]string{
		"Every allowed local group:",
		"  none",
		"",
		"Warning: tim has one signing key. If it is lost, nobody can sign a new admins record.",
		"  + tim becomes an admin and can sign policy, with one signing key",
		"  - priya is no longer an admin and loses all signing authority",
		"  Nothing changes in authority: this is a bump that replaces an abandoned change.",
		"  dev-2:",
		"    host_key: \"ed25519:AAAA\"",
		"- Run this on the machine after merging the change into main",
		"  curl -fsSL https://bunkhouse.io/install-machine.sh | sudo sh -s -- -anchor bha1:abc",
		"  Log in                group:team",
	}, "\n")
	got := s.Prose(in)

	if !strings.Contains(got, "\x1b[1mEvery allowed local group:\x1b[0m") {
		t.Errorf("heading not bolded:\n%s", got)
	}
	if !strings.Contains(got, "\x1b[1;33mWarning:\x1b[0m tim has one signing key.") {
		t.Errorf("warning not highlighted:\n%s", got)
	}
	if !strings.Contains(got, "  \x1b[32m+\x1b[0m tim becomes an admin") || !strings.Contains(got, "\n    one signing key") {
		t.Errorf("indented addition not wrapped/green:\n%s", got)
	}
	if !strings.Contains(got, "  \x1b[31m-\x1b[0m priya is no longer an admin") || !strings.Contains(got, "\n    signing authority") {
		t.Errorf("indented removal not wrapped/red:\n%s", got)
	}
	if !strings.Contains(got, "\n  that replaces an abandoned change.") {
		t.Errorf("indented prose not wrapped:\n%s", got)
	}
	if !strings.Contains(got, "  dev-2:\n    host_key: \"ed25519:AAAA\"") {
		t.Errorf("YAML stanza was altered:\n%s", got)
	}
	if !strings.Contains(got, "\n  into main") {
		t.Errorf("bullet hanging indent missing:\n%s", got)
	}
	cmd := "curl -fsSL https://bunkhouse.io/install-machine.sh | sudo sh -s -- -anchor bha1:abc"
	if !strings.Contains(got, "  \x1b[36m"+cmd+"\x1b[0m") {
		t.Errorf("command was wrapped or not cyan:\n%s", got)
	}
	if !strings.Contains(got, "  Log in                group:team") {
		t.Errorf("aligned row was altered:\n%s", got)
	}
}

func TestErrorFormatting(t *testing.T) {
	s := Style{Width: 50, Color: true}
	msg := "git has no author identity set, so init cannot make the first commit.\n\n  git config --global user.name \"Your Name\""
	got := s.Error("bunkhouse init", msg)
	if !strings.HasPrefix(got, "\x1b[1;31mbunkhouse init:\x1b[0m git has no author") {
		t.Errorf("error prefix:\n%s", got)
	}
	if !strings.Contains(got, "  \x1b[36mgit config --global user.name \"Your Name\"\x1b[0m") {
		t.Errorf("command inside error:\n%s", got)
	}
}

func TestProseWriterBuffersLines(t *testing.T) {
	var out bytes.Buffer
	w := &proseWriter{w: &out, style: Style{Width: 30}}
	w.Write([]byte("A long sentence "))
	w.Write([]byte("that wraps cleanly across lines.\n"))
	want := "A long sentence that wraps\ncleanly across lines.\n"
	if out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}
