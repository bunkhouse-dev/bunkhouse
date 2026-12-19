package sshkeygen_test

import (
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/author/signer/sshkeygen"
)

// On macOS a security key is signed with Homebrew's ssh-keygen when PATH finds
// Apple's; everything else uses ssh-keygen from PATH.
func TestProgram(t *testing.T) {
	apple := func(string) (string, error) { return "/usr/bin/ssh-keygen", nil }
	brew := func(string) (string, error) { return "/opt/homebrew/bin/ssh-keygen", nil }
	none := func(string) (string, error) { return "", errors.New("not found") }
	only := func(paths ...string) func(string) bool {
		return func(p string) bool {
			for _, q := range paths {
				if p == q {
					return true
				}
			}
			return false
		}
	}
	for _, c := range []struct {
		name   string
		sk     bool
		goos   string
		look   func(string) (string, error)
		exists func(string) bool
		want   string
	}{
		{"plain key on a Mac", false, "darwin", apple, only("/opt/homebrew/bin/ssh-keygen"), "ssh-keygen"},
		{"Apple first, Homebrew on Apple silicon", true, "darwin", apple, only("/opt/homebrew/bin/ssh-keygen"), "/opt/homebrew/bin/ssh-keygen"},
		{"Apple first, Homebrew on Intel", true, "darwin", apple, only("/usr/local/bin/ssh-keygen"), "/usr/local/bin/ssh-keygen"},
		{"Homebrew already first", true, "darwin", brew, only("/opt/homebrew/bin/ssh-keygen"), "ssh-keygen"},
		{"no Homebrew", true, "darwin", apple, only(), "ssh-keygen"},
		{"none on PATH, Homebrew there", true, "darwin", none, only("/opt/homebrew/bin/ssh-keygen"), "/opt/homebrew/bin/ssh-keygen"},
		{"Linux", true, "linux", apple, only("/usr/local/bin/ssh-keygen"), "ssh-keygen"},
		{"Windows", true, "windows", apple, only("/usr/local/bin/ssh-keygen"), "ssh-keygen"},
	} {
		if got := sshkeygen.Program(c.sk, c.goos, c.look, c.exists); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The hint names Homebrew only for Apple's ssh-keygen.
func TestSecurityKeyHintText(t *testing.T) {
	if h := sshkeygen.SecurityKeyHint("darwin", "/usr/bin/ssh-keygen"); !strings.Contains(h, "brew install openssh") {
		t.Errorf("Apple's ssh-keygen: %s", h)
	}
	if h := sshkeygen.SecurityKeyHint("darwin", "/opt/homebrew/bin/ssh-keygen"); strings.Contains(h, "brew") {
		t.Errorf("Homebrew's ssh-keygen: %s", h)
	}
	if h := sshkeygen.SecurityKeyHint("windows", "ssh-keygen"); !strings.Contains(h, "8.9") {
		t.Errorf("Windows: %s", h)
	}
	if h := sshkeygen.SecurityKeyHint("linux", "ssh-keygen"); !strings.Contains(h, "8.2") {
		t.Errorf("Linux: %s", h)
	}
}
