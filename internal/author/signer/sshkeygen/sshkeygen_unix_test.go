//go:build !windows

// These stand in for ssh-keygen with a shell script.

package sshkeygen_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/author/signer/sshkeygen"
	"bunkhouse.io/internal/signing"
)

// A program that fails gives an error that says so and what it printed.
func TestSignFails(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pub")
	os.WriteFile(key, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd\n"), 0o644)
	script := filepath.Join(dir, "fake-keygen")
	os.WriteFile(script, []byte("#!/bin/sh\necho 'Couldn'\"'\"'t sign: agent refused operation' >&2\nexit 255\n"), 0o755)
	s, err := sshkeygen.New(key, sshkeygen.Options{Program: script})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Sign(t.Context(), signing.SnapshotDomain, []byte("x"))
	if err == nil || !strings.Contains(err.Error(), "agent refused operation") {
		t.Errorf("Sign: %v", err)
	}

	// One that succeeds and writes no signature.
	os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	if _, err := s.Sign(t.Context(), signing.SnapshotDomain, []byte("x")); err == nil {
		t.Error("Sign succeeded with no signature written")
	}
}

// ssh-keygen's "Signing file" and "Write signature to" lines are not shown;
// what it asks of the admin is, even when it comes in pieces.
func TestNoiseHidden(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pub")
	os.WriteFile(key, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd\n"), 0o644)
	script := filepath.Join(dir, "fake-keygen")
	os.WriteFile(script, []byte("#!/bin/sh\nprintf 'Signing file %s\\n' \"$7\" >&2\nprintf 'Sign' >&2\nprintf 'ature not made\\nConfirm user presence for key ED25519-SK\\n' >&2\nprintf 'Write sig' >&2\nprintf 'nature to %s.sig\\nWrite' >&2\nprintf 'r\\n' >&2\nprintf 'Si' >&2\nexit 255\n"), 0o755)
	var shown strings.Builder
	s, err := sshkeygen.New(key, sshkeygen.Options{Program: script, Stderr: &shown})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(t.Context(), signing.SnapshotDomain, []byte("x")); err == nil {
		t.Fatal("Sign succeeded")
	}
	if want := "Signature not made\nConfirm user presence for key ED25519-SK\nWriter\nSi"; shown.String() != want {
		t.Errorf("shown %q, want %q", shown.String(), want)
	}
}

// A security key that fails to sign gets a hint about security keys; an
// ordinary key does not.
func TestSecurityKeyHint(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-keygen")
	os.WriteFile(script, []byte("#!/bin/sh\necho 'Signing failed: invalid format' >&2\nexit 255\n"), 0o755)
	for name, line := range map[string]string{
		"sk":    "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIEjifRGcd7hlf5EoK5u/EmVfX9ZbmKXnyaG+NwN5C3gMAAAABHNzaDo= yubikey\n",
		"plain": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd\n",
	} {
		key := filepath.Join(dir, name+".pub")
		os.WriteFile(key, []byte(line), 0o644)
		s, err := sshkeygen.New(key, sshkeygen.Options{Program: script})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Sign(t.Context(), signing.SnapshotDomain, []byte("x"))
		if err == nil || !strings.Contains(err.Error(), "invalid format") {
			t.Fatalf("%s: Sign: %v", name, err)
		}
		if got := strings.Contains(err.Error(), "This is a security key"); got != (name == "sk") {
			t.Errorf("%s: hint shown %v: %v", name, got, err)
		}
	}
}
