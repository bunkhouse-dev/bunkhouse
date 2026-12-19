package load_test

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
)

// Keys of each allowed type, as key lines without a comment. The security
// keys are the fixtures of internal/signing/sshsig.
const (
	edKey   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"
	ecKey   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAHmpkxTnq+P+yij/sVG3gUdnw239dAs+5lr7mwqFeebfnj7onV+RfbR+GCYVDqrXrNDKXuR2X/oJeTLVSsn7xs="
	skEdKey = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIEjifRGcd7hlf5EoK5u/EmVfX9ZbmKXnyaG+NwN5C3gMAAAABHNzaDo="
	skEcKey = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBG0OHRgCYRxMg1T9Uf+Fk1GM0ooldvJvXWgF6G4Yt5abqQDAhtB90afdnTsUBK7wGWO6bO6eB2oThHohSE9PYfcAAAAEc3NoOg=="

	// The example's bundle key, host key and recipient.
	bundleKey = "4P/tE8TtaP4AUq8eeLPg6Hcw5+im8Bb1hDqXDHIOYZk="
	hostKey   = "ed25519:E3jd1jkxuRiV/iJRKjvVm4bmwiIXj6Y+J33UcEyjn5E="
	recipient = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"

	// zero32 is 32 zero bytes in base64: an Ed25519 point of small order.
	zero32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)

// smallOrderKey is an ssh-ed25519 key line whose key is a point of small
// order.
func smallOrderKey() string {
	blob := ssh.Marshal(struct {
		Name string
		Key  []byte
	}{"ssh-ed25519", make([]byte, 32)})
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

var (
	exampleOnce sync.Once
	exampleTree *memsource.Mem
	exampleErr  error
)

// example returns a copy of the first-login example directory.
func example(t testing.TB) *memsource.Mem {
	t.Helper()
	exampleOnce.Do(func() {
		d, err := dirsource.Open("../testdata/first-login")
		if err != nil {
			exampleErr = err
			return
		}
		defer d.Close()
		exampleTree, exampleErr = memsource.Copy(d, load.MaxFileSize)
	})
	if exampleErr != nil {
		t.Fatal(exampleErr)
	}
	return exampleTree.Clone()
}

// edit replaces the first old in a file of the tree with new.
func edit(t testing.TB, m *memsource.Mem, path, old, new string) {
	t.Helper()
	data, ok := m.Read(path)
	if !ok {
		t.Fatalf("edit: no file %s", path)
	}
	if !strings.Contains(string(data), old) {
		t.Fatalf("edit: %s does not hold %q", path, old)
	}
	m.WriteString(path, strings.Replace(string(data), old, new, 1))
}

// appendTo adds text at the end of a file of the tree.
func appendTo(t testing.TB, m *memsource.Mem, path, text string) {
	t.Helper()
	data, _ := m.Read(path)
	m.WriteString(path, string(data)+text)
}

// key writes a finding the way the tests expect it: file, line, severity
// and check.
func key(f load.Finding) string {
	return fmt.Sprintf("%s:%d %s %d", f.File, f.Line, f.Severity, f.Check)
}

// expect checks that the findings are exactly the ones wanted, in any order.
func expect(t testing.TB, got []load.Finding, want ...string) {
	t.Helper()
	keys := make([]string, len(got))
	for i, f := range got {
		keys[i] = key(f)
	}
	slices.Sort(keys)
	want = slices.Clone(want)
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		var all strings.Builder
		for _, f := range got {
			fmt.Fprintf(&all, "\n\t%s", f)
		}
		t.Errorf("findings %q, want %q:%s", keys, want, all.String())
	}
}

func decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
