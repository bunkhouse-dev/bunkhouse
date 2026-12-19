package author

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
)

// A change that adds a tag and a host signs without their retired-ids lines
// written by hand, and sign appends them. C1, "retired-ids": "bunkhouse sign
// appends the line the first time it signs one, and nothing ever gets a
// second line."
func TestSignAppendsRetiredLines(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	dir := t.TempDir()
	w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	base := copyDir(t, dir)

	// The first-login example with only the lines for IDs, which the
	// allocator writes.
	change := copyDir(t, dir)
	addFirstLogin(t, change)
	path := filepath.Join(change, "retired-ids")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for l := range strings.Lines(string(data)) {
		if f := strings.Fields(l); f[0] == "uid" || f[0] == "subid" || f[0] == "gid" {
			ids = append(ids, l)
		}
	}
	idsOnly := strings.Join(ids, "")
	if err := os.WriteFile(path, []byte(idsOnly), 0o644); err != nil {
		t.Fatal(err)
	}

	// No to the question writes nothing, retired-ids included.
	if r := w.run("tim", "no\n", signCommand, "sign", "--base", base, "--dir", change, "--key", key); r.code == 0 {
		t.Fatalf("sign after no: %+v", r)
	}
	if got, _ := os.ReadFile(path); string(got) != idsOnly {
		t.Errorf("retired-ids changed after no:\n%s", got)
	}

	// A co-signer appends nothing: check 16 refuses the change as it is.
	if r := w.run("tim", "", signCommand, "sign", "--cosign", "--base", base, "--dir", change, "--key", key, "--yes"); r.code == 0 || !strings.Contains(r.stderr, "blocking 16") {
		t.Errorf("co-signing a change without its retired-ids lines: %+v", r)
	}

	w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", change, "--key", key, "--yes"))
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := idsOnly +
		"tag dev delegated 2026-12-17\n" +
		"host_key ed25519:E3jd1jkxuRiV/iJRKjvVm4bmwiIXj6Y+J33UcEyjn5E= dev-1 2026-12-17\n" +
		"age_recipient age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq dev-1 2026-12-17\n"
	if string(got) != want {
		t.Errorf("retired-ids after sign:\n%s\nwant:\n%s", got, want)
	}

	// Signing again appends nothing more.
	w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", change, "--key", key, "--yes"))
	if again, _ := os.ReadFile(path); string(again) != want {
		t.Errorf("retired-ids after a second sign:\n%s", again)
	}
}

// A policy directory with no retired-ids, as init leaves it, gets the file
// from the first sign that adds a tag.
func TestSignWritesRetiredFile(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	dir := t.TempDir()
	w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	base := copyDir(t, dir)
	change := copyDir(t, dir)
	if err := os.MkdirAll(filepath.Join(change, "machines"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(change, "machines/dev.yaml"), []byte("schema: 1\nkind: delegated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", change, "--key", key, "--yes"))
	got, err := os.ReadFile(filepath.Join(change, "retired-ids"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "tag dev delegated 2026-12-17\n" {
		t.Errorf("retired-ids after sign:\n%s", got)
	}
}
