package author

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
)

func TestAnchorOptions(t *testing.T) {
	w := newWorld(t)
	r := w.must(w.run("tim", "", signCommand, "sign", "--show-anchors"))
	if !strings.Contains(r.stdout, "No anchor is configured") {
		t.Errorf("show-anchors with nothing:\n%s", r.stdout)
	}
	// Tools do not run without an anchor.
	r = w.run("tim", "", signCommand, "sign", "--base", t.TempDir(), "--key", "k")
	if r.code == 0 || !strings.Contains(r.stderr, "no anchor is configured") {
		t.Errorf("sign without an anchor: %+v", r)
	}
	if r := w.run("tim", "", signCommand, "sign", "--trust-anchor", "bha1:nope"); r.code == 0 {
		t.Error("--trust-anchor took a string that is not an anchor")
	}
	a := "bha1:org-aaaaaaaaaa:1:" + strings.Repeat("a", 64) + ":1:" + strings.Repeat("b", 64)
	b := "bha1:org-aaaaaaaaaa:2:" + strings.Repeat("c", 64) + ":3:" + strings.Repeat("d", 64)
	w.must(w.run("tim", "", signCommand, "sign", "--trust-anchor", a))
	r = w.must(w.run("tim", "", signCommand, "sign", "--trust-anchor", b))
	if !strings.Contains(r.stdout, "The tools remembered "+a) || strings.Contains(r.stdout, "now holds this one") {
		t.Errorf("a second --trust-anchor:\n%s", r.stdout)
	}
	r = w.must(w.run("tim", "", signCommand, "sign", "--show-anchors"))
	if !strings.Contains(r.stdout, a) || !strings.Contains(r.stdout, b) || !strings.Contains(r.stdout, "remembered anchor is the newer") {
		t.Errorf("show-anchors:\n%s", r.stdout)
	}
	// Usage errors.
	for _, args := range [][]string{
		{"sign"},
		{"sign", "--base", "x", "--key", "k", "--bump", "--cosign"},
		{"sign", "extra"},
	} {
		if r := w.run("tim", "", signCommand, args...); r.code != 2 {
			t.Errorf("%q: exit code %d, want 2", args, r.code)
		}
	}
	if r := w.run("tim", "", initCommand, "init", "--dir", t.TempDir()); r.code != 2 {
		t.Errorf("init with no admin: exit code %d, want 2", r.code)
	}
	if r := w.run("tim", "", initCommand, "init", "--cosign"); r.code != 2 {
		t.Errorf("init --cosign with no key: exit code %d, want 2", r.code)
	}
}

func TestCosignEdges(t *testing.T) {
	w := newWorld(t)
	tomKey := w.key("tim", sshsig.KeyTypeEd25519)
	priyaKey := w.key("priya", sshsig.KeyTypeEd25519)
	dir := t.TempDir()
	w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+tomKey, "--admin", "priya="+priyaKey, "--key", tomKey, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	// Tim again: he has signed, and the record waits for Priya.
	r := w.must(w.run("tim", "", initCommand, "init", "--cosign", "--dir", dir, "--key", tomKey, "--yes"))
	if !strings.Contains(r.stdout, "signed the first record and snapshot already") || anchorRE.MatchString(r.stdout) {
		t.Errorf("init --cosign by the author:\n%s", r.stdout)
	}
	first := w.printedAnchor(w.must(w.run("priya", "", initCommand, "init", "--cosign", "--dir", dir, "--key", priyaKey, "--yes")))

	// A change that carries the base's signed files has nothing to
	// co-sign.
	base := copyDir(t, dir)
	r = w.must(w.run("priya", "", signCommand, "sign", "--cosign", "--base", base, "--dir", copyDir(t, base), "--key", priyaKey, "--yes"))
	if !strings.Contains(r.stdout, "Nothing to co-sign") {
		t.Errorf("co-signing the base:\n%s", r.stdout)
	}
	// A change whose files differ and that nobody authored is refused.
	change := copyDir(t, base)
	addFirstLogin(t, change)
	r = w.run("priya", "", signCommand, "sign", "--cosign", "--base", base, "--dir", change, "--key", priyaKey, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "authored with bunkhouse sign first") {
		t.Errorf("co-signing an unsigned change: %+v", r)
	}
	// One signed on another base is refused: Tim signs on top of a
	// change that is not the base.
	w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", change, "--key", tomKey, "--yes", "--anchor", first.String()))
	later := copyDir(t, change)
	editFile(t, later, "machines/enrolled.yaml", "enrolled_at: 2026-12-17T09:30:00Z", "enrolled_at: 2026-12-17T09:31:00Z")
	w.must(w.run("tim", "", signCommand, "sign", "--base", change, "--dir", later, "--key", tomKey, "--yes", "--anchor", first.String(), "--earlier", base))
	r = w.run("priya", "", signCommand, "sign", "--cosign", "--base", base, "--dir", later, "--key", priyaKey, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "not on the base's snapshot") {
		t.Errorf("co-signing a snapshot signed on another base: %+v", r)
	}
}
