package author

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// A team of one starts an organisation with one key, signs the first-login
// example on top, and each result verifies as a host verifies it. C1, "A
// team of one": "The admin authors, and the release check passes with that
// one signature. Nothing ever waits for a co-signer."
func TestTeamOfOneFirstLogin(t *testing.T) {
	for _, keyType := range []string{sshsig.KeyTypeEd25519SK, sshsig.KeyTypeECDSASK, sshsig.KeyTypeEd25519, sshsig.KeyTypeECDSA} {
		t.Run(keyType, func(t *testing.T) {
			w := newWorld(t)
			key := w.key("tim", keyType)
			dir := filepath.Join(t.TempDir(), "policy")

			r := w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
			// "init says what that means and asks for a second signing key".
			for _, want := range []string{"A team of one", "Warning: tim has one signing key", "+ tim becomes an admin", "The first anchor of"} {
				if !strings.Contains(r.stdout, want) {
					t.Errorf("init does not say %q:\n%s", want, r.stdout)
				}
			}
			first := w.printedAnchor(r)
			if first.Version != 1 || first.PolicySerial != 1 {
				t.Errorf("the first anchor is %s", first)
			}
			// One signature for the record and one for the snapshot.
			if w.touches[key] != 2 {
				t.Errorf("init asked the key for %d signatures, want 2", w.touches[key])
			}
			// The anchor is configured and remembered on tim's machine.
			if got, err := w.store("tim").Configured("", ""); err != nil || got.Anchor != first {
				t.Errorf("configured anchor: %v, %v", got, err)
			}
			if got, _ := w.store("tim").Remembered(first.OrgID); got == nil || *got != first {
				t.Errorf("remembered: %v", got)
			}
			// "An empty organisation: what bunkhouse init writes and
			// nothing else ... It must pass bunkhouse check".
			entries, _ := os.ReadDir(dir)
			if len(entries) != 3 {
				t.Errorf("init wrote %d files, want admins.yaml and the two signed files", len(entries))
			}
			s1 := releaseCheck(t, dir, first, w.now.Unix(), noFind)
			// A host enrolled from the anchor holds the first snapshot.
			if _, err := hostVerify(t, dir, first.Pin(), first.Snapshot(), nil, w.now.Unix()); err != nil {
				t.Errorf("a host refuses the first snapshot: %v", err)
			}
			s1Payload := readDir(t, dir).snapshot.Payload

			// The first login: the accepted policy is what init wrote, and
			// the proposed change adds a person, a group, a tag and a host.
			base := copyDir(t, dir)
			addFirstLogin(t, dir)
			w.now = w.now.Add(3600e9)
			r = w.must(w.run("tim", "y\n", signCommand, "sign", "--base", base, "--dir", dir, "--key", key))
			for _, want := range []string{"+ host dev-1 is in the signed host list, with tags dev", "+ tag dev (delegated)", "Admins (admins.yaml): unchanged", "Snapshot 2, replacing 1"} {
				if !strings.Contains(r.stdout, want) {
					t.Errorf("sign does not say %q:\n%s", want, r.stdout)
				}
			}
			second := w.printedAnchor(r)
			s2 := releaseCheck(t, dir, first, w.now.Unix(), findIn(s1Payload))
			if s2.PolicySerial != 2 || s2.Prev != s1.Hash || second.SnapshotHash != s2.Hash {
				t.Errorf("snapshot 2: serial %d, prev %s; anchor %s", s2.PolicySerial, s2.Prev, second)
			}
			// A host that holds snapshot 1 takes snapshot 2.
			if _, err := hostVerify(t, dir, first.Pin(), first.Snapshot(), nil, w.now.Unix()); err != nil {
				t.Errorf("a host holding snapshot 1 refuses snapshot 2: %v", err)
			}

			// Accepted. Signing again with nothing changed signs nothing.
			base = copyDir(t, dir)
			before := w.touches[key]
			r = w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", dir, "--key", key))
			if !strings.Contains(r.stdout, "Nothing to sign") || w.touches[key] != before {
				t.Errorf("an unchanged change was signed:\n%s", r.stdout)
			}
		})
	}
}

// A second signing key, given at init, and the snapshot hosts verify. The
// ssh-ed25519 key is plain and the other a security key: hardware keys are
// optional and may be mixed.
func TestInitTwoKeys(t *testing.T) {
	w := newWorld(t)
	k1 := w.key("laptop", sshsig.KeyTypeEd25519)
	k2 := w.key("backup", sshsig.KeyTypeEd25519SK)
	dir := t.TempDir()
	// Without --key, init does not guess which of two keys signs.
	r := w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+k1, "--admin", "tim="+k2, "--bundle-key", bundleKey(t, "build-1"), "--yes")
	if r.code == 0 {
		t.Fatal("init chose a key of two")
	}
	r = w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+k1, "--admin", "tim="+k2, "--key", k2, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	if strings.Contains(r.stdout, "Warning") {
		t.Errorf("init warns with two keys:\n%s", r.stdout)
	}
	a := w.printedAnchor(r)
	releaseCheck(t, dir, a, w.now.Unix(), noFind)
	yaml, _ := os.ReadFile(filepath.Join(dir, "admins.yaml"))
	// The comments of the .pub files are kept for people, and the keys
	// are in one entry.
	if !strings.Contains(string(yaml), " laptop@laptop\"\n") || strings.Count(string(yaml), "  tim:\n") != 1 {
		t.Errorf("admins.yaml:\n%s", yaml)
	}
}

func TestInitRefuses(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	bk := bundleKey(t, "build-1")

	// "It refuses to run when an anchor is configured anywhere".
	w.env[anchors.EnvAnchor] = "bha1:anything"
	r := w.run("tim", "", initCommand, "init", "--dir", t.TempDir(), "--admin", "tim="+key, "--bundle-key", bk, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "BUNKHOUSE_ANCHOR") {
		t.Errorf("init ran with BUNKHOUSE_ANCHOR set: %+v", r)
	}
	delete(w.env, anchors.EnvAnchor)

	// "... and when the policy directory already has an admins.chain.json."
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "admins.chain.json"), []byte("{}\n"), 0o644)
	r = w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bk, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "admins.chain.json") {
		t.Errorf("init ran over a chain: %+v", r)
	}

	// Options that would make a bad admins.yaml, or a key no admin has.
	other := w.key("other", sshsig.KeyTypeEd25519)
	for name, args := range map[string][]string{
		"quorum above the admins": {"--admin", "tim=" + key, "--quorum", "2,1,1"},
		"a name that is not one":  {"--admin", "Tim=" + key},
		"a bad duration":          {"--admin", "tim=" + key, "--ttl-login", "7 days"},
		"a key of no admin":       {"--admin", "tim=" + key, "--key", other},
		"a key twice":             {"--admin", "tim=" + key, "--admin", "amy=" + key, "--key", key},
		"security keys required":  {"--admin", "tim=" + key, "--require-security-keys"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			r := w.run("tim", "", initCommand, append([]string{"init", "--dir", dir, "--bundle-key", bk, "--yes"}, args...)...)
			if r.code == 0 {
				t.Errorf("init accepted it:\n%s", r.stdout)
			}
			if _, err := os.Stat(filepath.Join(dir, "admins.chain.json")); !errors.Is(err, os.ErrNotExist) {
				t.Error("init wrote a chain")
			}
		})
	}

	// Saying no signs nothing and writes nothing.
	dir = t.TempDir()
	r = w.run("tim", "n\n", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bk)
	if r.code == 0 || w.touches[key] != 0 {
		t.Errorf("init signed after no: %+v", r)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("init wrote %d files after no", len(entries))
	}
}

// Quorum 2 with a co-signer, from genesis on. C1, case 1: "Genesis with two
// admins: Tim creates the first record and Priya must co-sign it."
func TestQuorumTwo(t *testing.T) {
	w := newWorld(t)
	tomKey := w.key("tim", sshsig.KeyTypeEd25519SK)
	priyaKey := w.key("priya", sshsig.KeyTypeECDSA)
	dir := t.TempDir()

	r := w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+tomKey, "--admin", "priya="+priyaKey,
		"--key", tomKey, "--quorum", "2,2,2", "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	if anchorRE.MatchString(r.stdout) {
		t.Fatalf("init printed an anchor for a record that has not reached its quorum:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, "init --cosign") {
		t.Errorf("init does not say how to co-sign:\n%s", r.stdout)
	}
	if _, err := w.store("tim").Configured("", ""); !errors.Is(err, anchors.ErrNoAnchor) {
		t.Errorf("tim's machine configured an anchor: %v", err)
	}

	// Priya co-signs on her machine. The bytes do not change.
	before := readDir(t, dir)
	r = w.must(w.run("priya", "", initCommand, "init", "--cosign", "--dir", dir, "--key", priyaKey, "--yes"))
	first := w.printedAnchor(r)
	after := readDir(t, dir)
	if string(after.chain[0].Payload) != string(before.chain[0].Payload) || string(after.snapshot.Payload) != string(before.snapshot.Payload) {
		t.Error("co-signing changed the signed bytes")
	}
	if len(after.chain[0].Signatures) != 2 || len(after.snapshot.Signatures) != 2 {
		t.Errorf("signatures: %d and %d", len(after.chain[0].Signatures), len(after.snapshot.Signatures))
	}
	s1 := releaseCheck(t, dir, first, w.now.Unix(), noFind)

	// Tim takes the anchor from Priya: the memory is replaced by hand and,
	// with no anchor configured, the configuration gets it too.
	w.must(w.run("tim", "", signCommand, "sign", "--trust-anchor", first.String()))
	if got, err := w.store("tim").Configured("", ""); err != nil || got.Anchor != first {
		t.Errorf("tim's configured anchor: %v, %v", got, err)
	}

	// The first-login change: Tim authors, and the snapshot waits for
	// Priya.
	base := copyDir(t, dir)
	addFirstLogin(t, dir)
	r = w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", dir, "--key", tomKey, "--yes"))
	if anchorRE.MatchString(r.stdout) || !strings.Contains(r.stdout, "waits for a co-signer among: priya") {
		t.Errorf("sign with one of two:\n%s", r.stdout)
	}
	// The release check fails until it is co-signed.
	files := readDir(t, dir)
	records, _ := signing.ToolWalk(files.chain, w.now.Unix())
	if _, err := signing.VerifyAdminSigned(files.snapshot.Payload, signing.SnapshotDomain, files.snapshot.Signatures,
		signing.Judge{Admins: records[0].Admins, Quorum: 2, Domain: signing.SnapshotDomain}); !errors.Is(err, signing.ErrQuorum) {
		t.Errorf("one signature of two passes: %v", err)
	}

	// Priya co-signs on the same base. She sees the change against the
	// base, not against Tim's attempt.
	r = w.must(w.run("priya", "", signCommand, "sign", "--cosign", "--base", base, "--dir", dir, "--key", priyaKey, "--yes", "--anchor", first.String()))
	if !strings.Contains(r.stdout, "+ host dev-1") {
		t.Errorf("the co-signer is not shown the change:\n%s", r.stdout)
	}
	second := w.printedAnchor(r)
	s2 := releaseCheck(t, dir, first, w.now.Unix(), findIn(before.snapshot.Payload))
	if s2.PolicySerial != 2 || s2.Prev != s1.Hash || second.PolicySerial != 2 {
		t.Errorf("snapshot 2: %d, prev %s", s2.PolicySerial, s2.Prev)
	}
	// Co-signing again adds nothing.
	r = w.must(w.run("priya", "", signCommand, "sign", "--cosign", "--base", base, "--dir", dir, "--key", priyaKey, "--yes", "--anchor", first.String()))
	if !strings.Contains(r.stdout, "signed everything") {
		t.Errorf("a second co-signature:\n%s", r.stdout)
	}

	// A change to admins.yaml: a new record that the old set's quorum
	// signs, and a new snapshot under it. Both admins sign both.
	accepted := copyDir(t, dir)
	editFile(t, dir, "admins.yaml", "privileged: 24h", "privileged: 12h")
	w.now = w.now.Add(60e9)
	r = w.must(w.run("tim", "", signCommand, "sign", "--base", accepted, "--dir", dir, "--key", tomKey, "--yes"))
	if !strings.Contains(r.stdout, "signed as admins record version 2") || !strings.Contains(r.stdout, "Admins record version 2: 1 of the 2") {
		t.Errorf("sign of an admins change:\n%s", r.stdout)
	}
	// A co-signer whose copy of admins.yaml differs is refused.
	tampered := copyDir(t, dir)
	editFile(t, tampered, "admins.yaml", "privileged: 12h", "privileged: 6h")
	r = w.run("priya", "", signCommand, "sign", "--cosign", "--base", accepted, "--dir", tampered, "--key", priyaKey, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "admins.yaml does not say what admins record version 2 says") {
		t.Errorf("co-signing a record that admins.yaml does not give: %+v", r)
	}
	r = w.must(w.run("priya", "", signCommand, "sign", "--cosign", "--base", accepted, "--dir", dir, "--key", priyaKey, "--yes"))
	third := w.printedAnchor(r)
	if third.Version != 2 || third.PolicySerial != 3 {
		t.Errorf("the anchor after the admins change is %s", third)
	}
	releaseCheck(t, dir, first, w.now.Unix(), findIn(before.snapshot.Payload, readDir(t, accepted).snapshot.Payload))
}

// C1: "A base whose snapshot is not the remembered one or built on it is
// refused", with "update your copy of the policy directory". Then the way
// out: the memory replaced by hand with the builder's anchor.
func TestOldBaseAndReplacement(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	dir := t.TempDir()
	first := w.printedAnchor(w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes")))
	at1 := copyDir(t, dir)

	// Snapshot 2 with the first login, accepted and then seen at the base,
	// so the tools remember 2.
	addFirstLogin(t, dir)
	w.must(w.run("tim", "", signCommand, "sign", "--base", at1, "--dir", dir, "--key", key, "--yes"))
	at2 := copyDir(t, dir)
	w.must(w.run("tim", "", signCommand, "sign", "--base", at2, "--dir", copyDir(t, at2), "--key", key, "--yes"))
	remembered, _ := w.store("tim").Remembered(first.OrgID)
	if remembered == nil || remembered.PolicySerial != 2 {
		t.Fatalf("the memory is %v, want snapshot 2", remembered)
	}

	// An old copy of the policy directory, at 1, is refused.
	change := copyDir(t, at1)
	addFirstLogin(t, change)
	editFile(t, change, "machines/dev.yaml", "sudo: [user:tim]\n", "")
	r := w.run("tim", "", signCommand, "sign", "--base", at1, "--dir", change, "--key", key, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "update your copy of the policy directory") {
		t.Errorf("an old base was not refused: %+v", r)
	}

	// Someone with write access gets another snapshot 2, signed on 1 in a
	// change that was never accepted, published. Every tool refuses it.
	fork := copyDir(t, at1)
	addFirstLogin(t, fork)
	editFile(t, fork, "machines/enrolled.yaml", "enrolled_at: 2026-12-17T09:30:00Z", "enrolled_at: 2026-12-17T09:31:00Z")
	other := newWorld(t)
	other.keys = w.keys
	other.touches = w.touches
	other.must(other.run("thief", "", signCommand, "sign", "--base", at1, "--dir", fork, "--key", key, "--yes", "--anchor", first.String()))
	r = w.run("tim", "", signCommand, "sign", "--base", fork, "--dir", copyDir(t, fork), "--key", key, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "update your copy of the policy directory") {
		t.Errorf("a published fork was not refused: %+v", r)
	}

	// Tim replaces the memory with the builder's anchor, which names 1.
	r = w.must(w.run("tim", "", signCommand, "sign", "--trust-anchor", first.String()))
	if !strings.Contains(r.stdout, "The tools now remember "+first.String()) {
		t.Errorf("trust-anchor:\n%s", r.stdout)
	}
	// His tool now takes the published 2 as built on 1, and he signs his
	// change again on top of it as 3.
	next := copyDir(t, fork)
	editFile(t, next, "machines/enrolled.yaml", "enrolled_at: 2026-12-17T09:31:00Z", "enrolled_at: 2026-12-17T09:30:00Z")
	r = w.must(w.run("tim", "", signCommand, "sign", "--base", fork, "--dir", next, "--key", key, "--yes"))
	if a := w.printedAnchor(r); a.PolicySerial != 3 {
		t.Errorf("the change was signed as %d, want 3", a.PolicySerial)
	}
	remembered, _ = w.store("tim").Remembered(first.OrgID)
	if remembered.PolicySerial != 2 {
		t.Errorf("the memory is at %d, want the published 2", remembered.PolicySerial)
	}

	// --show-anchors says what is configured and remembered.
	r = w.must(w.run("tim", "", signCommand, "sign", "--show-anchors"))
	if !strings.Contains(r.stdout, first.String()) || !strings.Contains(r.stdout, remembered.String()) {
		t.Errorf("show-anchors:\n%s", r.stdout)
	}
}

// A bump: authoring with unchanged content. C1, case 3: "An abandoned
// change with a quorum of 2 ... Tim bumps the accepted policy's snapshot and
// Priya can co-sign the bump."
func TestBumpCoSigned(t *testing.T) {
	w := newWorld(t)
	tomKey := w.key("tim", sshsig.KeyTypeEd25519)
	priyaKey := w.key("priya", sshsig.KeyTypeEd25519SK)
	dir := t.TempDir()
	w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+tomKey, "--admin", "priya="+priyaKey,
		"--key", tomKey, "--quorum", "1,2,1", "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	first := w.printedAnchor(w.must(w.run("priya", "", initCommand, "init", "--cosign", "--dir", dir, "--key", priyaKey, "--yes")))

	// Both verified a signed snapshot 2 on a proposed change that was
	// abandoned.
	accepted := copyDir(t, dir)
	abandoned := copyDir(t, dir)
	addFirstLogin(t, abandoned)
	w.must(w.run("tim", "", signCommand, "sign", "--base", accepted, "--dir", abandoned, "--key", tomKey, "--yes", "--anchor", first.String()))
	w.must(w.run("priya", "", signCommand, "sign", "--cosign", "--base", accepted, "--dir", abandoned, "--key", priyaKey, "--yes"))

	// Tim bumps the accepted policy, and Priya co-signs the bump.
	bump := copyDir(t, accepted)
	r := w.must(w.run("tim", "", signCommand, "sign", "--bump", "--base", accepted, "--dir", bump, "--key", tomKey, "--yes", "--anchor", first.String()))
	if !strings.Contains(r.stdout, "this is a bump") {
		t.Errorf("the bump is not shown as one:\n%s", r.stdout)
	}
	w.must(w.run("priya", "", signCommand, "sign", "--cosign", "--base", accepted, "--dir", bump, "--key", priyaKey, "--yes"))
	s1 := readDir(t, accepted).snapshot.Payload
	s := releaseCheck(t, bump, first, w.now.Unix(), findIn(s1))
	if s.PolicySerial != 2 {
		t.Errorf("the bump is %d", s.PolicySerial)
	}
	// A host that takes the bump refuses the abandoned snapshot.
	bumped := readDir(t, bump).snapshot
	held := signing.SnapshotRef{PolicySerial: 2, Hash: signing.HashOf(bumped.Payload)}
	if _, err := hostVerify(t, abandoned, first.Pin(), held, nil, w.now.Unix()); err == nil {
		t.Error("a host that holds the bump took the abandoned snapshot")
	}
}

func TestSignRefuses(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	dir := t.TempDir()
	first := w.printedAnchor(w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes")))
	base := copyDir(t, dir)

	cases := []struct {
		name  string
		setup func(dir string)
		key   string
		want  string
	}{
		{"a blocking finding", func(d string) {
			addFirstLogin(t, d)
			editFile(t, d, "machines/enrolled.yaml", "tags: [tag:dev]", "tags: [tag:nope]")
		}, key, "blocking"},
		{"a signed file the loader does not read", func(d string) {
			addFirstLogin(t, d)
			os.MkdirAll(filepath.Join(d, "people/admin-keys"), 0o755)
			os.WriteFile(filepath.Join(d, "people/admin-keys/tim.pub"), []byte("x\n"), 0o644)
		}, key, "people/admin-keys/tim.pub"},
		{"a key of no admin", func(d string) { addFirstLogin(t, d) }, w.key("eve", sshsig.KeyTypeEd25519), "not a signing key of any admin"},
		{"a tag whose kind changed", nil, key, "kind"},
	}
	// The kind case needs a base with the tag. It runs on another machine,
	// so that tim's memory stays at the first snapshot for the others.
	withTag := copyDir(t, dir)
	addFirstLogin(t, withTag)
	w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", withTag, "--key", key, "--yes"))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			from, change, machine := base, copyDir(t, dir), "tim"
			args := []string{"--key", c.key, "--yes", "--anchor", first.String()}
			if c.setup != nil {
				c.setup(change)
			} else {
				// That machine has no copy of the first snapshot: it
				// finds it in an earlier accepted state.
				from, change, machine = withTag, copyDir(t, withTag), "tim-desktop"
				args = append(args, "--earlier", base)
				// retired-ids keeps the tag's kind: check 16 refuses the
				// change, and editing the line would break the prefix
				// rule of check 3 against the base.
				editFile(t, change, "machines/dev.yaml", "kind: delegated\nlogin: [group:engineering]\nsudo: [user:tim]\n", "kind: protected\n")
			}
			r := w.run(machine, "", signCommand, append([]string{"sign", "--base", from, "--dir", change}, args...)...)
			if r.code == 0 || !strings.Contains(r.stderr, c.want) {
				t.Errorf("sign: exit %d, stderr:\n%s\nwant it to mention %q", r.code, r.stderr, c.want)
			}
		})
	}

	// No to the question signs nothing.
	change := copyDir(t, dir)
	addFirstLogin(t, change)
	before := w.touches[key]
	r := w.run("tim", "no\n", signCommand, "sign", "--base", base, "--dir", change, "--key", key)
	if r.code == 0 || w.touches[key] != before {
		t.Errorf("sign signed after no: %+v", r)
	}

	// A co-signer refuses a snapshot that is not what the files give.
	w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", change, "--key", key, "--yes"))
	editFile(t, change, "machines/enrolled.yaml", "enrolled_at: 2026-12-17T09:30:00Z", "enrolled_at: 2026-12-17T09:31:00Z")
	r = w.run("tim", "", signCommand, "sign", "--cosign", "--base", base, "--dir", change, "--key", key, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "not what its files give") {
		t.Errorf("co-signing a snapshot that is not the derivation: %+v", r)
	}
}
