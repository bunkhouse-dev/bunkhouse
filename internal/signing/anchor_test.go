package signing_test

import (
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// The anchor of "Where trust starts" in C2, with both hashes written out: the
// example's record hash is the made-up sha256:5d0c... of "Canonical bytes",
// and its snapshot hash is made up the same way.
const (
	exampleRecordHash   = "5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8"
	exampleSnapshotHash = "9a3f71c2d5e8" + "0000000000000000000000000000000000000000000000000000"
	exampleAnchor       = "bha1:org-7f3k2m9xq4:3:" + exampleRecordHash + ":18:" + exampleSnapshotHash
)

// "The six parts, separated by colons: the format tag bha1, the org_id, the
// version of one admins record, the 64 hex digits of that record's hash, a
// policy_serial, and the 64 hex digits of the hash of the snapshot with that
// number."
func TestAnchorParseAndFormat(t *testing.T) {
	a, err := signing.ParseAnchor(exampleAnchor)
	if err != nil {
		t.Fatal(err)
	}
	if a.OrgID != "org-7f3k2m9xq4" || a.Version != 3 || a.RecordHash.String() != "sha256:"+exampleRecordHash ||
		a.PolicySerial != 18 || a.SnapshotHash.String() != "sha256:"+exampleSnapshotHash {
		t.Errorf("ParseAnchor gave %+v", a)
	}
	if got := a.String(); got != exampleAnchor {
		t.Errorf("String() = %q, want %q", got, exampleAnchor)
	}
	if pin := a.Pin(); pin.OrgID != a.OrgID || pin.Version != 3 || pin.Hash != a.RecordHash {
		t.Errorf("Pin() = %+v", pin)
	}
	// The largest numbers an integer may be.
	big := strings.Replace(strings.Replace(exampleAnchor, ":3:", ":9007199254740991:", 1), ":18:", ":9007199254740991:", 1)
	if a, err := signing.ParseAnchor(big); err != nil || a.String() != big {
		t.Errorf("ParseAnchor(%q) = %v, %v", big, a, err)
	}
}

// An anchor has one form; anything else is refused, and the message quotes
// what it was given.
func TestAnchorStrictForm(t *testing.T) {
	parts := strings.Split(exampleAnchor, ":")
	with := func(i int, part string) string {
		changed := append([]string(nil), parts...)
		changed[i] = part
		return strings.Join(changed, ":")
	}
	for name, s := range map[string]string{
		"empty":                       "",
		"five parts":                  strings.Join(parts[:5], ":"),
		"seven parts":                 exampleAnchor + ":1",
		"a colon at the end":          exampleAnchor + ":",
		"a space in front":            " " + exampleAnchor,
		"a newline at the end":        exampleAnchor + "\n",
		"another tag":                 with(0, "bha2"),
		"the tag in capitals":         with(0, "BHA1"),
		"an org id in capitals":       with(1, "org-7F3K2M9XQ4"),
		"an org id cut short":         with(1, "org-7f3k2m9xq"),
		"version 0":                   with(2, "0"),
		"a version with a zero first": with(2, "03"),
		"a version with a sign":       with(2, "+3"),
		"a negative version":          with(2, "-3"),
		"a version over 2^53 - 1":     with(2, "9007199254740992"),
		"a version of 17 digits":      with(2, "10000000000000000"),
		"a version in hex":            with(2, "0x3"),
		"no version":                  with(2, ""),
		"a version with a letter":     with(2, "3a"),
		"a record hash with sha256:":  with(3, "sha256"),
		"a record hash in capitals":   with(3, strings.ToUpper(exampleRecordHash)),
		"a record hash cut short":     with(3, exampleRecordHash[:63]),
		"a record hash too long":      with(3, exampleRecordHash+"0"),
		"policy_serial 0":             with(4, "0"),
		"a policy_serial with a zero": with(4, "018"),
		"a snapshot hash cut short":   with(5, exampleSnapshotHash[:62]),
		"a snapshot hash with a g":    with(5, "g"+exampleSnapshotHash[1:]),
	} {
		_, err := signing.ParseAnchor(s)
		if !errors.Is(err, signing.ErrAnchor) {
			t.Errorf("%s: ParseAnchor(%q) gave %v, want %v", name, s, err, signing.ErrAnchor)
			continue
		}
		checkMessage(t, err)
	}
}

// "A chain and a snapshot are trusted from an anchor when all of these hold:
// 1. The chain contains a record with the anchor's version and hash."
func TestAnchorCheckChain(t *testing.T) {
	b := build(t, chainSpec{})
	records, err := signing.ToolWalk(b.envelopes, headClock)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range b.records {
		a := signing.Anchor{OrgID: r.OrgID, Version: r.Version, RecordHash: r.Hash, PolicySerial: 18}
		if err := a.CheckChain(records); err != nil {
			t.Errorf("the anchor of version %d: %v", i+1, err)
		}
		// The anchor names the record a host pins: the host walk from it
		// reaches the same head.
		head, _, err := signing.HostWalk(b.envelopes, a.Pin(), signing.RetiredKeys{}, headClock)
		if err != nil || head.Hash != b.records[2].Hash {
			t.Errorf("HostWalk from the anchor of version %d: %v", i+1, err)
		}
	}

	good := signing.Anchor{OrgID: orgID, Version: 2, RecordHash: b.records[1].Hash, PolicySerial: 18}
	for name, change := range map[string]func(a *signing.Anchor){
		"another version": func(a *signing.Anchor) { a.Version = 3 },
		"another hash":    func(a *signing.Anchor) { a.RecordHash = b.records[2].Hash },
		"another org_id":  func(a *signing.Anchor) { a.OrgID = "org-0000000000" },
	} {
		a := good
		change(&a)
		if err := a.CheckChain(records); !errors.Is(err, signing.ErrAnchorNotInChain) {
			t.Errorf("%s: got %v, want %v", name, err, signing.ErrAnchorNotInChain)
		}
	}

	// The example under "Tools": "a proposed change replaces
	// admins.chain.json with a new self-signed chain that keeps the same
	// org_id ... the anchor's record is not in the new chain." Here the new
	// chain is signed by an intruder with a key of their own.
	intruder := newPerson(t, "intruder", "sk-ssh-ed25519@openssh.com")
	intruder.Name = "tim"
	replaced := build(t, chainSpec{
		versions: 1,
		edit:     func(_ int, r *signing.AdminsRecord) { r.Admins = []signing.Admin{intruder.Entry()} },
		signers:  func(int, []person) []person { return []person{intruder} },
	})
	forged, err := signing.ToolWalk(replaced.envelopes, headClock)
	if err != nil {
		t.Fatalf("the replacement chain is consistent: %v", err)
	}
	if err := good.CheckChain(forged); !errors.Is(err, signing.ErrAnchorNotInChain) {
		t.Errorf("the replacement chain: got %v, want %v", err, signing.ErrAnchorNotInChain)
	}
}
