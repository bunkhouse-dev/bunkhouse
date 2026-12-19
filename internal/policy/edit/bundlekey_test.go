package edit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
)

// The bundle key of the first-login example, which its chain lists too.
const (
	exampleKeyName = "build-2026-12"
	exampleKey     = "4P/tE8TtaP4AUq8eeLPg6Hcw5+im8Bb1hDqXDHIOYZk="
)

// exampleWithChain is the first-login example with a chain of one record,
// made from its admins.yaml. The example's own admins.chain.json is a
// placeholder, which the checks of a tree do not read.
func exampleWithChain(t *testing.T) *memsource.Mem {
	t.Helper()
	m := example(t)
	p, _ := load.Load(m)
	content, err := derive.Record(p.Admins)
	if err != nil {
		t.Fatal(err)
	}
	content.Version, content.CreatedAt = 1, now.Unix()
	payload, err := content.Payload()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := signed.WriteChain([]signing.Envelope{{Payload: payload}})
	if err != nil {
		t.Fatal(err)
	}
	m.Write(signed.ChainFile, chain)
	return m
}

func newBundleKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signing.EncodeBase64(pub)
}

// C1: admins.yaml is people's, and "Tools may append a bundle key": the new
// entry is appended under bundle_keys, the last top-level key, and every
// byte before it stays.
func TestAddBundleKey(t *testing.T) {
	m := exampleWithChain(t)
	before, _ := m.Read(edit.AdminsFile)
	pub := newBundleKey(t)
	notAfter := now.Add(90 * 24 * time.Hour)
	c, err := edit.AddBundleKey(m, now, edit.NewBundleKey{Name: "build-2026-12-18", Public: pub, NotAfter: notAfter})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Paths(); len(got) != 1 || got[0] != edit.AdminsFile {
		t.Fatalf("changed %v", got)
	}
	want := string(before) + "  build-2026-12-18:\n    ed25519: \"" + pub + "\"\n    not_after: 2027-03-18T09:30:00Z\n"
	if got := string(c.Files[edit.AdminsFile]); got != want {
		t.Errorf("admins.yaml:\n%s\nwant:\n%s", got, want)
	}
	if c.Summary != "add the bundle key build-2026-12-18" {
		t.Errorf("summary %q", c.Summary)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Errorf("the change fails the checks: %v", err)
	}
}

func TestAddBundleKeyRefusals(t *testing.T) {
	pub := newBundleKey(t)
	in90 := now.Add(90 * 24 * time.Hour)
	ok := edit.NewBundleKey{Name: "build-new", Public: pub, NotAfter: in90}
	with := func(f func(*edit.NewBundleKey)) edit.NewBundleKey { k := ok; f(&k); return k }

	// A key the chain listed and admins.yaml has since left out: it is
	// retired, by name and by value (C2, "Bundle keys are never reused").
	retired := exampleWithChain(t)
	data, _ := retired.Read(edit.AdminsFile)
	retired.WriteString(edit.AdminsFile, strings.Replace(string(data), "  "+exampleKeyName+":\n    ed25519: \""+exampleKey+"\"",
		"  build-2027-01:\n    ed25519: \""+newBundleKey(t)+"\"", 1))

	// Eight keys, the most there may be.
	full := exampleWithChain(t)
	data, _ = full.Read(edit.AdminsFile)
	more := string(data)
	for i := range 7 {
		more += fmt.Sprintf("  more-%d:\n    ed25519: %q\n    not_after: 2027-03-01T00:00:00Z\n", i, newBundleKey(t))
	}
	full.WriteString(edit.AdminsFile, more)

	for _, tc := range []struct {
		name    string
		retired bool
		full    bool
		key     edit.NewBundleKey
		wantErr string
	}{
		{name: "a name that is listed", key: with(func(k *edit.NewBundleKey) { k.Name = exampleKeyName }), wantErr: "build-2026-12 is listed already"},
		{name: "a key that is listed", key: with(func(k *edit.NewBundleKey) { k.Public = exampleKey }), wantErr: "listed already as build-2026-12"},
		{name: "a name only the chain listed", retired: true, key: with(func(k *edit.NewBundleKey) { k.Name = exampleKeyName }), wantErr: "build-2026-12 is listed already, or was"},
		{name: "a key only the chain listed", retired: true, key: with(func(k *edit.NewBundleKey) { k.Public = exampleKey }), wantErr: "listed already as build-2026-12, or was"},
		{name: "a name that breaks the rule", key: with(func(k *edit.NewBundleKey) { k.Name = "Build" }), wantErr: `the bundle key name "Build"`},
		{name: "not an Ed25519 key", key: with(func(k *edit.NewBundleKey) { k.Public = "AAAA" }), wantErr: "Ed25519 key"},
		{name: "a point of small order", key: with(func(k *edit.NewBundleKey) { k.Public = signing.EncodeBase64(make([]byte, 32)) }), wantErr: "small order"},
		{name: "expired already", key: with(func(k *edit.NewBundleKey) { k.NotAfter = now }), wantErr: "is not after now"},
		{name: "longer than 90 days", key: with(func(k *edit.NewBundleKey) { k.NotAfter = in90.Add(time.Second) }), wantErr: "more than 90 days"},
		{name: "a ninth key", full: true, key: ok, wantErr: "lists 8 bundle keys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := exampleWithChain(t)
			switch {
			case tc.retired:
				m = retired.Clone()
			case tc.full:
				m = full.Clone()
			}
			if _, err := edit.AddBundleKey(m, now, tc.key); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("AddBundleKey: %v, want an error with %q", err, tc.wantErr)
			}
		})
	}

	// A state that fails its checks is not changed.
	m := exampleWithChain(t)
	m.WriteString(edit.AdminsFile, "schema: 1\n")
	if _, err := edit.AddBundleKey(m, now, ok); err == nil || !strings.Contains(err.Error(), edit.ErrBase.Error()) {
		t.Errorf("on a broken state: %v", err)
	}
}

func TestBundleKeyName(t *testing.T) {
	m := exampleWithChain(t)
	if got, err := edit.BundleKeyName(m, now); err != nil || got != "build-2026-12-18" {
		t.Errorf("BundleKeyName = %q, %v", got, err)
	}
	// The name of the day is taken, by admins.yaml or by the chain: the
	// next one free.
	data, _ := m.Read(edit.AdminsFile)
	m.WriteString(edit.AdminsFile, string(data)+"  build-2026-12-18:\n    ed25519: \""+newBundleKey(t)+"\"\n    not_after: 2027-03-01T00:00:00Z\n")
	if got, err := edit.BundleKeyName(m, now); err != nil || got != "build-2026-12-18-2" {
		t.Errorf("BundleKeyName with the day's name taken = %q, %v", got, err)
	}
	if got, err := edit.BundleKeyName(m, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)); err != nil || got != "build-2026-12-01" {
		t.Errorf("BundleKeyName on another day = %q, %v", got, err)
	}
	// A chain that does not read is an error, not a guess.
	m.WriteString("admins.chain.json", "{")
	if _, err := edit.BundleKeyName(m, now); err == nil || !strings.Contains(err.Error(), "admins.chain.json") {
		t.Errorf("with a broken chain: %v", err)
	}
}

// BundleKeyLines finds a key's entry, whole: from its name to the last line
// indented under it, and no further.
func TestBundleKeyLines(t *testing.T) {
	m := exampleWithChain(t)
	data, _ := m.Read(edit.AdminsFile)
	second := newBundleKey(t)
	m.WriteString(edit.AdminsFile, string(data)+"    # rotated in December\n\n  build-2027-01:\n    ed25519: \""+second+"\"\n    not_after: 2027-03-01T00:00:00Z\n")

	first, last, text, err := edit.BundleKeyLines(m, exampleKeyName)
	if err != nil || first != 16 || last != 18 {
		t.Fatalf("BundleKeyLines(%s) = %d, %d, %v", exampleKeyName, first, last, err)
	}
	// The comment after the entry is not part of it: deleting fewer lines
	// leaves a comment behind, and never a line of another key.
	if want := "  build-2026-12:\n    ed25519: \"" + exampleKey + "\"\n    not_after: 2027-03-01T00:00:00Z\n"; text != want {
		t.Errorf("text:\n%s\nwant:\n%s", text, want)
	}
	first, last, text, err = edit.BundleKeyLines(m, "build-2027-01")
	if err != nil || first != 21 || last != 23 || !strings.HasPrefix(text, "  build-2027-01:\n") {
		t.Errorf("BundleKeyLines(build-2027-01) = %d, %d, %q, %v", first, last, text, err)
	}
	if _, _, _, err := edit.BundleKeyLines(m, "build-1999-01"); err == nil || !strings.Contains(err.Error(), "no bundle key build-1999-01") {
		t.Errorf("a key not listed: %v", err)
	}
	m.Remove(edit.AdminsFile)
	if _, _, _, err := edit.BundleKeyLines(m, exampleKeyName); err == nil {
		t.Error("no admins.yaml: no error")
	}
}
