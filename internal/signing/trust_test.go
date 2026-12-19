package signing_test

import (
	"errors"
	"testing"

	"bunkhouse.io/internal/signing"
)

// The tests of the tools' check: rule 3 of "Where trust starts", the
// remembered anchor, and its replacement by hand.

// finder finds the snapshots given by their hashes, as a tool finds them in
// earlier accepted states of the policy directory.
func finder(snaps ...snap) signing.FindSnapshot {
	byHash := map[signing.Hash][]byte{}
	for _, s := range snaps {
		byHash[s.Hash] = s.Payload
	}
	return func(h signing.Hash) ([]byte, bool) {
		p, ok := byHash[h]
		return p, ok
	}
}

// anchorOf returns the anchor of record and snapshot s.
func anchorOf(record *signing.AdminsRecord, s snap) signing.Anchor {
	return signing.Anchor{OrgID: record.OrgID, Version: record.Version, RecordHash: record.Hash, PolicySerial: s.PolicySerial, SnapshotHash: s.Hash}
}

// The C2 vector: "an anchor string, a chain and snapshot it accepts, and ones
// it rejects: the record missing, a lower policy_serial, the same
// policy_serial with another hash, a higher policy_serial that is not built on
// the anchor's snapshot. It accepts the anchor's own snapshot and one built
// on it through two links."
func TestTrustFromAnchor(t *testing.T) {
	w := newWorld(t)
	chain := testChain(t)
	records, err := signing.ToolWalk(chain.envelopes, created3)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := signing.ParseAnchor(anchorOf(w.head, w.at(18)).String())
	if err != nil {
		t.Fatal(err)
	}
	all := finder(w.line...)
	other18 := nextSnapshot(t, w.at(17), w.head.Hash, func(s *signing.Snapshot) { s.SignedAt++ })
	other19 := nextSnapshot(t, other18, w.head.Hash, nil)
	on19 := nextSnapshot(t, other19, w.head.Hash, nil)

	for _, c := range []struct {
		name string
		s    snap
		find signing.FindSnapshot
		want error
	}{
		{"the anchor's own snapshot", w.at(18), finder(), nil},
		{"one built on it through two links", w.at(20), all, nil},
		{"through three links", w.at(21), all, nil},
		{"a lower policy_serial", w.at(17), all, signing.ErrNotBuiltOn},
		{"the first snapshot", w.at(1), all, signing.ErrNotBuiltOn},
		{"the same policy_serial with another hash", other18, all, signing.ErrNotBuiltOn},
		{"a higher policy_serial not built on it", on19, finder(append(w.line, other18, other19)...), signing.ErrNotBuiltOn},
		{"a snapshot in between that cannot be found", w.at(20), finder(w.at(18)), signing.ErrSnapshotMissing},
		{"a copy in between with another hash", w.at(20), func(h signing.Hash) ([]byte, bool) {
			if h == w.at(19).Hash {
				return w.at(17).Payload, true
			}
			return nil, false
		}, signing.ErrSnapshotMissing},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := signing.TrustFrom(anchor, records, c.s.Snapshot, c.find)
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
			if err != nil {
				checkMessage(t, err)
			}
		})
	}

	// The record missing: a chain that stops at version 2.
	if err := signing.TrustFrom(anchor, records[:2], w.at(18).Snapshot, all); !errors.Is(err, signing.ErrAnchorNotInChain) {
		t.Errorf("the record missing: %v", err)
	}
	// A snapshot of another organisation.
	foreign := *w.at(18).Snapshot
	foreign.OrgID = "org-aaaaaaaaaa"
	if err := signing.TrustFrom(anchor, records, &foreign, all); !errors.Is(err, signing.ErrNotBuiltOn) {
		t.Errorf("another org_id: %v", err)
	}
}

// Links that are wrong although every hash is right: a prev that names a
// snapshot whose number is not one below, a prev that names what is not a
// snapshot, and the anchor's hash at another number.
func TestBuiltOnBrokenLinks(t *testing.T) {
	w := newWorld(t)
	head := w.head.Hash
	skip := nextSnapshot(t, w.at(18), head, func(s *signing.Snapshot) { s.PolicySerial = 20 })
	notSnapshot := []byte(`{"domain":"bunkhouse-admins-v1"}`)
	odd := nextSnapshot(t, w.at(18), head, func(s *signing.Snapshot) { s.Prev = signing.HashOf(notSnapshot) })
	find := func(h signing.Hash) ([]byte, bool) {
		if h == signing.HashOf(notSnapshot) {
			return notSnapshot, true
		}
		return finder(w.line...)(h)
	}
	if err := signing.BuiltOn(skip.Link(), w.at(17).Ref(), orgID, find); !errors.Is(err, signing.ErrNotBuiltOn) {
		t.Errorf("a link that skips a number: %v", err)
	}
	if err := signing.BuiltOn(odd.Link(), w.at(17).Ref(), orgID, find); !errors.Is(err, signing.ErrNotBuiltOn) || !errors.Is(err, signing.ErrDomain) {
		t.Errorf("a prev that is not a snapshot: %v", err)
	}
	wrong := signing.SnapshotRef{PolicySerial: 17, Hash: w.at(18).Hash}
	if err := signing.BuiltOn(w.at(20).Link(), wrong, orgID, find); !errors.Is(err, signing.ErrNotBuiltOn) {
		t.Errorf("the anchor's hash at another number: %v", err)
	}
	// From the first snapshot, everything accepted is built on it.
	if err := signing.BuiltOn(w.at(21).Link(), w.at(1).Ref(), orgID, find); err != nil {
		t.Errorf("from the first snapshot: %v", err)
	}
}

// C2: "it uses the remembered anchor whenever that is newer than the
// configured one, meaning a later record, or the same record and a higher
// policy_serial."
func TestAnchorNewer(t *testing.T) {
	w := newWorld(t)
	chain := testChain(t)
	v2, v3 := chain.records[1], chain.records[2]
	a := func(r *signing.AdminsRecord, n int) signing.Anchor { return anchorOf(r, w.at(n)) }
	forked := a(v3, 21)
	forked.RecordHash = signing.HashOf([]byte("another version 3"))
	forked17 := forked
	forked17.PolicySerial = 17
	foreign := a(v3, 21)
	foreign.OrgID = "org-aaaaaaaaaa"

	for _, c := range []struct {
		name string
		x, y signing.Anchor
		want bool
	}{
		{"a later record", a(v3, 18), a(v2, 18), true},
		{"a later record with a lower policy_serial", a(v3, 17), a(v2, 18), true},
		{"the same record and a higher policy_serial", a(v3, 19), a(v3, 18), true},
		{"the same record and the same policy_serial", a(v3, 18), a(v3, 18), false},
		{"the same record and a lower policy_serial", a(v3, 17), a(v3, 18), false},
		{"an earlier record", a(v2, 21), a(v3, 18), false},
		// "Two anchors whose records have the same version and different
		// hashes: neither is newer, whatever their policy_serial."
		{"another record with the same version", forked, a(v3, 18), false},
		{"the same version, the other way", a(v3, 18), forked, false},
		{"a higher policy_serial over another record with the same version", a(v3, 18), forked17, false},
		{"the same version and number, the other way", a(v3, 21), forked, false},
		{"another org_id", foreign, a(v2, 18), false},
	} {
		if got := c.x.Newer(c.y); got != c.want {
			t.Errorf("%s: Newer is %v", c.name, got)
		}
	}

	configured := a(v2, 18)
	if got := signing.EffectiveAnchor(configured, nil); got != configured {
		t.Error("with no memory, the configured anchor")
	}
	remembered := a(v3, 21)
	if got := signing.EffectiveAnchor(configured, &remembered); got != remembered {
		t.Error("a newer memory")
	}
	older := a(v2, 17)
	if got := signing.EffectiveAnchor(configured, &older); got != configured {
		t.Error("an older memory")
	}
	if got := signing.EffectiveAnchor(configured, &foreign); got != configured {
		t.Error("a memory of another org_id")
	}
	// A memory of another version 3 with a higher policy_serial does not
	// replace a configured version 3, nor the other way round.
	if got := signing.EffectiveAnchor(a(v3, 18), &forked); got != a(v3, 18) {
		t.Error("a memory of another record with the configured version")
	}
	fork18 := a(v3, 18)
	fork18.RecordHash = forked.RecordHash
	if got := signing.EffectiveAnchor(fork18, &remembered); got != fork18 {
		t.Error("a configured anchor of another record with the remembered version")
	}
}

// C2's examples under "Tools remember the accepted policy only".
func TestToolMemory(t *testing.T) {
	w := newWorld(t)
	chain := testChain(t)
	records, err := signing.ToolWalk(chain.envelopes, created3)
	if err != nil {
		t.Fatal(err)
	}
	all := finder(w.line...)

	// "an admin's laptop has verified head 4 and snapshot 21. A stale copy
	// of the policy directory with head 3 and snapshot 18 is refused".
	four := build(t, chainSpec{versions: 4})
	v4 := four.records[3]
	remembered := anchorOf(v4, w.at(21))
	configured := anchorOf(chain.records[2], w.at(18))
	use := signing.EffectiveAnchor(configured, &remembered)
	if err := signing.TrustFrom(use, records, w.at(18).Snapshot, all); !errors.Is(err, signing.ErrAnchorNotInChain) {
		t.Errorf("the stale chain: %v", err)
	}
	four4, err := signing.ToolWalk(four.envelopes, created5)
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.TrustFrom(use, four4, w.at(18).Snapshot, all); !errors.Is(err, signing.ErrNotBuiltOn) {
		t.Errorf("the stale snapshot under head 4: %v", err)
	}

	// The by-hand replacement. "every admin's tool remembers the accepted
	// 19. Before it is built, someone with write access puts in its place
	// another 19, signed on 18 in a change that was never accepted, and the
	// builder publishes that one. Every tool refuses the base. Tim replaces
	// his tool's memory with the builder's anchor, which names 18. His tool
	// now shows the published 19 against 18, and he signs the change again
	// as 20."
	head := w.head.Hash
	published19 := nextSnapshot(t, w.at(18), head, func(s *signing.Snapshot) {
		s.Tags[1].StandingAdmins = []string{"sarah-admin", "tim-admin"}
	})
	memory := anchorOf(w.head, w.at(19))
	builders := anchorOf(w.head, w.at(18))
	base := finder(append(w.line, published19)...)
	if err := signing.TrustFrom(signing.EffectiveAnchor(builders, &memory), records, published19.Snapshot, base); !errors.Is(err, signing.ErrNotBuiltOn) {
		t.Errorf("the published 19 against the remembered 19: %v", err)
	}
	memory, err = signing.ReplaceMemory(&memory, builders)
	if err != nil {
		t.Fatal(err)
	}
	if memory != builders {
		t.Error("the memory is not the builder's anchor")
	}
	if err := signing.TrustFrom(signing.EffectiveAnchor(builders, &memory), records, published19.Snapshot, base); err != nil {
		t.Errorf("the published 19 against 18: %v", err)
	}
	twenty := nextSnapshot(t, published19, head, nil)
	if err := signing.TrustFrom(signing.EffectiveAnchor(builders, &memory), records, twenty.Snapshot, base); err != nil {
		t.Errorf("20 signed on the published 19: %v", err)
	}

	// The memory is per org_id.
	foreign := builders
	foreign.OrgID = "org-aaaaaaaaaa"
	if _, err := signing.ReplaceMemory(&memory, foreign); !errors.Is(err, signing.ErrAnchorOrg) {
		t.Errorf("an anchor of another org_id: %v", err)
	}
	if got, err := signing.ReplaceMemory(nil, foreign); err != nil || got != foreign {
		t.Errorf("no memory yet: %v", err)
	}
}
