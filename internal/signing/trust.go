package signing

import (
	"errors"
	"fmt"
)

// The ways a tool refuses a snapshot from its anchor. Test for them with
// errors.Is.
var (
	// ErrNotBuiltOn: the snapshot is not the anchor's snapshot or built on
	// it. C2, Where trust starts, rule 3.
	ErrNotBuiltOn = errors.New("signing: the snapshot is not the anchor's snapshot or built on it")
	// ErrSnapshotMissing: a snapshot in between cannot be found, or the
	// copy found does not have the hash it is looked up by. C2: "Each is
	// checked by its hash, so any copy will do. A tool that cannot find one
	// refuses".
	ErrSnapshotMissing = errors.New("signing: a snapshot in between cannot be found")
	// ErrAnchorOrg: an anchor is of another org_id than the one it is
	// compared with or put in place of.
	ErrAnchorOrg = errors.New("signing: the anchor is of another org_id")
)

// FindSnapshot returns the payload of the snapshot whose hash is h, and false
// when it has none. A tool takes the snapshots in between "from earlier
// accepted states of the policy directory, as the builder does at a build"
// (C2, Where trust starts).
type FindSnapshot func(h Hash) ([]byte, bool)

// BuiltOn applies rule 3 of "Where trust starts" in C2 as a tool does: "The
// snapshot is the anchor's snapshot or built on it: its hash is the anchor's,
// or following prev from it reaches the anchor's hash." base is the anchor's
// snapshot, and s the snapshot to trust.
//
// It follows prev from s one link at a time, finding each snapshot with find,
// until it reaches base's hash at base's number. A snapshot whose number is at
// or below base's without being base, or a snapshot numbered 1, stops it
// (ErrNotBuiltOn); so does a link whose numbers do not step by one. A
// snapshot it cannot find stops it too (ErrSnapshotMissing). The numbers fall
// by one at each step, so the walk ends.
//
// Only the snapshots in between are looked up: C2 asks for those ("A tool
// that cannot find one refuses"), and a prev that is base's hash reaches
// base, whose number the anchor gives. So base's own payload is never needed.
func BuiltOn(s Link, base SnapshotRef, orgID string, find FindSnapshot) error {
	cur := s
	for {
		if cur.Hash == base.Hash {
			if cur.PolicySerial != base.PolicySerial {
				return fmt.Errorf("%w: %s is %d, and the anchor names it as %d", ErrNotBuiltOn, base.Hash, cur.PolicySerial, base.PolicySerial)
			}
			return nil
		}
		if cur.PolicySerial <= base.PolicySerial || cur.Prev == (Hash{}) {
			return fmt.Errorf("%w: following prev from %d reaches %d (%s) without reaching the anchor's %d (%s)",
				ErrNotBuiltOn, s.PolicySerial, cur.PolicySerial, cur.Hash, base.PolicySerial, base.Hash)
		}
		if cur.Prev == base.Hash {
			if cur.PolicySerial != base.PolicySerial+1 {
				return fmt.Errorf("%w: %d names as prev the anchor's snapshot, which the anchor numbers %d", ErrNotBuiltOn, cur.PolicySerial, base.PolicySerial)
			}
			return nil
		}
		payload, found := find(cur.Prev)
		if !found {
			return fmt.Errorf("%w: %d names %s as prev", ErrSnapshotMissing, cur.PolicySerial, cur.Prev)
		}
		if HashOf(payload) != cur.Prev {
			return fmt.Errorf("%w: the copy of %s that was found has the hash %s", ErrSnapshotMissing, cur.Prev, HashOf(payload))
		}
		l, err := ParseLink(payload, orgID)
		if err != nil {
			return fmt.Errorf("%w: the snapshot %s that %d names as prev: %w", ErrNotBuiltOn, cur.Prev, cur.PolicySerial, err)
		}
		if l.PolicySerial != cur.PolicySerial-1 {
			return fmt.Errorf("%w: %d names as prev a snapshot numbered %d", ErrNotBuiltOn, cur.PolicySerial, l.PolicySerial)
		}
		cur = l
	}
}

// TrustFrom applies rules 1 and 3 of "Where trust starts" in C2 to a chain
// that ToolWalk returned, which holds rule 2, and to the snapshot that goes
// with it: the chain contains the anchor's record (Anchor.CheckChain), the
// snapshot is of the anchor's org_id, and it is the anchor's snapshot or built
// on it (BuiltOn).
//
// A tool passes the anchor it uses: the configured one, or the remembered one
// when that is newer (EffectiveAnchor). Which snapshot it checks, the base's
// or a proposed change's, is the tool's to say.
func TrustFrom(a Anchor, records []*SignedRecord, s *Snapshot, find FindSnapshot) error {
	if err := a.CheckChain(records); err != nil {
		return err
	}
	if s.OrgID != a.OrgID {
		return fmt.Errorf("%w: the snapshot is of %s, and the anchor of %s", ErrNotBuiltOn, s.OrgID, a.OrgID)
	}
	return BuiltOn(s.Link(), a.Snapshot(), a.OrgID, find)
}

// Newer reports whether a is newer than b as C2 compares a remembered anchor
// with a configured one: "a later record, or the same record and a higher
// policy_serial". A later record is a higher version. The same record is the
// same version with the same hash. C2, "Tools remember": "Two anchors whose
// records have the same version and different hashes: neither is newer,
// whatever their policy_serial." Anchors of two org_ids are never newer than
// each other.
func (a Anchor) Newer(b Anchor) bool {
	switch {
	case a.OrgID != b.OrgID:
		return false
	case a.Version != b.Version:
		return a.Version > b.Version
	}
	return a.RecordHash == b.RecordHash && a.PolicySerial > b.PolicySerial
}

// EffectiveAnchor returns the anchor a tool uses: the remembered one for the
// configured anchor's org_id when it is newer, and the configured one
// otherwise. C2: "From then on it uses the remembered anchor whenever that is
// newer than the configured one". remembered is nil when the tool remembers
// nothing for the org_id.
func EffectiveAnchor(configured Anchor, remembered *Anchor) Anchor {
	if remembered != nil && remembered.Newer(configured) {
		return *remembered
	}
	return configured
}

// ReplaceMemory returns what a tool remembers once a person replaces its
// memory by hand with given, an anchor "that came from outside the policy
// directory: the builder's anchor, or another admin" (C2, Where trust
// starts). Unlike the memory after a verification of the base, the
// replacement may move backwards: that is what it is for. The memory is kept
// per org_id, so given must be of the remembered anchor's org_id.
//
// Example (C2): every admin's tool remembers the accepted 19, and the builder
// published another 19 signed on 18. Every tool refuses the base. Tim
// replaces his tool's memory with the builder's anchor, which names 18, and
// his tool then accepts the published 19 as built on 18.
func ReplaceMemory(remembered *Anchor, given Anchor) (Anchor, error) {
	if remembered != nil && remembered.OrgID != given.OrgID {
		return Anchor{}, fmt.Errorf("%w: the memory is for %s, and the anchor is of %s", ErrAnchorOrg, remembered.OrgID, given.OrgID)
	}
	return given, nil
}
