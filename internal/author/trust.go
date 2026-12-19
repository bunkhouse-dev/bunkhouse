package author

import (
	"errors"
	"fmt"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/signing"
)

// signedFiles are the two signed files of a state, read in their fixed form
// and not yet verified.
type signedFiles struct {
	chain    []signing.Envelope
	snapshot signing.Envelope
}

// readSigned reads admins.chain.json and privileged.sig.json from a state.
func readSigned(src source.Source) (signedFiles, error) {
	var f signedFiles
	data, err := src.ReadFile(signed.ChainFile, signed.MaxChainFile)
	if err != nil {
		return f, fmt.Errorf("%s: %w", signed.ChainFile, err)
	}
	if f.chain, err = signed.ReadChain(data); err != nil {
		return f, err
	}
	data, err = src.ReadFile(signed.SnapshotFile, signed.MaxSnapshotFile)
	if err != nil {
		return f, fmt.Errorf("%s: %w", signed.SnapshotFile, err)
	}
	if f.snapshot, err = signed.ReadSnapshot(data); err != nil {
		return f, err
	}
	return f, nil
}

// base is the accepted policy as the tool last obtained it, verified.
type base struct {
	files    signedFiles
	records  []*signing.SignedRecord // version 1 to the head
	head     *signing.SignedRecord
	snapshot *signing.Snapshot
}

// anchor returns the anchor of what was verified at the base: the head, and
// the snapshot's number and hash.
func (b *base) anchor() signing.Anchor {
	return signing.Anchor{
		OrgID:        b.head.OrgID,
		Version:      b.head.Version,
		RecordHash:   b.head.Hash,
		PolicySerial: b.snapshot.PolicySerial,
		SnapshotHash: b.snapshot.Hash,
	}
}

// errOldBase is wrapped when the base is not the newest state the tool has
// verified, or built on it. C1: "An old base is refused with "update your
// copy of the policy directory"."
var errOldBase = errors.New("update your copy of the policy directory")

// verifyBase checks the base as the release check would, and against what
// the tool trusts, and then remembers it.
//
//   - The chain walks from version 1 to the head with every quorum met
//     (signing.ToolWalk), at the tool's clock.
//   - The snapshot obeys its table, names the head in admins_head, has the
//     head's org_id and epoch, and reaches quorum.privileged under the head
//     (C1, check 9).
//   - The chain and snapshot are trusted from the configured anchor, and
//     from the remembered one when there is one. C1: "Both refuse to run
//     unless the base's admins chain head and snapshot are the newest the
//     tool has verified at the base, or built on them." Both anchors are
//     checked, so that when they disagree neither constraint is dropped (C1,
//     the fourth case under "The signing protocol is not contract text").
//
// The snapshots in between are found among the copies the store keeps and
// in the earlier states given. Once everything passes, the store remembers
// the base's anchor and keeps a copy of each snapshot that was verified.
// C2: "Tools remember the accepted policy only."
func verifyBase(src source.Source, earlier []source.Source, store anchors.Store, configured anchors.Configured, now int64) (*base, error) {
	files, err := readSigned(src)
	if err != nil {
		return nil, fmt.Errorf("the base: %w", err)
	}
	b := &base{files: files}
	if b.records, err = signing.ToolWalk(files.chain, now); err != nil {
		return nil, fmt.Errorf("the base's admins chain does not verify: %w", err)
	}
	b.head = b.records[len(b.records)-1]
	if b.snapshot, err = signing.ParseSnapshot(files.snapshot.Payload); err != nil {
		return nil, fmt.Errorf("the base's snapshot: %w", err)
	}
	s, head := b.snapshot, b.head
	switch {
	case s.OrgID != head.OrgID:
		return nil, fmt.Errorf("the base's snapshot is of %s, and its admins chain of %s", s.OrgID, head.OrgID)
	case s.Epoch != head.Epoch:
		return nil, fmt.Errorf("the base's snapshot has epoch %d, and the head %d", s.Epoch, head.Epoch)
	case s.AdminsHead != head.Hash:
		return nil, fmt.Errorf("the base's snapshot names %s in admins_head, and the head of its chain is %s", s.AdminsHead, head.Hash)
	}
	if _, err := signing.VerifyAdminSigned(files.snapshot.Payload, signing.SnapshotDomain, files.snapshot.Signatures,
		signing.Judge{Admins: head.Admins, Quorum: head.Quorum.Privileged, Domain: signing.SnapshotDomain}); err != nil {
		return nil, fmt.Errorf("the base's snapshot does not reach quorum.privileged under the head: %w", err)
	}

	org := head.OrgID
	if configured.Anchor.OrgID != org {
		return nil, fmt.Errorf("the anchor from %s is of %s, and the base is %s", configured.From, configured.Anchor.OrgID, org)
	}
	// The memory is read, checked against and written under its lock.
	unlock, err := store.Lock(org)
	if err != nil {
		return nil, err
	}
	defer unlock()
	remembered, err := store.Remembered(org)
	if err != nil {
		return nil, err
	}

	found := map[signing.Hash][]byte{}
	find := func(h signing.Hash) ([]byte, bool) {
		if payload, ok := store.Find(org, h); ok {
			found[h] = payload
			return payload, true
		}
		for _, e := range earlier {
			if f, err := readSigned(e); err == nil && signing.HashOf(f.snapshot.Payload) == h {
				found[h] = f.snapshot.Payload
				return f.snapshot.Payload, true
			}
		}
		return nil, false
	}
	trusted := []struct {
		anchor signing.Anchor
		from   string
	}{{configured.Anchor, configured.From}}
	if remembered != nil {
		trusted = append(trusted, struct {
			anchor signing.Anchor
			from   string
		}{*remembered, "the tools' memory (" + store.MemoryFile(org) + ")"})
	}
	for _, t := range trusted {
		if err := signing.TrustFrom(t.anchor, b.records, s, find); err != nil {
			return nil, fmt.Errorf("%w: the base (admins record %d, snapshot %d) is not trusted from %s, %s: %w",
				errOldBase, head.Version, s.PolicySerial, t.from, t.anchor, err)
		}
	}

	// Remember the base, and keep the snapshots that were verified with it.
	if err := store.Remember(b.anchor()); err != nil {
		return nil, fmt.Errorf("remembering the base: %w", err)
	}
	found[s.Hash] = files.snapshot.Payload
	for _, payload := range found {
		if err := store.Keep(org, payload); err != nil {
			return nil, fmt.Errorf("keeping a copy of a snapshot: %w", err)
		}
	}
	return b, nil
}
