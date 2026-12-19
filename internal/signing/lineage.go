package signing

import (
	"errors"
	"fmt"
	"slices"
)

// MaxLineage is how many entries lineage may hold. C2, Limits: "Entries in
// lineage: 1,024; each snapshot payload 4 MiB, all within the limit on
// bundle.json".
const MaxLineage = 1024

// LineageEntry is one entry of the outer payload's lineage: a snapshot that
// privileged is built on, without its signatures.
type LineageEntry struct {
	// Snapshot is the snapshot's payload bytes. Its hash is the SHA-256 of
	// them.
	Snapshot []byte

	// LastCarried is the issued_at of the published bundle that the builder
	// read when it added the entry. Only the builder reads it.
	LastCarried int64
}

// The ways a snapshot fails to be the held one or built on it. Test for them
// with errors.Is. ErrOlder, ErrBehindLineage and ErrPolicyFork are the three
// outcomes that step 8 has the host report in bunkhouse status: a snapshot
// whose lineage reads, and that is neither the held one nor built on it,
// gets exactly one of them (Run.Reaches).
var (
	// ErrLineage: lineage is over its limit, an entry of it is not a
	// snapshot payload of the pinned org_id, or the links from privileged
	// back through lineage are broken. Step 8: "The entry after each entry
	// must link to it, and privileged must link to the last entry ("A
	// link": a hash and a number). Otherwise the bundle is rejected."
	ErrLineage = errors.New("signing: lineage is not the run of snapshots that privileged is built on")
	// ErrOlder: the held snapshot is built on privileged, or privileged is
	// numbered below the first number of the held run. Step 8: "Older: the
	// hash and policy_serial of privileged are one pair of the held run, so
	// the held snapshot is built on it. A policy_serial below the first
	// number of the held run is reported as older too".
	ErrOlder = errors.New("signing: the snapshot is older than the held one, which is built on it")
	// ErrBehindLineage: the held snapshot is not in the run, and its
	// policy_serial is below the run's first number. Step 8: "Behind the
	// lineage: the held snapshot's policy_serial is below the first number
	// of the run".
	ErrBehindLineage = errors.New("signing: the held snapshot is older than lineage reaches: the host is behind the lineage")
	// ErrPolicyFork: the held snapshot is not in the run, and neither of
	// the other two outcomes holds. Step 8: "Policy fork: every other
	// case."
	ErrPolicyFork = errors.New("signing: the snapshot is neither the held one nor built on it: a policy fork")
)

// Link is what a host reads of a snapshot to follow prev: its hash, number
// and prev. C2, Outer bundle: "Hosts read only domain, org_id,
// policy_serial and prev from it."
type Link struct {
	Hash         Hash
	PolicySerial int64

	// Prev is the zero Hash in the snapshot numbered 1, whose prev is null.
	Prev Hash
}

// Ref returns the number and hash of l.
func (l Link) Ref() SnapshotRef { return SnapshotRef{PolicySerial: l.PolicySerial, Hash: l.Hash} }

// Link returns what a host reads of s to follow prev.
func (s *Snapshot) Link() Link {
	return Link{Hash: s.Hash, PolicySerial: s.PolicySerial, Prev: s.Prev}
}

// ParseLink reads what a host reads of a snapshot payload that is an entry of
// lineage. Step 8: "Each entry of lineage must decode under the value rules
// within the snapshot limits, with the snapshot's domain, the pinned org_id,
// and a policy_serial and prev that obey the snapshot's table."
//
// Nothing else in the payload is read, so a payload that is a snapshot in
// these four members and breaks the rest of the table passes here. Its hash
// is fixed by the prev of a signed snapshot, so whatever else it holds was
// signed by admins too.
func ParseLink(payload []byte, orgID string) (Link, error) {
	obj, err := Decode(payload, snapshotRules)
	if err != nil {
		return Link{}, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	// The domain first, so that another kind of payload is named as such.
	for _, name := range []string{"domain", "org_id", "policy_serial", "prev"} {
		if _, present := obj.Get(name); !present {
			return Link{}, fmt.Errorf("%w: missing member %q", ErrMembers, name)
		}
		if name != "domain" {
			continue
		}
		domain, err := tableString(obj, "domain")
		if err != nil {
			return Link{}, err
		}
		if domain != SnapshotDomain {
			return Link{}, fmt.Errorf("%w: it is %s, and a snapshot has %s", ErrDomain, quote(domain), SnapshotDomain)
		}
	}
	org, err := tableString(obj, "org_id")
	if err != nil {
		return Link{}, err
	}
	if org != orgID {
		return Link{}, fmt.Errorf("%w: it is %s, and the pinned org_id is %s", ErrOrgID, quote(org), orgID)
	}
	l := Link{Hash: HashOf(payload)}
	if l.PolicySerial, err = tableInt(obj, "policy_serial"); err != nil {
		return Link{}, err
	}
	if l.PolicySerial < 1 {
		return Link{}, fmt.Errorf("%w: it is %d", ErrPolicySerial, l.PolicySerial)
	}
	if l.Prev, err = prevOf(obj, l.PolicySerial); err != nil {
		return Link{}, err
	}
	return l, nil
}

// linksTo reports whether b links to a. C2: "snapshot B links to snapshot A
// when B's prev is A's hash and B's policy_serial is A's plus one."
func linksTo(b, a Link) bool {
	return b.Prev == a.Hash && b.Prev != (Hash{}) && b.PolicySerial == a.PolicySerial+1
}

// Run is the run of step 8: the snapshots that privileged is built on as far
// as lineage reaches, and privileged itself, oldest first, each as a pair of
// a hash and a number.
//
// Step 8: "The run is a list of pairs of a hash and a number, oldest first:
// the prev of the first entry (of privileged when lineage is empty) with that
// entry's policy_serial minus one, unless the prev is null; then the hash and
// policy_serial of each entry; then those of privileged."
type Run []SnapshotRef

// ReadRun follows privileged back through lineage, as step 8 does, and
// returns the run. orgID is the pinned org_id.
//
// lineage may hold at most MaxLineage entries. Each must be a snapshot payload
// of the pinned org_id under ParseLink, the entry after each entry must link
// to it, and privileged must link to the last entry: by hash and by number
// (linksTo). Any failure is ErrLineage.
func ReadRun(privileged Link, lineage []LineageEntry, orgID string) (Run, error) {
	if len(lineage) > MaxLineage {
		return nil, fmt.Errorf("%w: %d entries, over the limit of %d", ErrLineage, len(lineage), MaxLineage)
	}
	links := make([]Link, 0, len(lineage)+1)
	for i, e := range lineage {
		l, err := ParseLink(e.Snapshot, orgID)
		if err != nil {
			return nil, fmt.Errorf("%w: lineage[%d]: %w", ErrLineage, i, err)
		}
		links = append(links, l)
	}
	links = append(links, privileged)
	for i := 1; i < len(links); i++ {
		if !linksTo(links[i], links[i-1]) {
			what := fmt.Sprintf("lineage[%d]", i)
			if i == len(links)-1 {
				what = "privileged"
			}
			return nil, fmt.Errorf("%w: %s is %d with prev %s, and lineage[%d] is %d with hash %s",
				ErrLineage, what, links[i].PolicySerial, links[i].Prev, i-1, links[i-1].PolicySerial, links[i-1].Hash)
		}
	}
	run := make(Run, 0, len(links)+1)
	if first := links[0]; first.Prev != (Hash{}) {
		// prevOf has held a hash prev to a number of 2 or more.
		run = append(run, SnapshotRef{PolicySerial: first.PolicySerial - 1, Hash: first.Prev})
	}
	for _, l := range links {
		run = append(run, l.Ref())
	}
	return run, nil
}

// Reaches applies the end of step 8 to the snapshot a host holds, or, at
// enrollment, to the anchor's snapshot. r is the run of the offered bundle,
// and heldRun the held run: "the run of the held bundle, worked out the same
// way".
//
// "If the held snapshot's hash and policy_serial are one pair of the run, the
// snapshot passes." Otherwise the bundle is rejected with one of three
// outcomes, in the contract's order: ErrOlder when the pair of privileged is
// in heldRun or its number is below heldRun's first; ErrBehindLineage when
// held's number is below r's first; and ErrPolicyFork in every other case.
// The three cannot hold together: an older privileged is numbered at most
// held's number, and a host behind the lineage holds a number below every
// pair of the run, privileged's included.
//
// An empty heldRun stands for the held snapshot alone. That is the held run
// when there is no held bundle, at enrollment, where the anchor's snapshot
// takes the place of the held one (C2, Enrollment). Otherwise heldRun must
// end with held, as the run of the held bundle ends with its privileged; a
// heldRun that does not is the caller's error, and the bundle is rejected
// with an error that is none of the three outcomes.
func (r Run) Reaches(held SnapshotRef, heldRun Run) error {
	if len(heldRun) == 0 {
		heldRun = Run{held}
	}
	if last := heldRun[len(heldRun)-1]; last != held {
		return fmt.Errorf("signing: the held run ends at %d (%s), and the host holds %d (%s)", last.PolicySerial, last.Hash, held.PolicySerial, held.Hash)
	}
	if slices.Contains(r, held) {
		return nil
	}
	offered := r[len(r)-1]
	first, last := r[0].PolicySerial, offered.PolicySerial
	switch {
	case slices.Contains(heldRun, offered):
		return fmt.Errorf("%w: the host holds %d, which is built on the offered %d (%s)", ErrOlder, held.PolicySerial, offered.PolicySerial, offered.Hash)
	case offered.PolicySerial < heldRun[0].PolicySerial:
		return fmt.Errorf("%w: the offered snapshot is %d, below %d, the first number of the held run", ErrOlder, offered.PolicySerial, heldRun[0].PolicySerial)
	case held.PolicySerial < first:
		return fmt.Errorf("%w: the host holds %d, and lineage reaches back to %d of %d", ErrBehindLineage, held.PolicySerial, first, last)
	}
	return fmt.Errorf("%w: the host holds %d (%s), and the run from %d to %d does not hold it", ErrPolicyFork, held.PolicySerial, held.Hash, first, last)
}

// First returns the run's first number: how far back it reaches.
func (r Run) First() int64 { return r[0].PolicySerial }

// The ways step 8 refuses the snapshot itself. Test for them with errors.Is;
// the table gives ParseSnapshot's errors, and the signatures those of
// VerifyAdminSigned.
var (
	// ErrSnapshotHead: the snapshot's admins_head is not the hash of the
	// head. Step 8: "Its admins_head must equal the hash of the head".
	ErrSnapshotHead = errors.New("signing: the snapshot's admins_head is not the hash of the head")
	// ErrSnapshotHeader: the snapshot's org_id or epoch is not the
	// payload's. Step 8: "Its org_id and epoch must equal the payload's."
	ErrSnapshotHeader = errors.New("signing: the snapshot's org_id or epoch is not the outer payload's")
)

// SnapshotCheck is what a host checks a bundle's snapshot against at step 8.
type SnapshotCheck struct {
	// Head is the head of the admins chain, from step 3.
	Head *AdminsRecord

	// OrgID and Epoch are the outer payload's. Step 5 has held them to the
	// pinned org_id and the head's epoch.
	OrgID string
	Epoch int64

	// Held is the snapshot the host holds: the checkpoint's number and hash.
	// At enrollment it is the anchor's snapshot (Anchor.Snapshot). C2,
	// Enrollment: "At step 8 the anchor's snapshot takes the place of a
	// held one".
	Held SnapshotRef

	// HeldRun is the held run, which tells an older snapshot from a fork:
	// ReadRun of the held bundle's privileged and lineage. Step 8: "The held
	// run is the run of the held bundle, worked out the same way." Empty
	// when there is no held bundle, as at enrollment; Reaches then lets Held
	// alone stand for it.
	HeldRun Run
}

// Verify does the part of step 8 of "How a host verifies a bundle" in C2
// that concerns the snapshot: privileged is the outer payload's privileged
// envelope, and lineage its lineage. It returns the snapshot, which then is
// the held one or built on it.
//
// In order: the snapshot obeys its table (ParseSnapshot); its admins_head is
// the head's hash (ErrSnapshotHead); its org_id and epoch are the payload's
// (ErrSnapshotHeader); it passes as an admin-signed object under the head
// with quorum.privileged (ErrQuorum and the other errors of
// VerifyAdminSigned); lineage leads from it back through prev (ErrLineage);
// and the held snapshot is in the run (Run.Reaches: ErrOlder,
// ErrBehindLineage, ErrPolicyFork).
//
// C2 lists the table after the signatures. The table is read first because
// admins_head and the domain are members of it. Every failure rejects the
// bundle, so the order decides only which error is reported.
func (c SnapshotCheck) Verify(privileged Envelope, lineage []LineageEntry) (*Snapshot, error) {
	s, err := ParseSnapshot(privileged.Payload)
	if err != nil {
		return nil, fmt.Errorf("privileged: %w", err)
	}
	if c.Head == nil {
		return nil, fmt.Errorf("%w: there is no head", ErrSnapshotHead)
	}
	if s.AdminsHead != c.Head.Hash {
		return nil, fmt.Errorf("%w: it names %s, and the head, version %d, is %s", ErrSnapshotHead, s.AdminsHead, c.Head.Version, c.Head.Hash)
	}
	// The table says "org_id, equal to the pinned one" and "epoch, equal to
	// the head's"; step 5 has held the payload's to the same.
	if s.OrgID != c.OrgID || s.OrgID != c.Head.OrgID {
		return nil, fmt.Errorf("%w: the snapshot's org_id is %s, the payload's %s and the head's %s", ErrSnapshotHeader, s.OrgID, quote(c.OrgID), c.Head.OrgID)
	}
	if s.Epoch != c.Epoch || s.Epoch != c.Head.Epoch {
		return nil, fmt.Errorf("%w: the snapshot's epoch is %d, the payload's %d and the head's %d", ErrSnapshotHeader, s.Epoch, c.Epoch, c.Head.Epoch)
	}
	if _, err := VerifyAdminSigned(privileged.Payload, SnapshotDomain, privileged.Signatures, Judge{
		Admins: c.Head.Admins,
		Quorum: c.Head.Quorum.Privileged,
		Domain: SnapshotDomain,
	}); err != nil {
		return nil, fmt.Errorf("privileged: %w", err)
	}
	run, err := ReadRun(s.Link(), lineage, c.OrgID)
	if err != nil {
		return nil, err
	}
	if err := run.Reaches(c.Held, c.HeldRun); err != nil {
		return nil, err
	}
	return s, nil
}

// Snapshot returns the anchor's snapshot, which a host at enrollment and a
// tool start from.
func (a Anchor) Snapshot() SnapshotRef {
	return SnapshotRef{PolicySerial: a.PolicySerial, Hash: a.SnapshotHash}
}
