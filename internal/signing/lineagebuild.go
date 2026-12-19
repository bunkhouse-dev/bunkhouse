package signing

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
)

// Published is what the builder read of the published bundle: its lineage,
// the payload of its snapshot and its issued_at. The bundle has been verified
// as under "Publishing", step 2, in C2.
type Published struct {
	Lineage  []LineageEntry
	Snapshot []byte
	IssuedAt int64
}

// LineageInput is what the builder has when it works out the lineage of a new
// bundle.
type LineageInput struct {
	// OrgID is the org_id of every snapshot.
	OrgID string

	// Published is the published bundle, or nil at a first publish and at a
	// recovery whose published object does not verify. C2: "A first publish
	// has no published bundle ... A recovery whose published object does not
	// verify starts the same way."
	Published *Published

	// Between holds the payloads of the accepted snapshots between the
	// published snapshot and the new one, oldest first, neither included.
	// When Published is nil it holds every accepted snapshot that the new
	// one is built on, oldest first, as far back as the builder has them.
	Between [][]byte

	// Snapshot is the payload of the snapshot being built into privileged.
	Snapshot []byte

	// IssuedAt is the new bundle's issued_at, and Keep how long, in
	// seconds, an entry stays after the last bundle that carried it. The
	// builder gives MaxTTL, the longest ttl.login can be (C2, "How far back
	// lineage reaches", step 3).
	IssuedAt int64
	Keep     int64

	// MaxBytes is how many bytes the value of the lineage member may take in
	// the new payload, as LineageSize counts them: the room that the limit on
	// bundle.json leaves once the rest of the bundle is known.
	MaxBytes int

	// MaxValues is how many values the lineage member's value may count, as
	// LineageValues counts them: the room that the limit on values in a
	// payload (MaxValues) leaves once the rest of the payload is known.
	MaxValues int
}

// LineageResult is the new bundle's lineage and how far back it reaches.
type LineageResult struct {
	Lineage []LineageEntry

	// Reaches is the first number of the run that a host follows from the
	// new snapshot: a host holding an accepted snapshot of this number or
	// later can follow lineage to it.
	Reaches int64

	// Cut is whether step 4 dropped entries to fit a limit. C2: "it drops
	// more from the start until it fits, and reports how far back the bundle
	// now reaches."
	Cut bool
}

// NextLineage works out the lineage of a new bundle as "How far back lineage
// reaches" in C2 says:
//
//  1. It starts from the lineage of the published bundle.
//  2. If the new snapshot is not the published one, it appends the published
//     snapshot and then every accepted snapshot between it and the new one,
//     oldest first, each with the published bundle's issued_at as
//     last_carried.
//  3. It drops entries from the start while the first entry's last_carried
//     is Keep or more before the new bundle's issued_at.
//  4. If what is left breaks a limit, it drops more from the start until it
//     fits. The limits are the 1,024 entries of lineage, the bytes of
//     bundle.json (MaxBytes) and the values in a payload (MaxValues).
//
// At a first publish and at a recovery, lineage holds the snapshots of
// Between. C2 does not say what their last_carried is. They are given the
// new bundle's issued_at: no published bundle carried them, and this one is
// the first that does, so they stay for Keep from now.
//
// Before anything is dropped, the whole run is checked as a host checks it:
// the published lineage, the published snapshot, Between and the new
// snapshot must each link to the one before (ErrLineage). So the result
// passes ReadRun from the new snapshot.
func NextLineage(in LineageInput) (LineageResult, error) {
	if in.Keep < 1 {
		return LineageResult{}, fmt.Errorf("signing: keep is %d", in.Keep)
	}
	if in.MaxBytes < LineageSize(nil) {
		return LineageResult{}, fmt.Errorf("signing: %d bytes leaves no room for even an empty lineage", in.MaxBytes)
	}
	if in.MaxValues < LineageValues(nil) {
		return LineageResult{}, fmt.Errorf("signing: %d values leaves no room for even an empty lineage", in.MaxValues)
	}
	next, err := ParseLink(in.Snapshot, in.OrgID)
	if err != nil {
		return LineageResult{}, fmt.Errorf("the new snapshot: %w", err)
	}

	// Steps 1 and 2.
	var entries []LineageEntry
	carried := in.IssuedAt
	if p := in.Published; p != nil {
		entries = slices.Clone(p.Lineage)
		carried = p.IssuedAt
		if HashOf(p.Snapshot) == next.Hash {
			if len(in.Between) > 0 {
				return LineageResult{}, fmt.Errorf("%w: the new snapshot is the published one, and %d snapshots are given between them", ErrLineage, len(in.Between))
			}
		} else {
			entries = append(entries, LineageEntry{Snapshot: p.Snapshot, LastCarried: carried})
		}
	}
	for _, payload := range in.Between {
		entries = append(entries, LineageEntry{Snapshot: payload, LastCarried: carried})
	}
	links, err := checkLinks(next, entries, in.OrgID)
	if err != nil {
		return LineageResult{}, err
	}

	// Step 3. Both times are at most 2^53 - 1, so the difference does not
	// overflow.
	for len(entries) > 0 && in.IssuedAt-entries[0].LastCarried >= in.Keep {
		entries, links = entries[1:], links[1:]
	}

	// Step 4.
	cut := false
	for len(entries) > MaxLineage || LineageSize(entries) > in.MaxBytes || LineageValues(entries) > in.MaxValues {
		entries, links = entries[1:], links[1:]
		cut = true
	}

	// The run starts at the first link's prev, or at the first link when
	// its prev is null (ReadRun).
	first := links[0]
	reaches := first.PolicySerial
	if first.Prev != (Hash{}) {
		reaches--
	}
	if len(entries) == 0 {
		entries = nil
	}
	return LineageResult{Lineage: entries, Reaches: reaches, Cut: cut}, nil
}

// checkLinks checks that entries, oldest first, are snapshots that each link
// to the one before, and that next links to the last. It returns the link of
// each entry and then next's. It is ReadRun without the limit on the number
// of entries, which applies only once step 4 has run.
func checkLinks(next Link, entries []LineageEntry, orgID string) ([]Link, error) {
	links := make([]Link, 0, len(entries)+1)
	for i, e := range entries {
		l, err := ParseLink(e.Snapshot, orgID)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %d: %w", ErrLineage, i, err)
		}
		links = append(links, l)
	}
	links = append(links, next)
	for i := 1; i < len(links); i++ {
		if !linksTo(links[i], links[i-1]) {
			return nil, fmt.Errorf("%w: the snapshot numbered %d does not link to the one before it, numbered %d", ErrLineage, links[i].PolicySerial, links[i-1].PolicySerial)
		}
	}
	return links, nil
}

// LineageSize returns how many bytes entries take as the value of the lineage
// member of a payload in canonical form: the array, each entry's object, the
// base64 of its snapshot and the digits of its last_carried.
func LineageSize(entries []LineageEntry) int {
	const (
		perEntry = len(`{"last_carried":,"snapshot":""}`)
		brackets = len(`[]`)
	)
	n := brackets
	for i, e := range entries {
		if i > 0 {
			n++ // the comma
		}
		n += perEntry + len(strconv.FormatInt(e.LastCarried, 10)) + base64.StdEncoding.EncodedLen(len(e.Snapshot))
	}
	return n
}

// LineageValues returns how many values entries count as the value of the
// lineage member, as Decode counts them: the array, and for each entry its
// object, the string of its snapshot and the integer of its last_carried.
func LineageValues(entries []LineageEntry) int {
	return 1 + 3*len(entries)
}
