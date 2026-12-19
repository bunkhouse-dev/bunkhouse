package signing

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// anchorTag is the first of the six parts of an anchor. C2, "Where trust
// starts": "the format tag bha1".
const anchorTag = "bha1"

// The ways an anchor is refused. Test for them with errors.Is.
var (
	// ErrAnchor: the string is not an anchor in its one form.
	ErrAnchor = errors.New("signing: not an anchor")
	// ErrAnchorNotInChain: "The chain contains a record with the anchor's
	// version and hash" does not hold.
	ErrAnchorNotInChain = errors.New("signing: the chain does not contain the anchor's record")
)

// Anchor says which admins record and which snapshot to start trusting from.
// C2, "Where trust starts": "The six parts, separated by colons: the format
// tag bha1, the org_id, the version of one admins record, the 64 hex digits of
// that record's hash, a policy_serial, and the 64 hex digits of the hash of
// the snapshot with that number."
//
// The snapshot half, PolicySerial and SnapshotHash, is parsed and carried; no
// rule about snapshots is applied here.
type Anchor struct {
	OrgID        string
	Version      int64 // at least 1
	RecordHash   Hash
	PolicySerial int64 // at least 1
	SnapshotHash Hash
}

// ParseAnchor reads an anchor in its one form: six parts separated by single
// colons, with nothing before or after; the tag bha1; an org id; a version and
// a policy_serial in plain decimal, from 1 to 2^53 - 1, with no sign and no
// leading zero; and each hash as exactly 64 lowercase hex digits.
func ParseAnchor(s string) (Anchor, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return Anchor{}, fmt.Errorf("%w: %s has %d parts separated by colons, and an anchor has 6", ErrAnchor, quote(s), len(parts))
	}
	if parts[0] != anchorTag {
		return Anchor{}, fmt.Errorf("%w: the tag is %s, not %s", ErrAnchor, quote(parts[0]), anchorTag)
	}
	var a Anchor
	a.OrgID = parts[1]
	if !isOrgID(a.OrgID) {
		return Anchor{}, fmt.Errorf("%w: the org_id %s does not match ^org-[a-z0-9]{10}$", ErrAnchor, quote(a.OrgID))
	}
	var err error
	if a.Version, err = anchorNumber(parts[2]); err != nil {
		return Anchor{}, fmt.Errorf("%w: the version %s %v", ErrAnchor, quote(parts[2]), err)
	}
	if a.RecordHash, err = anchorHash(parts[3]); err != nil {
		return Anchor{}, fmt.Errorf("%w: the record's hash %s %v", ErrAnchor, quote(parts[3]), err)
	}
	if a.PolicySerial, err = anchorNumber(parts[4]); err != nil {
		return Anchor{}, fmt.Errorf("%w: the policy_serial %s %v", ErrAnchor, quote(parts[4]), err)
	}
	if a.SnapshotHash, err = anchorHash(parts[5]); err != nil {
		return Anchor{}, fmt.Errorf("%w: the snapshot's hash %s %v", ErrAnchor, quote(parts[5]), err)
	}
	return a, nil
}

// String returns the anchor in the form ParseAnchor reads.
func (a Anchor) String() string {
	return strings.Join([]string{
		anchorTag,
		a.OrgID,
		strconv.FormatInt(a.Version, 10),
		hex.EncodeToString(a.RecordHash[:]),
		strconv.FormatInt(a.PolicySerial, 10),
		hex.EncodeToString(a.SnapshotHash[:]),
	}, ":")
}

// Pin returns the anchor's record as a host pins it. C2, Enrollment: the host
// verifies the bundle "using the anchor's record in place of a pinned record".
func (a Anchor) Pin() Pin {
	return Pin{OrgID: a.OrgID, Version: a.Version, Hash: a.RecordHash}
}

// CheckChain applies rule 1 of "Where trust starts" to a chain that ToolWalk
// returned: "The chain contains a record with the anchor's version and
// hash." The record must also be of the anchor's org_id. Rule 2, that every
// later record passes the link rules, is ToolWalk's.
func (a Anchor) CheckChain(records []*SignedRecord) error {
	for _, r := range records {
		if r.Version == a.Version && r.Hash == a.RecordHash && r.OrgID == a.OrgID {
			return nil
		}
	}
	return fmt.Errorf("%w: no record is version %d of %s with hash %s", ErrAnchorNotInChain, a.Version, a.OrgID, a.RecordHash)
}

// anchorNumber reads a version or a policy_serial: plain decimal, 1 to
// MaxInt, no sign, no leading zero.
func anchorNumber(s string) (int64, error) {
	if s == "" || len(s) > len(strconv.Itoa(MaxInt)) || s[0] == '0' {
		return 0, errors.New("is not a number from 1 to 2^53 - 1 in plain decimal")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("is not a number from 1 to 2^53 - 1 in plain decimal")
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > MaxInt {
		return 0, errors.New("is not a number from 1 to 2^53 - 1 in plain decimal")
	}
	return n, nil
}

// anchorHash reads the 64 lowercase hex digits of a hash.
func anchorHash(s string) (Hash, error) {
	h, err := ParseHash(hashPrefix + s)
	if err != nil {
		return Hash{}, errors.New("is not 64 lowercase hex digits")
	}
	return h, nil
}
