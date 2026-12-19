package signing

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// MaxAhead is how far, in seconds, the head's created_at may be ahead of the
// clock it is checked against. C2, "A record cannot be dated ahead": "A host
// rejects a chain whose head has created_at more than 300 seconds ahead of
// its wall clock, and bunkhouse check does the same with its own clock."
const MaxAhead = 300

// The ways the rules of the admins chain refuse a chain, one for each rule
// of "Admins chain" and "Pinning" in C2. Test for them with errors.Is. A
// record that breaks its table (link rule 5) gives the error of
// ParseAdminsRecord, wrapped.
var (
	// ErrChainLength: the chain holds no record or more than
	// MaxChainRecords ("Limits": "Records in admins_chain: 1 to 1,024").
	ErrChainLength = errors.New("signing: admins chain does not hold 1 to 1024 records")
	// ErrGenesis: the chain does not start with a version 1 that is signed
	// by its own admins. "Version 1 is signed by quorum.admins of its own
	// admins."
	ErrGenesis = errors.New("signing: version 1 is not signed by quorum.admins of its own admins")
	// ErrLinkSignatures: link rule 1, "R passes as an admin-signed object
	// under P's admins and P's quorum.admins".
	ErrLinkSignatures = errors.New("signing: record does not pass under the admins and quorum.admins of the record before it")
	// ErrLinkOrgID: link rule 2, "org_id equals P's".
	ErrLinkOrgID = errors.New("signing: record's org_id is not that of the record before it")
	// ErrLinkVersion: link rule 2, "version is P's plus one".
	ErrLinkVersion = errors.New("signing: record's version is not one more than that of the record before it")
	// ErrLinkPrev: link rule 2, "prev is the hash of P".
	ErrLinkPrev = errors.New("signing: record's prev is not the hash of the record before it")
	// ErrLinkEpoch: link rule 3, "epoch is P's or P's plus one".
	ErrLinkEpoch = errors.New("signing: record's epoch is neither that of the record before it nor one more")
	// ErrLinkCreatedAt: link rule 3, "created_at is not earlier than P's".
	ErrLinkCreatedAt = errors.New("signing: record's created_at is earlier than that of the record before it")
	// ErrLinkBundleKey: link rule 4, "A bundle key that is in both P and R,
	// by id or by ed25519, has the same id, ed25519 and not_after in both."
	ErrLinkBundleKey = errors.New("signing: a bundle key in this record and the one before it differs between them")
	// ErrRetiredKey: "Bundle keys are never reused": a record lists a
	// bundle key, by id or by ed25519, that an earlier record left out.
	ErrRetiredKey = errors.New("signing: record lists a retired bundle key")
	// ErrKeyMoved: "A signing key stays with one name": a signing key
	// appears under an admin name other than the one it first appeared
	// under.
	ErrKeyMoved = errors.New("signing: a signing key appears under a second admin name")
	// ErrDatedAhead: "A record cannot be dated ahead": the head's
	// created_at is more than MaxAhead seconds ahead of the clock.
	ErrDatedAhead = errors.New("signing: the head's created_at is more than 300 seconds ahead of the clock")
	// ErrPinned: "Pinning": the chain does not contain the pinned record
	// exactly once, or the record with the pinned hash is not of the
	// pinned org_id and version.
	ErrPinned = errors.New("signing: admins chain does not contain the pinned record exactly once")
)

// SignedRecord is an admins record with the signature entries of its
// envelope. Nothing about the signatures has been verified.
type SignedRecord struct {
	*AdminsRecord

	// Payload is the exact bytes of the record, which its signatures
	// cover and its Hash is of.
	Payload []byte

	// Signatures are the entries of its envelope.
	Signatures []AdminSignature
}

// ParseSignedRecord parses the payload of an admins record from its envelope
// (ParseAdminsRecord) and keeps the signature entries with it.
func ParseSignedRecord(e Envelope) (*SignedRecord, error) {
	r, err := ParseAdminsRecord(e.Payload)
	if err != nil {
		return nil, err
	}
	return &SignedRecord{AdminsRecord: r, Payload: e.Payload, Signatures: e.Signatures}, nil
}

// SignedUnder checks that r passes as an admin-signed object under the admins
// and quorum.admins of judge, in the domain of admins records. ParseAdminsRecord
// has already required the payload's domain to be that domain.
func (r *SignedRecord) SignedUnder(judge *AdminsRecord) (Tally, error) {
	return VerifyAdminSigned(r.Payload, AdminsDomain, r.Signatures, Judge{
		Admins: judge.Admins,
		Quorum: judge.Quorum.Admins,
		Domain: AdminsDomain,
	})
}

// CheckGenesis applies the version 1 rule of C2, "Admins chain": "Version 1
// is signed by quorum.admins of its own admins."
func CheckGenesis(r *SignedRecord) error {
	if r.Version != 1 {
		return fmt.Errorf("%w: the first record is version %d", ErrGenesis, r.Version)
	}
	if _, err := r.SignedUnder(r.AdminsRecord); err != nil {
		return fmt.Errorf("%w: %w", ErrGenesis, err)
	}
	return nil
}

// CheckLink applies link rules 1 to 4 of C2, "Admins chain", to record r and
// the record p before it. Rule 5, "R obeys the table above", held when r was
// parsed. The rules about the whole chain are not here: see RetiredKeys,
// KeyNames and the walks.
//
// The rules about fields are checked before the signatures, which cost the
// most to check.
func CheckLink(p, r *SignedRecord) error {
	// Rule 2: "org_id equals P's, version is P's plus one, and prev is the
	// hash of P."
	if r.OrgID != p.OrgID {
		return fmt.Errorf("%w: %s after %s", ErrLinkOrgID, r.OrgID, p.OrgID)
	}
	if r.Version != p.Version+1 {
		return fmt.Errorf("%w: version %d after version %d", ErrLinkVersion, r.Version, p.Version)
	}
	if r.Prev != p.Hash {
		return fmt.Errorf("%w: version %d names %s, and version %d is %s", ErrLinkPrev, r.Version, r.Prev, p.Version, p.Hash)
	}

	// Rule 3: "epoch is P's or P's plus one. created_at is not earlier
	// than P's."
	if r.Epoch != p.Epoch && r.Epoch != p.Epoch+1 {
		return fmt.Errorf("%w: version %d has epoch %d, after %d", ErrLinkEpoch, r.Version, r.Epoch, p.Epoch)
	}
	if r.CreatedAt < p.CreatedAt {
		return fmt.Errorf("%w: version %d has %d, after %d", ErrLinkCreatedAt, r.Version, r.CreatedAt, p.CreatedAt)
	}

	// Rule 4: a bundle key in both, by id or by ed25519, is the same key
	// with the same not_after in both.
	for _, key := range r.BundleKeys {
		for _, old := range p.BundleKeys {
			if key.ID != old.ID && !key.Key.Equal(old.Key) {
				continue
			}
			if key.ID != old.ID || !key.Key.Equal(old.Key) || key.NotAfter != old.NotAfter {
				return fmt.Errorf("%w: version %d lists %s with not_after %d, and version %d lists %s with not_after %d, under the same id or key",
					ErrLinkBundleKey, r.Version, key.ID, key.NotAfter, p.Version, old.ID, old.NotAfter)
			}
		}
	}

	// Rule 1: "R passes as an admin-signed object under P's admins and P's
	// quorum.admins."
	if _, err := r.SignedUnder(p.AdminsRecord); err != nil {
		return fmt.Errorf("%w: version %d: %w", ErrLinkSignatures, r.Version, err)
	}
	return nil
}

// RetiredKeys is a set of retired bundle keys, by id and by Ed25519 key. C2,
// "Bundle keys are never reused": "Once a record leaves a key out, the key is
// retired: neither its id nor its ed25519 value may appear in any later
// record." The zero value is the empty set.
type RetiredKeys struct {
	ids  map[string]bool
	keys map[string]bool // the 32 bytes of each key, as a string
}

// AddID adds a retired id to the set.
func (s *RetiredKeys) AddID(id string) {
	if s.ids == nil {
		s.ids = make(map[string]bool)
	}
	s.ids[id] = true
}

// AddKey adds a retired Ed25519 key to the set.
func (s *RetiredKeys) AddKey(key ed25519.PublicKey) {
	if s.keys == nil {
		s.keys = make(map[string]bool)
	}
	s.keys[string(key)] = true
}

// IDs returns the retired ids, sorted.
func (s RetiredKeys) IDs() []string {
	ids := make([]string, 0, len(s.ids))
	for id := range s.ids {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Keys returns the retired Ed25519 keys, sorted by their bytes.
func (s RetiredKeys) Keys() []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, 0, len(s.keys))
	for key := range s.keys {
		keys = append(keys, ed25519.PublicKey(key))
	}
	slices.SortFunc(keys, func(a, b ed25519.PublicKey) int { return strings.Compare(string(a), string(b)) })
	return keys
}

// clone returns a copy of s that can be added to without changing s.
func (s RetiredKeys) clone() RetiredKeys {
	var c RetiredKeys
	for id := range s.ids {
		c.AddID(id)
	}
	for key := range s.keys {
		c.AddKey(ed25519.PublicKey(key))
	}
	return c
}

// Check fails with ErrRetiredKey if r lists a key of the set, by id or by
// Ed25519 key.
func (s RetiredKeys) Check(r *AdminsRecord) error {
	for _, key := range r.BundleKeys {
		if s.ids[key.ID] {
			return fmt.Errorf("%w: version %d lists the id %s", ErrRetiredKey, r.Version, key.ID)
		}
		if s.keys[string(key.Key)] {
			return fmt.Errorf("%w: version %d lists under %s the key %s", ErrRetiredKey, r.Version, key.ID, EncodeBase64(key.Key))
		}
	}
	return nil
}

// Retire adds to s the bundle keys that p lists and r, the record after it,
// leaves out, by id and by Ed25519 key. Link rule 4 has passed, so a key is
// in both or in one only, whichever way it is looked up.
func (s *RetiredKeys) Retire(p, r *AdminsRecord) {
	for _, old := range p.BundleKeys {
		kept := slices.ContainsFunc(r.BundleKeys, func(key BundleKey) bool { return key.ID == old.ID })
		if !kept {
			s.AddID(old.ID)
			s.AddKey(old.Key)
		}
	}
}

// KeyNames holds the admin name each signing key has appeared under, for
// the rule "A signing key stays with one name". The zero value has seen no
// record.
type KeyNames struct {
	names map[string]string // the key as a payload holds it, and its name
}

// Check fails with ErrKeyMoved if r lists a key under a name other than the
// one it has appeared under before, and otherwise records r's keys.
func (k *KeyNames) Check(r *AdminsRecord) error {
	if k.names == nil {
		k.names = make(map[string]string)
	}
	for _, admin := range r.Admins {
		for _, key := range admin.Keys {
			text := key.String()
			if before, seen := k.names[text]; seen && before != admin.Name {
				return fmt.Errorf("%w: version %d lists %s under %s, and it appeared under %s", ErrKeyMoved, r.Version, key.Fingerprint(), quote(admin.Name), quote(before))
			}
			k.names[text] = admin.Name
		}
	}
	return nil
}

// CheckNotAhead applies "A record cannot be dated ahead" to the head: its
// created_at must be at most MaxAhead seconds after clock, which is the
// host's wall clock or the tool's own clock.
func CheckNotAhead(head *AdminsRecord, clock int64) error {
	if head.CreatedAt > clock+MaxAhead {
		return fmt.Errorf("%w: version %d has created_at %d, and the clock is %d", ErrDatedAhead, head.Version, head.CreatedAt, clock)
	}
	return nil
}

// Pin is what a host stores of the head it last accepted. C2, "Pinning": "A
// host stores org_id and the hash and version of the head it last
// accepted."
type Pin struct {
	OrgID   string
	Version int64
	Hash    Hash
}

// HostWalk checks a bundle's admins chain as a host does, at step 3 of "How a
// host verifies a bundle" in C2, and returns the head and the retired keys
// the host has seen once it has walked the chain.
//
// The chain must contain the pinned record exactly once, of the pinned
// org_id and version. Records before it are ignored. Each record after it
// must pass the link rules against the one before it, and from the pinned
// record to the head no record may list a key of retired or a key an earlier
// record of the walk left out. The head's created_at must be at most
// MaxAhead seconds ahead of wallClock.
//
// retired is not changed. On success the set that comes back holds it and
// every key the walk saw retired, which the host stores when it commits the
// bundle.
func HostWalk(chain []Envelope, pin Pin, retired RetiredKeys, wallClock int64) (*SignedRecord, RetiredKeys, error) {
	if len(chain) < 1 || len(chain) > MaxChainRecords {
		return nil, RetiredKeys{}, fmt.Errorf("%w: it holds %d", ErrChainLength, len(chain))
	}
	// "A bundle's chain must contain that record exactly once".
	at := -1
	for i, e := range chain {
		if HashOf(e.Payload) != pin.Hash {
			continue
		}
		if at >= 0 {
			return nil, RetiredKeys{}, fmt.Errorf("%w: admins_chain[%d] and admins_chain[%d] are both %s", ErrPinned, at, i, pin.Hash)
		}
		at = i
	}
	if at < 0 {
		return nil, RetiredKeys{}, fmt.Errorf("%w: no record is %s", ErrPinned, pin.Hash)
	}
	prev, err := ParseSignedRecord(chain[at])
	if err != nil {
		return nil, RetiredKeys{}, fmt.Errorf("admins_chain[%d]: %w", at, err)
	}
	if prev.OrgID != pin.OrgID || prev.Version != pin.Version {
		return nil, RetiredKeys{}, fmt.Errorf("%w: the record %s is version %d of %s, and the pin is version %d of %s",
			ErrPinned, pin.Hash, prev.Version, prev.OrgID, pin.Version, pin.OrgID)
	}

	// "A host enforces it over the records it walks, from its pinned
	// record to the head."
	seen := retired.clone()
	if err := seen.Check(prev.AdminsRecord); err != nil {
		return nil, RetiredKeys{}, fmt.Errorf("admins_chain[%d]: %w", at, err)
	}
	for i := at + 1; i < len(chain); i++ {
		r, err := ParseSignedRecord(chain[i])
		if err != nil {
			return nil, RetiredKeys{}, fmt.Errorf("admins_chain[%d]: %w", i, err)
		}
		if err := CheckLink(prev, r); err != nil {
			return nil, RetiredKeys{}, fmt.Errorf("admins_chain[%d]: %w", i, err)
		}
		if err := seen.Check(r.AdminsRecord); err != nil {
			return nil, RetiredKeys{}, fmt.Errorf("admins_chain[%d]: %w", i, err)
		}
		seen.Retire(prev.AdminsRecord, r.AdminsRecord)
		prev = r
	}
	if err := CheckNotAhead(prev.AdminsRecord, wallClock); err != nil {
		return nil, RetiredKeys{}, err
	}
	return prev, seen, nil
}

// ToolWalk checks a whole admins chain as bunkhouse sign and bunkhouse check
// do, and returns its records from version 1 to the head.
//
// The first record must be version 1, signed by quorum.admins of its own
// admins. Each later record must pass the link rules against the one before
// it. Over the whole chain no bundle key is listed again once a record has
// left it out, and no signing key appears under a second admin name. The
// head's created_at must be at most MaxAhead seconds ahead of clock.
//
// The chain proves only that it is consistent. Which chain to trust is the
// anchor's to say (Anchor.CheckChain).
func ToolWalk(chain []Envelope, clock int64) ([]*SignedRecord, error) {
	if len(chain) < 1 || len(chain) > MaxChainRecords {
		return nil, fmt.Errorf("%w: it holds %d", ErrChainLength, len(chain))
	}
	records := make([]*SignedRecord, 0, len(chain))
	var retired RetiredKeys
	var names KeyNames
	for i, e := range chain {
		r, err := ParseSignedRecord(e)
		if err != nil {
			return nil, fmt.Errorf("admins_chain[%d]: %w", i, err)
		}
		if i == 0 {
			err = CheckGenesis(r)
		} else {
			err = CheckLink(records[i-1], r)
		}
		if err != nil {
			return nil, fmt.Errorf("admins_chain[%d]: %w", i, err)
		}
		if err := retired.Check(r.AdminsRecord); err != nil {
			return nil, fmt.Errorf("admins_chain[%d]: %w", i, err)
		}
		if err := names.Check(r.AdminsRecord); err != nil {
			return nil, fmt.Errorf("admins_chain[%d]: %w", i, err)
		}
		if i > 0 {
			retired.Retire(records[i-1].AdminsRecord, r.AdminsRecord)
		}
		records = append(records, r)
	}
	if err := CheckNotAhead(records[len(records)-1].AdminsRecord, clock); err != nil {
		return nil, err
	}
	return records, nil
}
