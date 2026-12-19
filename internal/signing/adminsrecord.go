package signing

import (
	"errors"
	"fmt"
	"strconv"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/signing/sshsig"
)

// AdminsDomain is the domain of an admins record: the value of its domain
// member and the namespace of the signatures on it. C2, Admins chain: "One
// record per version of admins.yaml. Domain bunkhouse-admins-v1."
const AdminsDomain = "bunkhouse-admins-v1"

// The numbers in the table under "Admins chain" in C2.
const (
	MaxAdmins        = 32      // admins: "1 to 32 entries"
	MaxAdminKeys     = 4       // admins[].keys: "1 to 4 SSH keys"
	MaxBundleKeys    = 8       // bundle_keys: "1 to 8 entries"
	MinTTL           = 300     // ttl: "300 ≤ privileged", in seconds
	MaxTTL           = 2592000 // ttl: "login ≤ 2592000", in seconds, which is 30 days
	MaxBundleKeyLife = 7776000 // not_after: "at most created_at + 7776000 (90 days)"
)

// The ways ParseAdminsRecord refuses a payload. There is one for each rule of
// the table under "Admins chain" in C2, and for each rule of "Value rules"
// that the table rests on. Test for them with errors.Is.
var (
	// ErrPayload: the bytes are not a payload under the value rules, or are
	// over the size limit of their kind ("Value rules", "Limits").
	ErrPayload = errors.New("signing: payload breaks a value rule or is over its limit")
	// ErrMembers: an object does not have exactly the members its table
	// lists. "An unknown member, a missing required member and a member that
	// appears twice are all errors."
	ErrMembers = errors.New("signing: object does not have exactly the members of its table")
	// ErrValueKind: a member holds a value of another kind than its row
	// gives, such as a string where the row says integer.
	ErrValueKind = errors.New("signing: member is not of the kind its table gives")
	// ErrDomain: the domain member is not the domain of this kind of object.
	ErrDomain = errors.New("signing: domain member is not the expected domain")
	// ErrOrgID: org_id is not an org id, which "matches ^org-[a-z0-9]{10}$".
	ErrOrgID = errors.New("signing: org_id is not an org id")
	// ErrVersion: version is 0. "integer, 1 for the first record".
	ErrVersion = errors.New("signing: version is not 1 or more")
	// ErrPrev: prev is there in version 1, is missing in a later version, or
	// is not a hash. "Absent in version 1, required otherwise."
	ErrPrev = errors.New("signing: prev is not a hash where one is required, and absent in version 1")
	// ErrEpoch: epoch is 0. "integer, at least 1".
	ErrEpoch = errors.New("signing: epoch is not 1 or more")
	// ErrQuorumRange: one of the three quorums is not "an integer from 1 to
	// the number of admins".
	ErrQuorumRange = errors.New("signing: quorum is not from 1 to the number of admins")
	// ErrTTL: the two ttl values do not obey "300 ≤ privileged ≤ login ≤
	// 2592000".
	ErrTTL = errors.New("signing: ttl is not 300 <= privileged <= login <= 2592000")
	// ErrAdminsCount: admins does not hold "1 to 32 entries".
	ErrAdminsCount = errors.New("signing: admins does not hold 1 to 32 entries")
	// ErrAdminsOrder: admins is not "sorted by name", which means strictly
	// increasing, so no name is there twice.
	ErrAdminsOrder = errors.New("signing: admins is not sorted by name")
	// ErrAdminName: an admin's name does not follow the username pattern.
	ErrAdminName = errors.New("signing: admin name does not follow the username pattern")
	// ErrAdminKeysCount: an admin does not have "1 to 4 SSH keys".
	ErrAdminKeysCount = errors.New("signing: admin does not have 1 to 4 keys")
	// ErrAdminKeysOrder: an admin's keys are not "sorted", which means
	// strictly increasing as strings.
	ErrAdminKeysOrder = errors.New("signing: admin's keys are not sorted")
	// ErrAdminKey: a key is not an SSH key of one of "the four allowed types" in
	// its one accepted form ("Encodings"). The error also wraps the reason
	// sshsig.ParsePublicKey gave.
	ErrAdminKey = errors.New("signing: admin key is not an SSH key of an allowed type in its accepted form")
	// ErrNotSecurityKey: the record has require_security_keys and a key is
	// not of an sk- type. "1 to 4 SSH keys of the four allowed types, or of
	// the two sk- types when require_security_keys is present".
	ErrNotSecurityKey = errors.New("signing: the record requires security keys and an admin key is not one")
	// ErrRequireSecurityKeys: require_security_keys is present and is not
	// true. "optional. When present it is true".
	ErrRequireSecurityKeys = errors.New("signing: require_security_keys is present and not true")
	// ErrAdminKeySmallOrder: a key of type sk-ssh-ed25519@openssh.com or
	// ssh-ed25519 holds an Ed25519 point of small order. C2, Encodings: "The same holds for
	// the Ed25519 key inside an SSH key of type ssh-ed25519 or
	// sk-ssh-ed25519@openssh.com." It comes wrapped in ErrAdminKey.
	ErrAdminKeySmallOrder = errors.New("signing: admin key holds an Ed25519 point of small order")
	// ErrAdminKeyTwice: "No key appears twice in the record."
	ErrAdminKeyTwice = errors.New("signing: signing key appears twice in the record")
	// ErrBundleKeysCount: bundle_keys does not hold "1 to 8 entries".
	ErrBundleKeysCount = errors.New("signing: bundle_keys does not hold 1 to 8 entries")
	// ErrBundleKeysOrder: bundle_keys is not "sorted by id", which means
	// strictly increasing, so no id is there twice.
	ErrBundleKeysOrder = errors.New("signing: bundle_keys is not sorted by id")
	// ErrBundleKeyID: an id is not a bundle key id, which "matches
	// ^[a-z][a-z0-9-]{0,31}$".
	ErrBundleKeyID = errors.New("signing: bundle key id does not match its pattern")
	// ErrBundleKeyValue: an ed25519 value is not an Ed25519 key.
	ErrBundleKeyValue = errors.New("signing: bundle key is not an Ed25519 key")
	// ErrBundleKeyTwice: "No ed25519 value appears twice."
	ErrBundleKeyTwice = errors.New("signing: ed25519 value appears twice in the record")
	// ErrNotAfter: a not_after is later than "created_at + 7776000 (90
	// days)".
	ErrNotAfter = errors.New("signing: not_after is more than 90 days after created_at")
)

// AdminsRecord is one record of the admins chain: one version of admins.yaml,
// as admins signed it. ParseAdminsRecord returns only records that obey the
// table under "Admins chain" in C2. That says nothing about who signed the
// record, or about the records around it.
type AdminsRecord struct {
	// Hash is the hash of the record: the SHA-256 of the payload it was
	// parsed from. It is what the prev of the next record, the admins_head
	// of a snapshot or ticket, a host's pin and an anchor name the record
	// by. ParseAdminsRecord sets it. It is not a member of the payload, and
	// Payload does not read it.
	Hash Hash

	OrgID   string
	Version int64 // 1 for the first record

	// Prev is the hash of the record before this one. Version 1 has none,
	// and there Prev is the zero Hash.
	Prev Hash

	Epoch     int64 // at least 1
	CreatedAt int64 // Unix seconds
	Quorum    Quorum
	TTL       TTL

	// RequireSecurityKeys is whether the record has require_security_keys,
	// which then is true: every admin key is of an sk- type.
	RequireSecurityKeys bool

	Admins     []Admin     // 1 to MaxAdmins, sorted by Name
	BundleKeys []BundleKey // 1 to MaxBundleKeys, sorted by ID
}

// Quorum holds the three quorums of a record: how many distinct admins must
// sign each kind of object. Each is from 1 to the number of admins.
type Quorum struct {
	Admins     int // for the next admins record
	Privileged int // for a snapshot
	Approval   int // for a ticket
}

// TTL holds the two lifetimes of a record, in seconds.
type TTL struct {
	Login      int64
	Privileged int64
}

// Admin is one entry of a record's admins: a name and its signing keys.
type Admin struct {
	// Name is a label that follows the username pattern.
	Name string

	// Keys holds 1 to MaxAdminKeys signing keys, sorted as the strings
	// that a payload holds them as. No key is in one record twice.
	Keys []*sshsig.PublicKey
}

// ParseAdminsRecord reads the payload of an admins record and checks it
// against every row of the table under "Admins chain" in C2. It is link rule
// 5, "R obeys the table above", and the first thing done with any record.
//
// It enforces the size limit and the value rules, with no null and printable
// ASCII only, and then the table: exactly its members; the domain; the form
// of org_id; a version of 1 or more, with prev there exactly when the version
// is not 1; an epoch of 1 or more; the quorums and the two ttl values in
// their ranges; require_security_keys, true when present; the admins, their
// names and their keys, in number, type, form and order, with no key twice in
// the record and only sk- keys when security keys are required; and the
// bundle keys, in number, form and order, with no ed25519 value twice and no
// not_after more than 90 days after created_at.
//
// A host does not require canonical form, so neither does this (C2, Value
// rules). The record's Hash is of the bytes as they were given.
func ParseAdminsRecord(payload []byte) (*AdminsRecord, error) {
	obj, err := Decode(payload, Rules{MaxBytes: MaxAdminsRecord})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	r, err := adminsRecordFrom(obj)
	if err != nil {
		return nil, err
	}
	r.Hash = HashOf(payload)
	return r, nil
}

// adminsRecordFrom reads the table from a payload that Decode accepted. The
// rows are read in the order the table has them.
func adminsRecordFrom(obj Object) (*AdminsRecord, error) {
	required := []string{"domain", "org_id", "version", "epoch", "created_at", "quorum", "ttl", "admins", "bundle_keys"}
	if err := obj.CheckMembers(required, []string{"prev", "require_security_keys"}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMembers, err)
	}
	r := new(AdminsRecord)

	// domain: "bunkhouse-admins-v1".
	domain, err := tableString(obj, "domain")
	if err != nil {
		return nil, err
	}
	if domain != AdminsDomain {
		return nil, fmt.Errorf("%w: it is %s, and an admins record has %s", ErrDomain, quote(domain), AdminsDomain)
	}

	// org_id: "org id".
	if r.OrgID, err = tableString(obj, "org_id"); err != nil {
		return nil, err
	}
	if !isOrgID(r.OrgID) {
		return nil, fmt.Errorf("%w: %s does not match ^org-[a-z0-9]{10}$", ErrOrgID, quote(r.OrgID))
	}

	// version: "integer, 1 for the first record". C2 names no version 0, so
	// there is none.
	if r.Version, err = tableInt(obj, "version"); err != nil {
		return nil, err
	}
	if r.Version < 1 {
		return nil, fmt.Errorf("%w: it is %d", ErrVersion, r.Version)
	}

	// prev: "hash of the previous record. Absent in version 1, required
	// otherwise."
	prev, hasPrev := obj.Get("prev")
	switch {
	case r.Version == 1 && hasPrev:
		return nil, fmt.Errorf("%w: version 1 has a prev", ErrPrev)
	case r.Version != 1 && !hasPrev:
		return nil, fmt.Errorf("%w: version %d has no prev", ErrPrev, r.Version)
	case hasPrev:
		text, ok := prev.(String)
		if !ok {
			return nil, fmt.Errorf("%w: prev: want a string, and this is %s", ErrValueKind, kindOf(prev))
		}
		if r.Prev, err = ParseHash(string(text)); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrPrev, quote(string(text)), err)
		}
	}

	// epoch: "integer, at least 1".
	if r.Epoch, err = tableInt(obj, "epoch"); err != nil {
		return nil, err
	}
	if r.Epoch < 1 {
		return nil, fmt.Errorf("%w: it is %d", ErrEpoch, r.Epoch)
	}

	// created_at: "Unix seconds". Any integer of a payload is one.
	if r.CreatedAt, err = tableInt(obj, "created_at"); err != nil {
		return nil, err
	}

	// quorum: "admins, privileged, approval". Their range depends on the
	// number of admins and is checked below, once that is known.
	quorum, err := tableObject(obj, "quorum", "admins", "privileged", "approval")
	if err != nil {
		return nil, err
	}
	var quorums [3]int64
	for i, name := range []string{"admins", "privileged", "approval"} {
		if quorums[i], err = tableInt(quorum, name); err != nil {
			return nil, fmt.Errorf("quorum: %w", err)
		}
	}

	// ttl: "login, privileged in seconds: 300 ≤ privileged ≤ login ≤
	// 2592000".
	ttl, err := tableObject(obj, "ttl", "login", "privileged")
	if err != nil {
		return nil, err
	}
	if r.TTL.Login, err = tableInt(ttl, "login"); err != nil {
		return nil, fmt.Errorf("ttl: %w", err)
	}
	if r.TTL.Privileged, err = tableInt(ttl, "privileged"); err != nil {
		return nil, fmt.Errorf("ttl: %w", err)
	}
	if r.TTL.Privileged < MinTTL || r.TTL.Privileged > r.TTL.Login || r.TTL.Login > MaxTTL {
		return nil, fmt.Errorf("%w: privileged is %d and login is %d", ErrTTL, r.TTL.Privileged, r.TTL.Login)
	}

	// require_security_keys: "optional. When present it is true, and every
	// admin key in the record is of an sk- type." It is read before the
	// admins, whose keys it constrains.
	if v, present := obj.Get("require_security_keys"); present {
		b, ok := v.(Bool)
		if !ok {
			return nil, fmt.Errorf("%w: require_security_keys: want a boolean, and this is %s", ErrValueKind, kindOf(v))
		}
		if !b {
			return nil, fmt.Errorf("%w: it is false, and is left out when not required", ErrRequireSecurityKeys)
		}
		r.RequireSecurityKeys = true
	}

	if r.Admins, err = adminsFrom(obj, r.RequireSecurityKeys); err != nil {
		return nil, err
	}

	// quorum: "each an integer from 1 to the number of admins".
	for i, name := range []string{"admins", "privileged", "approval"} {
		if quorums[i] < 1 || quorums[i] > int64(len(r.Admins)) {
			return nil, fmt.Errorf("%w: quorum.%s is %d, and there are %d admins", ErrQuorumRange, name, quorums[i], len(r.Admins))
		}
	}
	r.Quorum = Quorum{Admins: int(quorums[0]), Privileged: int(quorums[1]), Approval: int(quorums[2])}

	if r.BundleKeys, err = bundleKeysFrom(obj, r.CreatedAt); err != nil {
		return nil, err
	}
	return r, nil
}

// adminsFrom reads the rows admins, admins[].name and admins[].keys. With
// requireSecurityKeys every key must be of an sk- type.
func adminsFrom(obj Object, requireSecurityKeys bool) ([]Admin, error) {
	// admins: "1 to 32 entries, sorted by name".
	entries, err := tableArray(obj, "admins")
	if err != nil {
		return nil, err
	}
	if len(entries) < 1 || len(entries) > MaxAdmins {
		return nil, fmt.Errorf("%w: it holds %d", ErrAdminsCount, len(entries))
	}
	admins := make([]Admin, 0, len(entries))
	// The keys of every admin so far, as their strings, with the admin each
	// is under.
	listed := make(map[string]string)
	for i, entry := range entries {
		at := "admins[" + strconv.Itoa(i) + "]"
		admin, err := tableElement(entry, at, "name", "keys")
		if err != nil {
			return nil, err
		}

		// admins[].name: "follows the username pattern. It is a label
		// (C1)." The pattern and its length, as for the admin of a
		// signature entry: C1 refuses the -admin ending in usernames and
		// managed groups "and nowhere else".
		name, err := tableString(admin, "name")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if err := names.AdminName(name); err != nil {
			return nil, fmt.Errorf("%w: %s.name is %s: %v", ErrAdminName, at, quote(name), err)
		}
		// "Sorted by name" is strictly increasing in the bytes of the
		// name (Value rules), so one name twice is out of order too.
		if i > 0 && name <= admins[i-1].Name {
			return nil, fmt.Errorf("%w: %s.name is %s, after %s", ErrAdminsOrder, at, quote(name), quote(admins[i-1].Name))
		}

		// admins[].keys: "1 to 4 SSH keys of the four allowed types, or of
		// the two sk- types when require_security_keys is present, sorted. No
		// key appears twice in the record."
		texts, err := tableArray(admin, "keys")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if len(texts) < 1 || len(texts) > MaxAdminKeys {
			return nil, fmt.Errorf("%w: %s.keys holds %d", ErrAdminKeysCount, at, len(texts))
		}
		keys := make([]*sshsig.PublicKey, 0, len(texts))
		for j, v := range texts {
			at := at + ".keys[" + strconv.Itoa(j) + "]"
			text, ok := v.(String)
			if !ok {
				return nil, fmt.Errorf("%w: %s: want a string, and this is %s", ErrValueKind, at, kindOf(v))
			}
			// "Keys are parsed, never passed through" (Encodings): the
			// string must be the one form its parsed key writes out as.
			key, err := sshsig.ParsePublicKey(string(text))
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %w", ErrAdminKey, at, err)
			}
			if requireSecurityKeys && !key.SecurityKey() {
				return nil, fmt.Errorf("%w: %s (%s) is of type %s", ErrNotSecurityKey, at, key.Fingerprint(), key.Type())
			}
			// Encodings: "An Ed25519 key is never a point of small
			// order", and that holds inside an Ed25519 SSH key too.
			if point, ok := key.Ed25519(); ok && smallOrder(point) {
				return nil, fmt.Errorf("%w: %s (%s): %w", ErrAdminKey, at, key.Fingerprint(), ErrAdminKeySmallOrder)
			}
			if j > 0 && string(text) <= keys[j-1].String() {
				return nil, fmt.Errorf("%w: %s (%s) does not come after the key before it", ErrAdminKeysOrder, at, key.Fingerprint())
			}
			if holder, twice := listed[string(text)]; twice {
				return nil, fmt.Errorf("%w: %s (%s) is also a key of %s", ErrAdminKeyTwice, at, key.Fingerprint(), quote(holder))
			}
			listed[string(text)] = name
			keys = append(keys, key)
		}
		admins = append(admins, Admin{Name: name, Keys: keys})
	}
	return admins, nil
}

// bundleKeysFrom reads the rows bundle_keys, bundle_keys[].id,
// bundle_keys[].ed25519 and bundle_keys[].not_after.
func bundleKeysFrom(obj Object, createdAt int64) ([]BundleKey, error) {
	// bundle_keys: "1 to 8 entries, sorted by id. No ed25519 value appears
	// twice."
	entries, err := tableArray(obj, "bundle_keys")
	if err != nil {
		return nil, err
	}
	if len(entries) < 1 || len(entries) > MaxBundleKeys {
		return nil, fmt.Errorf("%w: it holds %d", ErrBundleKeysCount, len(entries))
	}
	keys := make([]BundleKey, 0, len(entries))
	listed := make(map[string]string) // the id each ed25519 value is under
	for i, entry := range entries {
		at := "bundle_keys[" + strconv.Itoa(i) + "]"
		member, err := tableElement(entry, at, "id", "ed25519", "not_after")
		if err != nil {
			return nil, err
		}

		// bundle_keys[].id: "bundle key id".
		id, err := tableString(member, "id")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if err := names.BundleKey(id); err != nil {
			return nil, fmt.Errorf("%w: %s.id is %s: %v", ErrBundleKeyID, at, quote(id), err)
		}
		if i > 0 && id <= keys[i-1].ID {
			return nil, fmt.Errorf("%w: %s.id is %s, after %s", ErrBundleKeysOrder, at, quote(id), quote(keys[i-1].ID))
		}

		// bundle_keys[].ed25519: "Ed25519 key".
		text, err := tableString(member, "ed25519")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		key, err := ParseEd25519Key(text)
		if err != nil {
			return nil, fmt.Errorf("%w: %s.ed25519 is %s: %v", ErrBundleKeyValue, at, quote(text), err)
		}
		// The base64 of a key has one spelling, so equal strings are equal
		// keys and the other way round.
		if holder, twice := listed[text]; twice {
			return nil, fmt.Errorf("%w: %s.ed25519 is also the key %s", ErrBundleKeyTwice, at, quote(holder))
		}
		listed[text] = id

		// bundle_keys[].not_after: "Unix seconds, at most created_at +
		// 7776000 (90 days)". Neither number is over 2^53, so the sum does
		// not overflow.
		notAfter, err := tableInt(member, "not_after")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if notAfter > createdAt+MaxBundleKeyLife {
			return nil, fmt.Errorf("%w: %s.not_after is %d, and created_at is %d", ErrNotAfter, at, notAfter, createdAt)
		}
		keys = append(keys, BundleKey{ID: id, Key: key, NotAfter: notAfter})
	}
	return keys, nil
}

// Payload returns the payload of r: the canonical bytes that admins sign for
// it. It fails if r breaks the table, so that no tool signs a record a host
// would refuse. C2, Value rules: "a tool refuses to sign bytes that are not
// canonical".
//
// The Hash field is not read. The hash of the record is the hash of the bytes
// this returns.
func (r *AdminsRecord) Payload() ([]byte, error) {
	admins := make(Array, 0, len(r.Admins))
	for _, admin := range r.Admins {
		keys := make(Array, 0, len(admin.Keys))
		for _, key := range admin.Keys {
			keys = append(keys, String(key.String()))
		}
		admins = append(admins, Object{
			{Name: "keys", Value: keys},
			{Name: "name", Value: String(admin.Name)},
		})
	}
	bundleKeys := make(Array, 0, len(r.BundleKeys))
	for _, key := range r.BundleKeys {
		bundleKeys = append(bundleKeys, Object{
			{Name: "ed25519", Value: String(EncodeBase64(key.Key))},
			{Name: "id", Value: String(key.ID)},
			{Name: "not_after", Value: Int(key.NotAfter)},
		})
	}
	obj := Object{
		{Name: "admins", Value: admins},
		{Name: "bundle_keys", Value: bundleKeys},
		{Name: "created_at", Value: Int(r.CreatedAt)},
		{Name: "domain", Value: String(AdminsDomain)},
		{Name: "epoch", Value: Int(r.Epoch)},
		{Name: "org_id", Value: String(r.OrgID)},
		{Name: "quorum", Value: Object{
			{Name: "admins", Value: Int(r.Quorum.Admins)},
			{Name: "approval", Value: Int(r.Quorum.Approval)},
			{Name: "privileged", Value: Int(r.Quorum.Privileged)},
		}},
		{Name: "ttl", Value: Object{
			{Name: "login", Value: Int(r.TTL.Login)},
			{Name: "privileged", Value: Int(r.TTL.Privileged)},
		}},
		{Name: "version", Value: Int(r.Version)},
	}
	// require_security_keys is left out when not required.
	if r.RequireSecurityKeys {
		obj = append(obj, Member{Name: "require_security_keys", Value: Bool(true)})
	}
	// Version 1 has no prev. A Prev that is set there is a mistake of the
	// caller, and it is not dropped without a word.
	switch {
	case r.Version != 1:
		obj = append(obj, Member{Name: "prev", Value: String(r.Prev.String())})
	case r.Prev != Hash{}:
		return nil, fmt.Errorf("%w: version 1 has a prev", ErrPrev)
	}
	payload, err := Canonical(obj)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if _, err := ParseAdminsRecord(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// isOrgID applies the rule for an org id. C2, Value rules: it "matches
// ^org-[a-z0-9]{10}$".
func isOrgID(s string) bool {
	const prefix = "org-"
	if len(s) != len(prefix)+10 || s[:len(prefix)] != prefix {
		return false
	}
	for i := len(prefix); i < len(s); i++ {
		if c := s[i]; !('a' <= c && c <= 'z' || '0' <= c && c <= '9') {
			return false
		}
	}
	return true
}

// The helpers below read one member of a table. Each fails with ErrValueKind
// when the member is of another kind than the row gives. The caller has
// checked that the member is there.

func tableString(obj Object, name string) (string, error) {
	s, err := stringMember(obj, name)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrValueKind, err)
	}
	return s, nil
}

func tableArray(obj Object, name string) (Array, error) {
	a, err := arrayMember(obj, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValueKind, err)
	}
	return a, nil
}

func tableInt(obj Object, name string) (int64, error) {
	v, _ := obj.Get(name)
	n, ok := v.(Int)
	if !ok {
		return 0, fmt.Errorf("%w: %s: want an integer, and this is %s", ErrValueKind, name, kindOf(v))
	}
	return int64(n), nil
}

// tableObject returns the member of obj called name, which must be an object
// with exactly the members given.
func tableObject(obj Object, name string, members ...string) (Object, error) {
	v, _ := obj.Get(name)
	return tableElement(v, name, members...)
}

// tableElement checks that v, which the table calls at, is an object with
// exactly the members given.
func tableElement(v Value, at string, members ...string) (Object, error) {
	inner, ok := v.(Object)
	if !ok {
		return nil, fmt.Errorf("%w: %s: want an object, and this is %s", ErrValueKind, at, kindOf(v))
	}
	if err := inner.CheckMembers(members, nil); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrMembers, at, err)
	}
	return inner, nil
}

// quote returns s for an error message: quoted, so that bytes an attacker
// chose cannot forge a log line, and cut short.
func quote(s string) string {
	const most = 64
	if len(s) > most {
		return strconv.QuoteToASCII(s[:most]) + "..."
	}
	return strconv.QuoteToASCII(s)
}
