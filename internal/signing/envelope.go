package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
)

// The limits from the table under "Limits" in C2 that are applied where
// envelopes and payloads are parsed. C2: "Checked before decoding or verifying
// what they cover. Anything over a limit is rejected." The other limits of
// that table are on what a payload holds, and belong with the payloads.
const (
	MaxBundleFile      = 64 << 20 // bundle.json, in bytes
	MaxChainRecords    = 1024     // records in admins_chain, of which there is at least 1
	MaxAdminsRecord    = 64 << 10 // one admins record payload, in bytes
	MaxSnapshot        = 4 << 20  // the snapshot payload, in bytes
	MaxTicket          = 4 << 10  // one ticket payload, in bytes
	MaxAdminSignatures = 32       // signatures in one admin-signed envelope
	MaxSSHSig          = 4 << 10  // one sshsig value, in characters of base64

	// MaxBundleSignatures is from "Bundle signatures" in C2: "signatures
	// holds 1 to 4 of these".
	MaxBundleSignatures = 4
)

// maxOuterValues is how many values the largest outer envelope within the
// limits above holds. ParseOuterEnvelope stops at one more. C2, Limits: "The
// envelope of bundle.json is decoded before any signature is checked, and
// what it may hold is bounded by the limits on records and signatures."
// Anyone who can put a file where a host fetches its bundle chooses these
// bytes, so they get this bound and not the wider one of a payload.
const maxOuterValues = 3 + // the object, its payload and its signatures array
	MaxBundleSignatures*3 + // each entry: an object and two strings
	1 + MaxChainRecords*(3+MaxAdminSignatures*4) // the chain; each record as above, with three strings to an entry

// Envelope is an admin-signed object as it travels: the payload and its
// signature entries. C2, Envelope: "Every signed object has this shape". It
// says nothing about the payload, and nothing in it has been verified.
type Envelope struct {
	// Payload is the exact bytes that were signed.
	Payload []byte

	// Signatures holds the signature entries: at most MaxAdminSignatures,
	// sorted by Admin and then by Key, with no Key twice.
	Signatures []AdminSignature
}

// AdminSignature is one signature entry of an admin-signed envelope. Whether
// it counts is for the code that verifies SSHSIG blobs to say.
type AdminSignature struct {
	// Admin is the name of the admin the entry says it is from. It is a
	// label outside the signed bytes, and it follows the username pattern.
	Admin string

	// Key is the fingerprint of the key the entry says signed, as OpenSSH
	// prints it: "SHA256:" and 43 characters.
	Key string

	// SSHSig is the raw SSHSIG blob.
	SSHSig []byte
}

// OuterEnvelope is bundle.json: the envelope of the outer bundle, which has
// the admins chain beside the payload. C2, Outer bundle: "so a host can
// establish the bundle keys before it parses anything a bundle key signed".
type OuterEnvelope struct {
	// AdminsChain holds the envelope of every admins record, in the order
	// the file has them, which is from version 1 to the head. There are 1
	// to MaxChainRecords.
	AdminsChain []Envelope

	// Payload is the exact bytes that the bundle key signed.
	Payload []byte

	// Signatures holds 1 to MaxBundleSignatures entries, sorted by KeyID.
	Signatures []BundleSignature
}

// BundleSignature is one signature entry of the outer envelope.
type BundleSignature struct {
	// KeyID names a bundle key of the head.
	KeyID string

	// Signature is the 64 bytes of the Ed25519 signature.
	Signature []byte
}

// ParseEnvelope reads an admin-signed envelope from a value: the privileged
// member of the outer payload, or an element of its approvals. maxPayload is
// the limit for the payload it carries, MaxSnapshot or MaxTicket.
//
// It enforces the shape and nothing more: exactly the members payload and
// signatures, a payload that is base64 and within its limit, and signature
// entries that obey "Admin signatures" in C2 as far as their form goes. The
// payload comes back as bytes, not parsed.
func ParseEnvelope(v Value, maxPayload int) (Envelope, error) {
	obj, ok := v.(Object)
	if !ok {
		return Envelope{}, fmt.Errorf("an envelope is an object, and this is %s", kindOf(v))
	}
	if err := obj.CheckMembers([]string{"payload", "signatures"}, nil); err != nil {
		return Envelope{}, err
	}
	return parseEnvelope(obj, maxPayload)
}

// parseEnvelope reads the payload and signatures members of obj, which the
// caller has checked are there.
func parseEnvelope(obj Object, maxPayload int) (Envelope, error) {
	text, err := stringMember(obj, "payload")
	if err != nil {
		return Envelope{}, err
	}
	payload, err := decodeBase64Max(text, maxPayload)
	if err != nil {
		return Envelope{}, fmt.Errorf("payload: %w", err)
	}

	entries, err := arrayMember(obj, "signatures")
	if err != nil {
		return Envelope{}, err
	}
	if len(entries) > MaxAdminSignatures {
		return Envelope{}, fmt.Errorf("signatures: %d entries is over the limit of %d", len(entries), MaxAdminSignatures)
	}
	signatures := make([]AdminSignature, 0, len(entries))
	keys := make(map[string]bool, len(entries))
	for i, entry := range entries {
		sig, err := parseAdminSignature(entry)
		if err != nil {
			return Envelope{}, fmt.Errorf("signatures[%d]: %w", i, err)
		}
		if i > 0 {
			before := signatures[i-1]
			if sig.Admin < before.Admin || (sig.Admin == before.Admin && sig.Key <= before.Key) {
				return Envelope{}, fmt.Errorf("signatures[%d]: out of order: the entries are sorted by admin and then key", i)
			}
		}
		if keys[sig.Key] {
			return Envelope{}, fmt.Errorf("signatures[%d]: key %s appears twice", i, sig.Key)
		}
		keys[sig.Key] = true
		signatures = append(signatures, sig)
	}
	return Envelope{Payload: payload, Signatures: signatures}, nil
}

func parseAdminSignature(v Value) (AdminSignature, error) {
	obj, ok := v.(Object)
	if !ok {
		return AdminSignature{}, fmt.Errorf("a signature entry is an object, and this is %s", kindOf(v))
	}
	if err := obj.CheckMembers([]string{"admin", "key", "sshsig"}, nil); err != nil {
		return AdminSignature{}, err
	}
	admin, err := stringMember(obj, "admin")
	if err != nil {
		return AdminSignature{}, err
	}
	if err := checkUsername(admin); err != nil {
		return AdminSignature{}, fmt.Errorf("admin: %w", err)
	}
	key, err := stringMember(obj, "key")
	if err != nil {
		return AdminSignature{}, err
	}
	if err := checkFingerprint(key); err != nil {
		return AdminSignature{}, fmt.Errorf("key: %w", err)
	}
	text, err := stringMember(obj, "sshsig")
	if err != nil {
		return AdminSignature{}, err
	}
	if len(text) > MaxSSHSig {
		return AdminSignature{}, fmt.Errorf("sshsig: %d characters is over the limit of %d", len(text), MaxSSHSig)
	}
	blob, err := DecodeBase64(text)
	if err != nil {
		return AdminSignature{}, fmt.Errorf("sshsig: %w", err)
	}
	return AdminSignature{Admin: admin, Key: key, SSHSig: blob}, nil
}

// Value returns e as a value, to put in an outer payload. It fails if e is
// not an envelope ParseEnvelope would read back, so maxPayload is the same
// limit.
func (e Envelope) Value(maxPayload int) (Object, error) {
	obj := e.object()
	if _, err := parseEnvelope(obj, maxPayload); err != nil {
		return nil, err
	}
	return obj, nil
}

func (e Envelope) object() Object {
	entries := make(Array, 0, len(e.Signatures))
	for _, sig := range e.Signatures {
		entries = append(entries, Object{
			{Name: "admin", Value: String(sig.Admin)},
			{Name: "key", Value: String(sig.Key)},
			{Name: "sshsig", Value: String(EncodeBase64(sig.SSHSig))},
		})
	}
	return Object{
		{Name: "payload", Value: String(EncodeBase64(e.Payload))},
		{Name: "signatures", Value: entries},
	}
}

// ParseOuterEnvelope reads bundle.json. It is step 1 of "How a host verifies
// a bundle" in C2: "Check the size of the file. Parse the outer envelope,
// check the limits on admins_chain, and decode payload."
//
// It enforces the size of the file; the value rules, with no null and
// printable ASCII only; exactly the members admins_chain, payload and
// signatures; 1 to MaxChainRecords records, each an envelope whose payload is
// within MaxAdminsRecord; and 1 to MaxBundleSignatures signature entries of
// the form "Bundle signatures" gives, sorted by key_id. Nothing is verified
// and no payload is parsed.
func ParseOuterEnvelope(file []byte) (OuterEnvelope, error) {
	obj, err := Decode(file, Rules{MaxBytes: MaxBundleFile, maxValues: maxOuterValues})
	if err != nil {
		return OuterEnvelope{}, err
	}
	if err := obj.CheckMembers([]string{"admins_chain", "payload", "signatures"}, nil); err != nil {
		return OuterEnvelope{}, err
	}

	records, err := arrayMember(obj, "admins_chain")
	if err != nil {
		return OuterEnvelope{}, err
	}
	if len(records) == 0 {
		return OuterEnvelope{}, fmt.Errorf("admins_chain: no records, and a bundle has 1 to %d", MaxChainRecords)
	}
	if len(records) > MaxChainRecords {
		return OuterEnvelope{}, fmt.Errorf("admins_chain: %d records is over the limit of %d", len(records), MaxChainRecords)
	}
	chain := make([]Envelope, 0, len(records))
	for i, record := range records {
		envelope, err := ParseEnvelope(record, MaxAdminsRecord)
		if err != nil {
			return OuterEnvelope{}, fmt.Errorf("admins_chain[%d]: %w", i, err)
		}
		chain = append(chain, envelope)
	}

	text, err := stringMember(obj, "payload")
	if err != nil {
		return OuterEnvelope{}, err
	}
	payload, err := DecodeBase64(text)
	if err != nil {
		return OuterEnvelope{}, fmt.Errorf("payload: %w", err)
	}

	entries, err := arrayMember(obj, "signatures")
	if err != nil {
		return OuterEnvelope{}, err
	}
	if len(entries) < 1 || len(entries) > MaxBundleSignatures {
		return OuterEnvelope{}, fmt.Errorf("signatures: %d entries, and a bundle has 1 to %d", len(entries), MaxBundleSignatures)
	}
	signatures := make([]BundleSignature, 0, len(entries))
	for i, entry := range entries {
		sig, err := parseBundleSignature(entry)
		if err != nil {
			return OuterEnvelope{}, fmt.Errorf("signatures[%d]: %w", i, err)
		}
		if i > 0 && sig.KeyID <= signatures[i-1].KeyID {
			return OuterEnvelope{}, fmt.Errorf("signatures[%d]: out of order: the entries are sorted by key_id, and no key_id appears twice", i)
		}
		signatures = append(signatures, sig)
	}
	return OuterEnvelope{AdminsChain: chain, Payload: payload, Signatures: signatures}, nil
}

func parseBundleSignature(v Value) (BundleSignature, error) {
	obj, ok := v.(Object)
	if !ok {
		return BundleSignature{}, fmt.Errorf("a signature entry is an object, and this is %s", kindOf(v))
	}
	if err := obj.CheckMembers([]string{"key_id", "ed25519"}, nil); err != nil {
		return BundleSignature{}, err
	}
	id, err := stringMember(obj, "key_id")
	if err != nil {
		return BundleSignature{}, err
	}
	if err := checkBundleKeyID(id); err != nil {
		return BundleSignature{}, fmt.Errorf("key_id: %w", err)
	}
	text, err := stringMember(obj, "ed25519")
	if err != nil {
		return BundleSignature{}, err
	}
	sig, err := decodeExactly(text, ed25519.SignatureSize)
	if err != nil {
		return BundleSignature{}, fmt.Errorf("ed25519: %w", err)
	}
	return BundleSignature{KeyID: id, Signature: sig}, nil
}

// Encode returns o as the bytes of bundle.json, in canonical form. It fails
// if o is not an outer envelope that ParseOuterEnvelope would read back.
func (o OuterEnvelope) Encode() ([]byte, error) {
	chain := make(Array, 0, len(o.AdminsChain))
	for _, record := range o.AdminsChain {
		chain = append(chain, record.object())
	}
	entries := make(Array, 0, len(o.Signatures))
	for _, sig := range o.Signatures {
		entries = append(entries, Object{
			{Name: "ed25519", Value: String(EncodeBase64(sig.Signature))},
			{Name: "key_id", Value: String(sig.KeyID)},
		})
	}
	file, err := Canonical(Object{
		{Name: "admins_chain", Value: chain},
		{Name: "payload", Value: String(EncodeBase64(o.Payload))},
		{Name: "signatures", Value: entries},
	})
	if err != nil {
		return nil, err
	}
	if _, err := ParseOuterEnvelope(file); err != nil {
		return nil, err
	}
	return file, nil
}

// kindOf names the kind of v in an error message, for any v. It calls kind
// only on the six kinds there are: a nil pointer to one of them is also a
// Value as far as the compiler can tell, and has no kind to give.
func kindOf(v Value) string {
	switch v.(type) {
	case Null, Bool, Int, String, Array, Object:
		return v.kind()
	case nil:
		return "no value"
	}
	return fmt.Sprintf("a %T", v)
}

// stringMember returns the member of obj called name, which must be there and
// must be a string.
func stringMember(obj Object, name string) (string, error) {
	v, _ := obj.Get(name)
	s, ok := v.(String)
	if !ok {
		return "", fmt.Errorf("%s: want a string, and this is %s", name, kindOf(v))
	}
	return string(s), nil
}

// arrayMember returns the member of obj called name, which must be there and
// must be an array.
func arrayMember(obj Object, name string) (Array, error) {
	v, _ := obj.Get(name)
	a, ok := v.(Array)
	if !ok {
		return nil, fmt.Errorf("%s: want an array, and this is %s", name, kindOf(v))
	}
	return a, nil
}

// decodeBase64Max is DecodeBase64 for a value with a size limit, which is on
// the decoded bytes. The limit is checked on the length of the text, before
// anything is decoded.
func decodeBase64Max(s string, limit int) ([]byte, error) {
	if len(s) > base64.StdEncoding.EncodedLen(limit) {
		return nil, fmt.Errorf("the base64 of more than %d bytes, which is the limit", limit)
	}
	b, err := DecodeBase64(s)
	if err != nil {
		return nil, err
	}
	// The text of one or two bytes more than the limit can be as long as the
	// text of the limit.
	if len(b) > limit {
		return nil, fmt.Errorf("%d bytes is over the limit of %d", len(b), limit)
	}
	return b, nil
}

// checkUsername applies the username pattern to the admin of a signature
// entry. C2, Admin signatures: "admin follows the username pattern". C1,
// Names, gives the pattern as "^[a-z][a-z0-9_-]{0,25}$".
//
// It is the pattern and no more. C1 also says of a username that it does not
// end in -admin and that its derived name is free. Those are about the
// accounts a username turns into on a host, and an admin's name is a label.
func checkUsername(s string) error {
	if len(s) < 1 || len(s) > 26 {
		return errors.New("a username has 1 to 26 characters")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z':
		case i > 0 && ('0' <= c && c <= '9' || c == '_' || c == '-'):
		default:
			return errors.New("a username is a small letter, then small letters, digits, underscores and hyphens")
		}
	}
	return nil
}

// checkBundleKeyID applies the rule for a bundle key id. C2, Value rules: it
// "matches ^[a-z][a-z0-9-]{0,31}$".
func checkBundleKeyID(s string) error {
	if len(s) < 1 || len(s) > 32 {
		return errors.New("a bundle key id has 1 to 32 characters")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z':
		case i > 0 && ('0' <= c && c <= '9' || c == '-'):
		default:
			return errors.New("a bundle key id is a small letter, then small letters, digits and hyphens")
		}
	}
	return nil
}

// checkFingerprint applies the rule for a fingerprint as far as its form
// goes. C2, Value rules: it "is SHA256: and the 43 characters of the unpadded
// base64 of the SHA-256 of an SSH key's binary form, as OpenSSH prints it".
func checkFingerprint(s string) error {
	const prefix = "SHA256:"
	if len(s) != len(prefix)+43 || s[:len(prefix)] != prefix {
		return errors.New(`a fingerprint is "SHA256:" and 43 characters`)
	}
	digest := s[len(prefix):]
	b, err := base64.RawStdEncoding.DecodeString(digest)
	if err != nil || len(b) != 32 || base64.RawStdEncoding.EncodeToString(b) != digest {
		return errors.New("a fingerprint ends in the unpadded base64 of 32 bytes")
	}
	return nil
}
