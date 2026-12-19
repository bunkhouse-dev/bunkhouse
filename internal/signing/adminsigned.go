package signing

import (
	"errors"
	"fmt"

	"bunkhouse.io/internal/signing/sshsig"
)

// The ways VerifyAdminSigned refuses an object. Test for them with errors.Is.
// A payload whose domain member is not the expected domain gives ErrDomain.
var (
	// ErrSignatureList: the signature entries are malformed. C2, Admin
	// signatures: "signatures holds at most 32 of these, sorted by admin
	// and then key, with no key repeated. An envelope that breaks any of
	// this is malformed and is rejected."
	ErrSignatureList = errors.New("signing: signature entries are malformed")
	// ErrQuorum: fewer distinct admins than the quorum have a signature that
	// counts. C2: "An envelope passes when the number of distinct admin
	// names with at least one counting signature reaches the quorum."
	ErrQuorum = errors.New("signing: too few admins signed to reach the quorum")
)

// Judge is what an admin-signed object is counted against: the admins of the
// record that judges it, the quorum for its kind, and the domain the verifier
// expects for its kind. C2: "An admins record is judged by the record before
// it ... A snapshot and a ticket are judged by the head". Which record and
// which quorum is the caller's to choose.
type Judge struct {
	// Admins are the admins of the judging record.
	Admins []Admin

	// Quorum is how many distinct admins must have a signature that counts.
	// It is at least 1.
	Quorum int

	// Domain is the constant the verifier takes from its own code: the
	// namespace a signature must be in and the value of the payload's
	// domain member.
	Domain string
}

// Tally says which signatures on an object counted.
type Tally struct {
	// Signers are the names of the admins with at least one signature that
	// counts, sorted.
	Signers []string

	// Ignored holds, for each entry that does not count, why not. C2: "A
	// signature that does not count is ignored."
	Ignored []Ignored

	// Quorum is the quorum the object was judged against.
	Quorum int
}

// Reached reports whether the quorum is reached.
func (t Tally) Reached() bool {
	return t.Quorum >= 1 && len(t.Signers) >= t.Quorum
}

// Ignored is a signature entry that does not count, and why.
type Ignored struct {
	Index int    // its place in the signatures
	Admin string // its admin, which follows the username pattern
	Key   string // its key, which is a fingerprint

	// Err is ErrNotListed, or an error from sshsig.Verify.
	Err error
}

// ErrNotListed: the judging record does not list the entry's key under the
// entry's admin. C2: the public key "is listed under admin in the record that
// judges the object".
var ErrNotListed = errors.New("signing: the judging record does not list this key under this admin")

// VerifyAdminSigned checks an admin-signed object under C2, "Admin
// signatures": payload is the bytes that were signed, payloadDomain the
// payload's domain member as the caller parsed it, and signatures the
// entries of its envelope.
//
// It rejects a malformed list of entries (ErrSignatureList) and a payload
// whose domain is not j.Domain (ErrDomain). It then verifies each entry
// against the key the judging record lists under the entry's admin with the
// entry's fingerprint, and counts the distinct admins with a signature that
// counts. An entry that does not count is ignored and goes into the tally
// with its reason. If the count is below the quorum it fails with ErrQuorum,
// and the tally still says what counted.
//
// A Judge with no domain or a quorum below 1 judges nothing, and every
// object fails under it.
func VerifyAdminSigned(payload []byte, payloadDomain string, signatures []AdminSignature, j Judge) (Tally, error) {
	tally := Tally{Quorum: j.Quorum}
	if j.Domain == "" || j.Quorum < 1 {
		return tally, fmt.Errorf("%w: the judge has domain %q and quorum %d", ErrQuorum, j.Domain, j.Quorum)
	}
	if err := checkSignatureList(signatures); err != nil {
		return tally, err
	}
	// "The namespace equals the domain the verifier expects for this kind
	// of object. The verifier takes that constant from its own code, and
	// separately requires the payload's domain member to equal it."
	if payloadDomain != j.Domain {
		return tally, fmt.Errorf("%w: the payload's domain is %s, and %s was expected", ErrDomain, quote(payloadDomain), j.Domain)
	}

	for i, sig := range signatures {
		key := j.key(sig.Admin, sig.Key)
		if key == nil {
			tally.Ignored = append(tally.Ignored, Ignored{i, sig.Admin, sig.Key, ErrNotListed})
			continue
		}
		if err := sshsig.Verify(key, j.Domain, payload, EncodeBase64(sig.SSHSig)); err != nil {
			tally.Ignored = append(tally.Ignored, Ignored{i, sig.Admin, sig.Key, err})
			continue
		}
		// The entries are sorted by admin, so an admin's entries are
		// together and the signers come out sorted. "Two signatures from
		// one admin's two keys count once."
		if n := len(tally.Signers); n == 0 || tally.Signers[n-1] != sig.Admin {
			tally.Signers = append(tally.Signers, sig.Admin)
		}
	}
	if !tally.Reached() {
		return tally, fmt.Errorf("%w: %d of %d", ErrQuorum, len(tally.Signers), j.Quorum)
	}
	return tally, nil
}

// key returns the key listed under the admin called name whose fingerprint is
// fingerprint, or nil.
func (j Judge) key(name, fingerprint string) *sshsig.PublicKey {
	for _, admin := range j.Admins {
		if admin.Name != name {
			continue
		}
		for _, key := range admin.Keys {
			if key.Fingerprint() == fingerprint {
				return key
			}
		}
	}
	return nil
}

// checkSignatureList applies the rules of C2, "Admin signatures", that make a
// list of entries malformed: at most MaxAdminSignatures entries, each with an
// admin that follows the username pattern, a key that is a fingerprint and an
// sshsig of at most MaxSSHSig characters of base64, sorted by admin and then
// key, with no key twice. ParseEnvelope applies the same rules to an envelope
// it reads; this applies them to entries however they were made.
func checkSignatureList(signatures []AdminSignature) error {
	if len(signatures) > MaxAdminSignatures {
		return fmt.Errorf("%w: %d entries is over the limit of %d", ErrSignatureList, len(signatures), MaxAdminSignatures)
	}
	keys := make(map[string]bool, len(signatures))
	for i, sig := range signatures {
		if err := checkUsername(sig.Admin); err != nil {
			return fmt.Errorf("%w: signatures[%d].admin is %s: %v", ErrSignatureList, i, quote(sig.Admin), err)
		}
		if err := checkFingerprint(sig.Key); err != nil {
			return fmt.Errorf("%w: signatures[%d].key is %s: %v", ErrSignatureList, i, quote(sig.Key), err)
		}
		if n := len(EncodeBase64(sig.SSHSig)); n > MaxSSHSig {
			return fmt.Errorf("%w: signatures[%d].sshsig has %d characters, over the limit of %d", ErrSignatureList, i, n, MaxSSHSig)
		}
		if i > 0 {
			before := signatures[i-1]
			if sig.Admin < before.Admin || sig.Admin == before.Admin && sig.Key <= before.Key {
				return fmt.Errorf("%w: signatures[%d] is out of order: the entries are sorted by admin and then key", ErrSignatureList, i)
			}
		}
		if keys[sig.Key] {
			return fmt.Errorf("%w: signatures[%d]: key %s appears twice", ErrSignatureList, i, sig.Key)
		}
		keys[sig.Key] = true
	}
	return nil
}
