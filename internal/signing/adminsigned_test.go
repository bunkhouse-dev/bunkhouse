package signing_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// Each test below is one rule of "Admin signatures" in C2. The object is a
// payload in a made-up domain, judged by the admins of version 2 of the chain
// that passes: priya with one ECDSA key and tim with two Ed25519 keys. Every
// failing case changes one thing in a case that passes.

const testDomain = "bunkhouse-test-v1"

var testPayload = []byte(`{"domain":"bunkhouse-test-v1","n":1}`)

// judgeOf returns the judge made of version 2's admins with a quorum.
func judgeOf(t testing.TB, quorum int) signing.Judge {
	_, records := payloads(t)
	return signing.Judge{Admins: records[1].Admins, Quorum: quorum, Domain: testDomain}
}

// verifyCase runs VerifyAdminSigned and compares the outcome with want and
// the signers with signers.
func verifyCase(t *testing.T, sigs []signing.AdminSignature, j signing.Judge, want error, signers ...string) signing.Tally {
	t.Helper()
	tally, err := signing.VerifyAdminSigned(testPayload, testDomain, sigs, j)
	if !errors.Is(err, want) || (want == nil) != (err == nil) {
		t.Errorf("got %v, want %v", err, want)
	}
	if err != nil {
		checkMessage(t, err)
	}
	if !slices.Equal(tally.Signers, signers) {
		t.Errorf("signers %q, want %q", tally.Signers, signers)
	}
	if tally.Reached() != (err == nil) {
		t.Errorf("Reached() is %v with the error %v", tally.Reached(), err)
	}
	return tally
}

// "An envelope passes when the number of distinct admin names with at least
// one counting signature reaches the quorum."
func TestAdminSignedQuorum(t *testing.T) {
	p, tm := priya(t), tim(t)
	both := signedBy(t, testPayload, testDomain, p, tm)
	verifyCase(t, both, judgeOf(t, 2), nil, "priya", "tim")
	verifyCase(t, both, judgeOf(t, 1), nil, "priya", "tim")
	verifyCase(t, signedBy(t, testPayload, testDomain, tm), judgeOf(t, 1), nil, "tim")
	verifyCase(t, signedBy(t, testPayload, testDomain, tm), judgeOf(t, 2), signing.ErrQuorum, "tim")
	verifyCase(t, nil, judgeOf(t, 1), signing.ErrQuorum)
}

// "Two signatures from one admin's two keys count once."
func TestAdminSignedTwoKeysCountOnce(t *testing.T) {
	tm := tim(t)
	sigs := []signing.AdminSignature{
		tm.Signature(t, tm.Keys[0], testPayload, testDomain),
		tm.Signature(t, tm.Keys[1], testPayload, testDomain),
	}
	sortSignatures(sigs)
	verifyCase(t, sigs, judgeOf(t, 1), nil, "tim")
	verifyCase(t, sigs, judgeOf(t, 2), signing.ErrQuorum, "tim")
}

// "The namespace equals the domain the verifier expects for this kind of
// object. The verifier takes that constant from its own code, and separately
// requires the payload's domain member to equal it."
func TestAdminSignedDomain(t *testing.T) {
	both := signedBy(t, testPayload, testDomain, priya(t), tim(t))
	_, err := signing.VerifyAdminSigned(testPayload, "bunkhouse-other-v1", both, judgeOf(t, 1))
	if !errors.Is(err, signing.ErrDomain) {
		t.Errorf("a payload of another domain: got %v, want %v", err, signing.ErrDomain)
	}
	// Signatures in another namespace do not count.
	other := signedBy(t, testPayload, "bunkhouse-other-v1", priya(t), tim(t))
	tally := verifyCase(t, other, judgeOf(t, 1), signing.ErrQuorum)
	for _, ignored := range tally.Ignored {
		if !errors.Is(ignored.Err, sshsig.ErrNamespace) {
			t.Errorf("entry %d is ignored for %v, want %v", ignored.Index, ignored.Err, sshsig.ErrNamespace)
		}
	}
	// A judge that names no domain, or no quorum, passes nothing.
	for _, j := range []signing.Judge{{Admins: judgeOf(t, 1).Admins, Quorum: 1}, {Admins: judgeOf(t, 1).Admins, Domain: testDomain}} {
		if _, err := signing.VerifyAdminSigned(testPayload, j.Domain, both, j); !errors.Is(err, signing.ErrQuorum) {
			t.Errorf("judge %+v: got %v, want %v", j, err, signing.ErrQuorum)
		}
	}
}

// "The public key inside the blob has fingerprint key, is listed under admin
// in the record that judges the object". And: "An entry whose blob is cut
// short, or was made by a key that the record does not list, is ignored."
func TestAdminSignedIgnoredEntries(t *testing.T) {
	p, tm := priya(t), tim(t)
	stranger := newPerson(t, "sam", sshsig.KeyTypeEd25519SK)
	good := signedBy(t, testPayload, testDomain, tm)[0]
	cases := []struct {
		name  string
		entry signing.AdminSignature
		why   error
	}{
		{"an admin the record does not list", stranger.Signature(t, stranger.Keys[0], testPayload, testDomain), signing.ErrNotListed},
		{"a key the record does not list", func() signing.AdminSignature {
			s := stranger.Signature(t, stranger.Keys[0], testPayload, testDomain)
			s.Admin = "tim"
			return s
		}(), signing.ErrNotListed},
		{"tim's key under priya's name", func() signing.AdminSignature {
			s := good
			s.Admin = "priya"
			return s
		}(), signing.ErrNotListed},
		{"a blob cut short", func() signing.AdminSignature {
			s := good
			s.SSHSig = s.SSHSig[:len(s.SSHSig)-10]
			return s
		}(), sshsig.ErrMalformed},
		{"a signature over other bytes", tm.Signature(t, tm.Keys[0], []byte(`{"domain":"bunkhouse-test-v1","n":2}`), testDomain), sshsig.ErrSignature},
		{"the fingerprint of tim's other key", func() signing.AdminSignature {
			s := good
			s.Key = tm.Keys[1].Public().Fingerprint()
			return s
		}(), sshsig.ErrWrongKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sigs := append(signedBy(t, testPayload, testDomain, p), c.entry)
			sortSignatures(sigs)
			tally := verifyCase(t, sigs, judgeOf(t, 2), signing.ErrQuorum, "priya")
			if len(tally.Ignored) != 1 || !errors.Is(tally.Ignored[0].Err, c.why) || tally.Ignored[0].Admin != c.entry.Admin || tally.Ignored[0].Key != c.entry.Key {
				t.Errorf("ignored %+v, want the entry, for %v", tally.Ignored, c.why)
			}
			// The same entry beside a good one of priya's: the quorum of
			// one is reached all the same.
			verifyCase(t, sigs, judgeOf(t, 1), nil, "priya")
		})
	}
}

// "signatures holds at most 32 of these, sorted by admin and then key, with no
// key repeated. An envelope that breaks any of this is malformed and is
// rejected." And: "admin follows the username pattern, key is a fingerprint,
// and sshsig is at most 4,096 characters of base64."
func TestAdminSignedMalformedList(t *testing.T) {
	p, tm := priya(t), tim(t)
	both := signedBy(t, testPayload, testDomain, p, tm)
	verifyCase(t, both, judgeOf(t, 2), nil, "priya", "tim")
	change := func(f func(s []signing.AdminSignature) []signing.AdminSignature) []signing.AdminSignature {
		return f(slices.Clone(both))
	}
	// 32 entries are within the limit, and 33 are not. These are from
	// admins the record does not list, so none counts.
	many := func(n int) []signing.AdminSignature {
		var sigs []signing.AdminSignature
		for i := range n {
			digest := sha256.Sum256([]byte{byte(i)})
			sigs = append(sigs, signing.AdminSignature{
				Admin:  fmt.Sprintf("u%02d", i),
				Key:    "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:]),
				SSHSig: both[1].SSHSig,
			})
		}
		return sigs
	}
	verifyCase(t, many(32), judgeOf(t, 1), signing.ErrQuorum)
	for _, c := range []struct {
		name string
		sigs []signing.AdminSignature
	}{
		{"33 entries", many(33)},
		{"out of order by admin", []signing.AdminSignature{both[1], both[0]}},
		{"out of order by key", func() []signing.AdminSignature {
			sigs := []signing.AdminSignature{
				tm.Signature(t, tm.Keys[0], testPayload, testDomain),
				tm.Signature(t, tm.Keys[1], testPayload, testDomain),
			}
			sortSignatures(sigs)
			return []signing.AdminSignature{sigs[1], sigs[0]}
		}()},
		{"one key twice under one admin", append(slices.Clone(both), both[1])},
		{"one key under two admins", change(func(s []signing.AdminSignature) []signing.AdminSignature {
			s[0].Key = s[1].Key
			return s
		})},
		{"an admin that does not follow the pattern", change(func(s []signing.AdminSignature) []signing.AdminSignature {
			s[0].Admin = "Priya\n"
			return s
		})},
		{"a key that is not a fingerprint", change(func(s []signing.AdminSignature) []signing.AdminSignature {
			s[0].Key = strings.TrimPrefix(s[0].Key, "SHA256:")
			return s
		})},
		{"an sshsig over 4,096 characters", change(func(s []signing.AdminSignature) []signing.AdminSignature {
			s[0].SSHSig = make([]byte, 3073)
			return s
		})},
	} {
		t.Run(c.name, func(t *testing.T) {
			verifyCase(t, c.sigs, judgeOf(t, 1), signing.ErrSignatureList)
		})
	}
	// An sshsig of exactly 4,096 characters is within the limit; it does
	// not count.
	at := change(func(s []signing.AdminSignature) []signing.AdminSignature {
		s[0].SSHSig = make([]byte, 3072)
		return s
	})
	verifyCase(t, at, judgeOf(t, 1), nil, "tim")
}

// "The public key inside the blob ... is of one of the four allowed types."
// A plain key's signature counts like a security key's.
func TestAdminSignedPlainKeys(t *testing.T) {
	pat := newPerson(t, "pat", sshsig.KeyTypeEd25519, sshsig.KeyTypeECDSA)
	tm := tim(t)
	j := signing.Judge{Admins: []signing.Admin{pat.Entry(), tm.Entry()}, Quorum: 2, Domain: testDomain}
	for _, key := range pat.Keys {
		sigs := []signing.AdminSignature{pat.Signature(t, key, testPayload, testDomain), tm.Signature(t, tm.Keys[0], testPayload, testDomain)}
		sortSignatures(sigs)
		verifyCase(t, sigs, j, nil, "pat", "tim")
	}
}
