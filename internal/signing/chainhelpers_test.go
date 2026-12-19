package signing_test

import (
	"testing"

	"bunkhouse.io/internal/signing"
)

// The chain that passes, signed, and ways to change one thing in it.
//
//   - Version 1 is signed by tim, its own only admin.
//   - Version 2 is judged by version 1, whose quorum.admins is 1: tim signs.
//   - Version 3 is judged by version 2, whose quorum.admins is 2: priya and
//     tim sign.
//
// Versions 4 and 5 go on from there for the tests that need them. Version 4
// leaves build-2026-12 out and lists build-2027-03 in its place; version 5
// changes nothing. Both are signed by priya and tim.

const (
	created4 = created3 + 86400   // 2026-12-18T09:30:00Z
	created5 = created3 + 2*86400 // 2026-12-19T09:30:00Z
	expiry03 = 1805068800         // 2027-03-15T00:00:00Z, of build-2027-03
)

// fourth returns version 4 of the chain, which follows prev.
func fourth(prev *signing.AdminsRecord) *signing.AdminsRecord {
	r := after(prev, created4)
	r.BundleKeys = []signing.BundleKey{bundleKey("build-2027-03", expiry03)}
	return r
}

// fifth returns version 5 of the chain, which follows prev.
func fifth(prev *signing.AdminsRecord) *signing.AdminsRecord {
	return after(prev, created5)
}

// chainSpec says how to build a chain: how many versions, a change to make
// to a version before it is signed, and who signs each version.
type chainSpec struct {
	versions int // 3 when zero

	// edit changes the record of a version before it is signed. The
	// versions after it follow the changed record.
	edit func(version int, r *signing.AdminsRecord)

	// signers returns who signs a version, given who would sign it in the
	// chain that passes.
	signers func(version int, usual []person) []person
}

// built is a chain as the tests use it: its envelopes, and its records as
// they parse.
type built struct {
	envelopes []signing.Envelope
	records   []*signing.AdminsRecord
}

// build makes the chain that spec describes.
func build(t testing.TB, spec chainSpec) built {
	t.Helper()
	versions := spec.versions
	if versions == 0 {
		versions = 3
	}
	p, tm := priya(t), tim(t)
	var b built
	var prev *signing.AdminsRecord
	for v := 1; v <= versions; v++ {
		var r *signing.AdminsRecord
		usual := []person{p, tm}
		switch v {
		case 1:
			r, usual = first(t), []person{tm}
		case 2:
			r, usual = second(t, prev), []person{tm}
		case 3:
			r = third(t, prev)
		case 4:
			r = fourth(prev)
		case 5:
			r = fifth(prev)
		default:
			t.Fatalf("no version %d", v)
		}
		if spec.edit != nil {
			spec.edit(v, r)
		}
		payload, err := r.Payload()
		if err != nil {
			t.Fatalf("version %d: %v", v, err)
		}
		parsed, err := signing.ParseAdminsRecord(payload)
		if err != nil {
			t.Fatalf("version %d: %v", v, err)
		}
		signers := usual
		if spec.signers != nil {
			signers = spec.signers(v, usual)
		}
		b.envelopes = append(b.envelopes, signing.Envelope{
			Payload:    payload,
			Signatures: signedBy(t, payload, signing.AdminsDomain, signers...),
		})
		b.records = append(b.records, parsed)
		prev = parsed
	}
	return b
}

// pinOf returns the pin of a record.
func pinOf(r *signing.AdminsRecord) signing.Pin {
	return signing.Pin{OrgID: r.OrgID, Version: r.Version, Hash: r.Hash}
}
