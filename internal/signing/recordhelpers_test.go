package signing_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
)

// What the tests of the admins record, of admin-signed objects, of the chain
// and of the anchor share: people with software security keys, bundle keys,
// the three records of a chain that passes, and ways to change one thing in
// a payload.
//
// Every key here is made from a fixed seed, so that the chain is the same
// bytes on every run and can be kept as a test vector in testdata. The
// private halves are hashes of those seeds, which anyone can compute. They
// are test keys and protect nothing.

// The times of the three records. The third is the created_at of the example
// under "Admins chain" in C2, and the last not_after is that example's too.
const (
	created1 = 1789030800 // 2026-09-10T09:00:00Z
	created2 = 1796119200 // 2026-12-01T10:00:00Z
	created3 = 1797499800 // 2026-12-17T09:30:00Z

	expiry09 = 1796774400 // 2026-12-09T00:00:00Z, of build-2026-09
	expiry12 = 1803859200 // 2027-03-01T00:00:00Z, of build-2026-12

	orgID = "org-7f3k2m9xq4"
)

// A person is an admin of the tests: a name and software security keys.
type person = signingtest.Admin

// newPerson makes a person with one key of each type given. The keys depend
// only on the name and the types.
func newPerson(t testing.TB, name string, keyTypes ...string) person {
	t.Helper()
	return signingtest.NewAdmin(t, name, keyTypes...)
}

// The people of the examples in C2: priya with one ECDSA key and tim with two
// Ed25519 keys.
func priya(t testing.TB) person { return newPerson(t, "priya", sshsig.KeyTypeECDSASK) }
func tim(t testing.TB) person {
	return newPerson(t, "tim", sshsig.KeyTypeEd25519SK, sshsig.KeyTypeEd25519SK)
}

// bundleKey returns the bundle key that seed names, under id.
func bundleKeyFrom(seed, id string, notAfter int64) signing.BundleKey {
	secret := sha256.Sum256([]byte("bunkhouse test bundle key, not a secret: " + seed))
	public := ed25519.NewKeyFromSeed(secret[:]).Public().(ed25519.PublicKey)
	return signing.BundleKey{ID: id, Key: public, NotAfter: notAfter}
}

// bundleKey returns the bundle key that its id names.
func bundleKey(id string, notAfter int64) signing.BundleKey {
	return bundleKeyFrom(id, id, notAfter)
}

// first, second and third return the three records of the chain that passes,
// before they are signed. A test changes one thing in one of them.
//
//   - Version 1: tim alone, every quorum 1, the bundle key build-2026-09.
//   - Version 2: priya joins and quorum.admins becomes 2. build-2026-12 is
//     listed beside build-2026-09: the rotation begins.
//   - Version 3: build-2026-09 is left out, which retires it. This is the
//     record of the example under "Admins chain" in C2.
func first(t testing.TB) *signing.AdminsRecord {
	return &signing.AdminsRecord{
		OrgID:      orgID,
		Version:    1,
		Epoch:      1,
		CreatedAt:  created1,
		Quorum:     signing.Quorum{Admins: 1, Privileged: 1, Approval: 1},
		TTL:        signing.TTL{Login: 604800, Privileged: 86400},
		Admins:     []signing.Admin{tim(t).Entry()},
		BundleKeys: []signing.BundleKey{bundleKey("build-2026-09", expiry09)},
	}
}

func second(t testing.TB, prev *signing.AdminsRecord) *signing.AdminsRecord {
	r := after(prev, created2)
	r.Quorum.Admins = 2
	r.Admins = []signing.Admin{priya(t).Entry(), tim(t).Entry()}
	r.BundleKeys = []signing.BundleKey{bundleKey("build-2026-09", expiry09), bundleKey("build-2026-12", expiry12)}
	return r
}

func third(t testing.TB, prev *signing.AdminsRecord) *signing.AdminsRecord {
	r := after(prev, created3)
	r.BundleKeys = []signing.BundleKey{bundleKey("build-2026-12", expiry12)}
	return r
}

// after returns a record that follows prev and changes nothing: the next
// version, prev's hash, and everything else as prev has it. prev must have
// been parsed, so that it has its hash.
func after(prev *signing.AdminsRecord, createdAt int64) *signing.AdminsRecord {
	r := *prev
	r.Hash = signing.Hash{}
	r.Version = prev.Version + 1
	r.Prev = prev.Hash
	r.CreatedAt = createdAt
	r.Admins = slices.Clone(prev.Admins)
	r.BundleKeys = slices.Clone(prev.BundleKeys)
	return &r
}

// tree returns the object a payload decodes to.
func tree(t testing.TB, payload []byte) signing.Object {
	t.Helper()
	obj, err := signing.Decode(payload, signing.Rules{MaxBytes: signing.MaxAdminsRecord})
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

// bytesOf returns the canonical bytes of a tree.
func bytesOf(t testing.TB, v signing.Value) []byte {
	t.Helper()
	b, err := signing.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// set returns v with the value at path replaced by to. A step of the path is
// a member name or an index. A last step that names no member adds one, and a
// last index one past the end appends. v itself is not changed.
func set(v signing.Value, to signing.Value, path ...any) signing.Value {
	if len(path) == 0 {
		return to
	}
	switch step := path[0].(type) {
	case string:
		obj := slices.Clone(v.(signing.Object))
		for i := range obj {
			if obj[i].Name == step {
				obj[i].Value = set(obj[i].Value, to, path[1:]...)
				return obj
			}
		}
		if len(path) > 1 {
			panic("no member " + step)
		}
		return append(obj, signing.Member{Name: step, Value: to})
	case int:
		arr := slices.Clone(v.(signing.Array))
		if step == len(arr) && len(path) == 1 {
			return append(arr, to)
		}
		arr[step] = set(arr[step], to, path[1:]...)
		return arr
	}
	panic("a step is a member name or an index")
}

// get returns the value at path.
func get(v signing.Value, path ...any) signing.Value {
	for _, step := range path {
		switch step := step.(type) {
		case string:
			inner, ok := v.(signing.Object).Get(step)
			if !ok {
				panic("no member " + step)
			}
			v = inner
		case int:
			v = v.(signing.Array)[step]
		}
	}
	return v
}

// drop returns v without the member or the element at path.
func drop(v signing.Value, path ...any) signing.Value {
	last := path[len(path)-1]
	parent := get(v, path[:len(path)-1]...)
	switch step := last.(type) {
	case string:
		obj := parent.(signing.Object)
		kept := make(signing.Object, 0, len(obj))
		for _, m := range obj {
			if m.Name != step {
				kept = append(kept, m)
			}
		}
		if len(kept) == len(obj) {
			panic("no member " + step)
		}
		parent = kept
	case int:
		parent = slices.Delete(slices.Clone(parent.(signing.Array)), step, step+1)
	}
	return set(v, parent, path[:len(path)-1]...)
}

// describe writes a record out for comparing two of them: every field, with
// the keys as the strings a payload holds.
func describe(r *signing.AdminsRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "hash %s\norg_id %s\nversion %d\nprev %s\nepoch %d\ncreated_at %d\nquorum %+v\nttl %+v\nrequire_security_keys %v\n",
		r.Hash, r.OrgID, r.Version, r.Prev, r.Epoch, r.CreatedAt, r.Quorum, r.TTL, r.RequireSecurityKeys)
	for _, admin := range r.Admins {
		fmt.Fprintf(&b, "admin %s\n", admin.Name)
		for _, key := range admin.Keys {
			fmt.Fprintf(&b, "  key %s\n", key)
		}
	}
	for _, key := range r.BundleKeys {
		fmt.Fprintf(&b, "bundle key %s %s %d\n", key.ID, base64.StdEncoding.EncodeToString(key.Key), key.NotAfter)
	}
	return b.String()
}

// signedBy returns the signature entries of each person over payload in
// domain, one with the first key of each, sorted as an envelope has them.
func signedBy(t testing.TB, payload []byte, domain string, people ...person) []signing.AdminSignature {
	t.Helper()
	return signingtest.SignedBy(t, payload, domain, people...)
}

// sortSignatures sorts entries by admin and then key, as C2 has them.
func sortSignatures(sigs []signing.AdminSignature) { signingtest.SortSignatures(sigs) }
