// Package signingtest makes privileged snapshots and approval tickets for
// tests and signs them as admins do: admins whose keys are software keys made
// from seeds, snapshots built one on another, their envelopes, their entries
// of lineage, the hosts, protected tags and admin accounts to list in them,
// and tickets.
//
// The tests of internal/signing and the test-support packages of the layers
// above share it, so that a snapshot means the same bytes in all of them.
//
// Only test files and other test-support packages import this package; a test
// in it fails if anything else does. Every key is made from a fixed seed, and
// the private halves are hashes of those seeds, which anyone can compute: they
// are test keys and protect nothing.
package signingtest

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// An Admin is an admin of the tests: a name and software keys.
type Admin struct {
	Name string

	// Keys are in the order a record lists them: sorted by the public key's
	// text.
	Keys []*sshsigtest.SoftKey
}

// NewAdmin makes an admin with one key of each type given, for the FIDO
// application "ssh:". The keys depend only on the name and the types, so
// the same admin is the same bytes on every run.
func NewAdmin(t testing.TB, name string, keyTypes ...string) Admin {
	t.Helper()
	a := Admin{Name: name}
	for i, keyType := range keyTypes {
		a.Keys = append(a.Keys, sshsigtest.NewSoftKeyFromSeed(t, keyType, "ssh:", fmt.Sprintf("%s/%d", name, i)))
	}
	slices.SortFunc(a.Keys, func(x, y *sshsigtest.SoftKey) int {
		return strings.Compare(x.Public().String(), y.Public().String())
	})
	return a
}

// Entry returns the admin as an entry of a record's admins.
func (a Admin) Entry() signing.Admin {
	e := signing.Admin{Name: a.Name}
	for _, key := range a.Keys {
		e.Keys = append(e.Keys, key.Public())
	}
	return e
}

// Signature returns the signature entry of key, which is a key of a, over
// payload in domain, signed as ssh-keygen signs with a touch.
func (a Admin) Signature(t testing.TB, key *sshsigtest.SoftKey, payload []byte, domain string) signing.AdminSignature {
	t.Helper()
	blob, err := base64.StdEncoding.DecodeString(key.Sign(t, payload, sshsigtest.Good(domain)))
	if err != nil {
		t.Fatal(err)
	}
	return signing.AdminSignature{Admin: a.Name, Key: key.Public().Fingerprint(), SSHSig: blob}
}

// SignedBy returns the signature entries of each admin over payload in
// domain, one with the first key of each, sorted as an envelope has them.
func SignedBy(t testing.TB, payload []byte, domain string, admins ...Admin) []signing.AdminSignature {
	t.Helper()
	var sigs []signing.AdminSignature
	for _, a := range admins {
		sigs = append(sigs, a.Signature(t, a.Keys[0], payload, domain))
	}
	SortSignatures(sigs)
	return sigs
}

// SortSignatures sorts entries by admin and then key, as C2 has them.
func SortSignatures(sigs []signing.AdminSignature) {
	slices.SortFunc(sigs, func(a, b signing.AdminSignature) int {
		if c := strings.Compare(a.Admin, b.Admin); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
}

// Snap is a snapshot as tests use it: parsed, with the payload bytes its hash
// is of.
type Snap struct {
	*signing.Snapshot
	Payload []byte
}

// Finish writes s as its payload and parses it back.
func Finish(t testing.TB, s *signing.Snapshot) Snap {
	t.Helper()
	payload, err := s.Payload()
	if err != nil {
		t.Fatalf("snapshot %d: %v", s.PolicySerial, err)
	}
	parsed, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatalf("snapshot %d: %v", s.PolicySerial, err)
	}
	return Snap{parsed, payload}
}

// First returns the first snapshot of head's organisation, signed at
// signedAt under head: head's org_id and epoch, and its hash as admins_head.
// C2: "The first snapshot of an organisation, written by bunkhouse init, has
// policy_serial 1, a null prev and five empty lists."
func First(t testing.TB, head *signing.AdminsRecord, signedAt int64) Snap {
	t.Helper()
	return Finish(t, &signing.Snapshot{
		OrgID:        head.OrgID,
		Epoch:        head.Epoch,
		AdminsHead:   head.Hash,
		PolicySerial: 1,
		SignedAt:     signedAt,
	})
}

// Next returns the snapshot that replaces prev and changes nothing else: the
// next number, prev's hash as prev, signed an hour later under the head whose
// hash is head. The epoch stays prev's. change, when it is not nil, changes it
// further before it is written.
func Next(t testing.TB, prev Snap, head signing.Hash, change func(*signing.Snapshot)) Snap {
	t.Helper()
	n := *prev.Snapshot
	n.Hash = signing.Hash{}
	n.PolicySerial = prev.PolicySerial + 1
	n.Prev = prev.Hash
	n.SignedAt = prev.SignedAt + 3600
	n.AdminsHead = head
	if change != nil {
		change(&n)
	}
	return Finish(t, &n)
}

// Entry returns s as an entry of lineage, with last_carried at.
func (s Snap) Entry(at int64) signing.LineageEntry {
	return signing.LineageEntry{Snapshot: s.Payload, LastCarried: at}
}

// Lineage returns snaps as the entries of lineage, in the order given, each
// with last_carried at.
func Lineage(at int64, snaps ...Snap) []signing.LineageEntry {
	var out []signing.LineageEntry
	for _, s := range snaps {
		out = append(out, s.Entry(at))
	}
	return out
}

// Envelope returns s as a privileged envelope signed by admins, each with its
// first key.
func (s Snap) Envelope(t testing.TB, admins ...Admin) signing.Envelope {
	t.Helper()
	return signing.Envelope{Payload: s.Payload, Signatures: SignedBy(t, s.Payload, signing.SnapshotDomain, admins...)}
}

// HostKey returns the host key of the host called name.
func HostKey(name string) ed25519.PublicKey {
	secret := sha256.Sum256([]byte("bunkhouse test host key, not a secret: " + name))
	return ed25519.NewKeyFromSeed(secret[:]).Public().(ed25519.PublicKey)
}

// AgeRecipient returns the age recipient of the host called name: the
// Bech32 encoding, under the prefix age, of an X25519 public key.
func AgeRecipient(name string) string {
	secret := sha256.Sum256([]byte("bunkhouse test age identity, not a secret: " + name))
	key, err := ecdh.X25519().NewPrivateKey(secret[:])
	if err != nil {
		// 32 bytes are always an X25519 private key.
		panic(err)
	}
	return bech32("age", key.PublicKey().Bytes())
}

// AddDelegatedHost lists a host called name with HostKey(name),
// AgeRecipient(name), the delegated tags given and enrolled_at the
// snapshot's signed_at, and adds each tag that s does not have as a
// delegated tag. Hosts and tags stay sorted by name.
func AddDelegatedHost(s *signing.Snapshot, name string, tags ...string) {
	for _, t := range tags {
		if !slices.ContainsFunc(s.Tags, func(x signing.SnapshotTag) bool { return x.Name == t }) {
			s.Tags = append(s.Tags, signing.SnapshotTag{Name: t, Kind: signing.Delegated})
		}
	}
	slices.SortFunc(s.Tags, func(a, b signing.SnapshotTag) int { return strings.Compare(a.Name, b.Name) })
	s.Hosts = append(s.Hosts, signing.SnapshotHost{
		Name:         name,
		HostKey:      HostKey(name),
		AgeRecipient: AgeRecipient(name),
		Tags:         slices.Sorted(slices.Values(tags)),
		EnrolledAt:   s.SignedAt,
	})
	slices.SortFunc(s.Hosts, func(a, b signing.SnapshotHost) int { return strings.Compare(a.Name, b.Name) })
}

// AddProtectedHost lists a host called name as AddDelegatedHost does, with
// the protected tags given, and adds each tag that s does not have as a
// protected tag that is not admin-only and lists nothing (AddProtectedTag
// changes it).
func AddProtectedHost(s *signing.Snapshot, name string, tags ...string) {
	for _, t := range tags {
		if !slices.ContainsFunc(s.Tags, func(x signing.SnapshotTag) bool { return x.Name == t }) {
			AddProtectedTag(s, t, false, nil, nil)
		}
	}
	AddDelegatedHost(s, name, tags...)
}

// AddProtectedTag sets the protected tag called name: added when s does not
// have it, and replaced when it does. standing and allowed are sorted; each
// standing admin must be an account of s when the snapshot is written.
func AddProtectedTag(s *signing.Snapshot, name string, adminOnly bool, standing []string, allowed []string) {
	tag := signing.SnapshotTag{
		Name:               name,
		Kind:               signing.Protected,
		AdminOnly:          adminOnly,
		StandingAdmins:     sortedOrNil(standing),
		AllowedLocalGroups: sortedOrNil(allowed),
	}
	s.Tags = slices.DeleteFunc(s.Tags, func(x signing.SnapshotTag) bool { return x.Name == name })
	s.Tags = append(s.Tags, tag)
	slices.SortFunc(s.Tags, func(a, b signing.SnapshotTag) int { return strings.Compare(a.Name, b.Name) })
}

// AddAdminAccount adds the admin account of the person called owner, whose
// UID is ownerUID: named owner-admin, with UID ownerUID + 15000 (C2,
// Identity), since as given, no dotfiles, and the keys given, or
// LoginKey(owner-admin) when none is given. An account of that name that s
// has is replaced. Accounts and keys stay sorted.
func AddAdminAccount(s *signing.Snapshot, owner string, ownerUID int64, since int64, keys ...*sshsig.PublicKey) {
	name := owner + "-admin"
	if len(keys) == 0 {
		keys = []*sshsig.PublicKey{LoginKey(name)}
	}
	keys = slices.Clone(keys)
	slices.SortFunc(keys, func(a, b *sshsig.PublicKey) int { return strings.Compare(a.String(), b.String()) })
	s.AdminAccounts = slices.DeleteFunc(s.AdminAccounts, func(a signing.AdminAccount) bool { return a.Name == name })
	s.AdminAccounts = append(s.AdminAccounts, signing.AdminAccount{Name: name, UID: ownerUID + 15000, Since: since, Keys: keys})
	slices.SortFunc(s.AdminAccounts, func(a, b signing.AdminAccount) int { return strings.Compare(a.Name, b.Name) })
}

// LoginKey returns an ssh-ed25519 login key made from a seed that name
// gives, for an account that needs a key and no private half.
func LoginKey(name string) *sshsig.PublicKey {
	secret := sha256.Sum256([]byte("bunkhouse test login key, not a secret: " + name))
	point := ed25519.NewKeyFromSeed(secret[:]).Public().(ed25519.PublicKey)
	var wire []byte
	for _, field := range [][]byte{[]byte(sshsig.KeyTypeEd25519), point} {
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(field)))
		wire = append(wire, field...)
	}
	key, err := sshsig.ParsePublicKey(sshsig.KeyTypeEd25519 + " " + base64.StdEncoding.EncodeToString(wire))
	if err != nil {
		// The wire form of an Ed25519 key always parses.
		panic(err)
	}
	return key
}

// SignTicket returns the envelope of ticket signed by admins, each with its
// first key, in the domain of tickets.
func SignTicket(t testing.TB, ticket *signing.Ticket, admins ...Admin) signing.Envelope {
	t.Helper()
	payload, err := ticket.Payload()
	if err != nil {
		t.Fatalf("ticket %s: %v", ticket.ApprovalID, err)
	}
	return signing.Envelope{Payload: payload, Signatures: SignedBy(t, payload, signing.TicketDomain, admins...)}
}

func sortedOrNil(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	return slices.Sorted(slices.Values(list))
}

// bech32 encodes data under the human-readable prefix hrp, as BIP 173 does.
func bech32(hrp string, data []byte) string {
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	// The data, regrouped from 8 bits to 5.
	var values []byte
	acc, bits := 0, 0
	for _, b := range data {
		acc = acc<<8 | int(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			values = append(values, byte(acc>>bits&31))
		}
	}
	if bits > 0 {
		values = append(values, byte(acc<<(5-bits)&31))
	}
	polymod := func(values []byte) int {
		generator := [5]int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
		chk := 1
		for _, v := range values {
			top := chk >> 25
			chk = (chk&0x1ffffff)<<5 ^ int(v)
			for i := range 5 {
				if top>>i&1 == 1 {
					chk ^= generator[i]
				}
			}
		}
		return chk
	}
	var expanded []byte
	for i := 0; i < len(hrp); i++ {
		expanded = append(expanded, hrp[i]>>5)
	}
	expanded = append(expanded, 0)
	for i := 0; i < len(hrp); i++ {
		expanded = append(expanded, hrp[i]&31)
	}
	mod := polymod(append(append(expanded, values...), 0, 0, 0, 0, 0, 0)) ^ 1
	for i := range 6 {
		values = append(values, byte(mod>>(5*(5-i))&31))
	}
	var b strings.Builder
	b.WriteString(hrp + "1")
	for _, v := range values {
		b.WriteByte(charset[v])
	}
	return b.String()
}
