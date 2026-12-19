// Package verifytest has what tests of the host agent need to make bundles
// that pass verification: an organisation with an admins chain and a bundle
// key, doubles for the two verification steps that are built elsewhere, a
// small delegated policy and a small protected one, and tickets signed under
// the head. Its real snapshots and tickets are those of
// internal/signing/signingtest, signed by the organisation's admin.
//
// Every key is made from a fixed seed. The private halves are hashes of
// those seeds, which anyone can compute: they are test keys and protect
// nothing. Only test files import this package.
package verifytest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
)

// OrgID is the org_id of every Org.
const OrgID = "org-7f3k2m9xq4"

// The lifetimes of the first record, which are C2's example: seven days for
// login and one day for privileged.
const (
	TTLLogin      = 604800
	TTLPrivileged = 86400
)

// Org is an organisation as the builder sees it: an admins chain signed by
// one admin, and the bundle key of its head.
type Org struct {
	t       testing.TB
	admin   signingtest.Admin
	records []*signing.AdminsRecord
	chain   []signing.Envelope

	// KeyID and Key are the bundle key of the head.
	KeyID string
	Key   ed25519.PrivateKey
}

// NewOrg returns an organisation whose chain is one record, created at
// createdAt, with one bundle key that expires 90 days later. Its admin, tim,
// signs with one plain ssh-ed25519 key: C2, Encodings, allows the four login
// types unless the record requires security keys, which these records do
// not.
func NewOrg(t testing.TB, createdAt int64) *Org {
	t.Helper()
	o := &Org{t: t, admin: signingtest.NewAdmin(t, "tim", sshsig.KeyTypeEd25519)}
	id := "build-1"
	o.KeyID, o.Key = id, bundleKey(id)
	r := &signing.AdminsRecord{
		OrgID:      OrgID,
		Version:    1,
		Epoch:      1,
		CreatedAt:  createdAt,
		Quorum:     signing.Quorum{Admins: 1, Privileged: 1, Approval: 1},
		TTL:        signing.TTL{Login: TTLLogin, Privileged: TTLPrivileged},
		Admins:     []signing.Admin{o.admin.Entry()},
		BundleKeys: []signing.BundleKey{{ID: id, Key: o.Key.Public().(ed25519.PublicKey), NotAfter: createdAt + signing.MaxBundleKeyLife}},
	}
	o.add(r)
	return o
}

func bundleKey(id string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("verifytest bundle key, not a secret: " + id))
	return ed25519.NewKeyFromSeed(seed[:])
}

// add signs r as the admin, parses it back for its hash, and appends it.
func (o *Org) add(r *signing.AdminsRecord) {
	o.t.Helper()
	payload, err := r.Payload()
	if err != nil {
		o.t.Fatal(err)
	}
	parsed, err := signing.ParseAdminsRecord(payload)
	if err != nil {
		o.t.Fatal(err)
	}
	o.records = append(o.records, parsed)
	o.chain = append(o.chain, signing.Envelope{
		Payload:    payload,
		Signatures: signingtest.SignedBy(o.t, payload, signing.AdminsDomain, o.admin),
	})
}

// Rotate adds a record created at createdAt that replaces the bundle key
// with one named id, which retires the old one. ttl, when not zero, replaces
// the lifetimes; epoch, when not zero, is the new record's epoch.
func (o *Org) Rotate(createdAt int64, id string, ttl signing.TTL, epoch int64) {
	o.t.Helper()
	head := o.Head()
	r := *head
	r.Version++
	r.Prev = head.Hash
	r.CreatedAt = createdAt
	if ttl != (signing.TTL{}) {
		r.TTL = ttl
	}
	if epoch != 0 {
		r.Epoch = epoch
	}
	o.KeyID, o.Key = id, bundleKey(id)
	r.BundleKeys = []signing.BundleKey{{ID: id, Key: o.Key.Public().(ed25519.PublicKey), NotAfter: createdAt + signing.MaxBundleKeyLife}}
	o.add(&r)
}

// Head returns the last record.
func (o *Org) Head() *signing.AdminsRecord { return o.records[len(o.records)-1] }

// First returns the first record, which an anchor names.
func (o *Org) First() *signing.AdminsRecord { return o.records[0] }

// Pin returns the first record as a host that was enrolled with it pins it.
func (o *Org) Pin() signing.Pin {
	r := o.records[0]
	return signing.Pin{OrgID: r.OrgID, Version: r.Version, Hash: r.Hash}
}

// Payload returns the canonical bytes of p with admins_head set to the hash
// of the head and epoch to its epoch.
func (o *Org) Payload(p *outer.Payload) []byte {
	o.t.Helper()
	q := *p
	q.OrgID = OrgID
	q.Epoch = o.Head().Epoch
	q.AdminsHead = o.Head().Hash
	b, err := outer.Build(&q)
	if err != nil {
		o.t.Fatal(err)
	}
	return b
}

// Bundle returns bundle.json for p: Payload, signed with the head's bundle
// key, beside the whole chain.
func (o *Org) Bundle(p *outer.Payload) []byte {
	o.t.Helper()
	return o.Sign(o.Payload(p))
}

// Sign returns bundle.json for payload bytes as they are.
func (o *Org) Sign(payload []byte) []byte {
	o.t.Helper()
	sig, err := signing.SignBundle(o.Key, o.KeyID, payload)
	if err != nil {
		o.t.Fatal(err)
	}
	b, err := signing.OuterEnvelope{
		AdminsChain: slices.Clone(o.chain),
		Payload:     payload,
		Signatures:  []signing.BundleSignature{sig},
	}.Encode()
	if err != nil {
		o.t.Fatal(err)
	}
	return b
}

// HostKey returns the host key of the host called name in the form a
// snapshot writes it: signingtest.HostKey, which AddDelegatedHost lists.
func HostKey(name string) string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(signingtest.HostKey(name))
}

// Privileged returns a placeholder envelope for the privileged member: a
// snapshot payload that only the Snapshots double reads, with no signature.
func Privileged(policySerial int64) signing.Envelope {
	return signing.Envelope{Payload: []byte(`{"domain":"bunkhouse-privileged-policy-v1","policy_serial":` + strconv.FormatInt(policySerial, 10) + `}`)}
}

// Snapshots is a SnapshotVerifier double. It returns Snapshot, or Err when it
// is set, and records each input.
type Snapshots struct {
	Snapshot *verify.Snapshot
	Err      error
	Inputs   []verify.SnapshotInput
}

// VerifySnapshot returns the double's answer.
func (s *Snapshots) VerifySnapshot(in verify.SnapshotInput) (*verify.Snapshot, error) {
	s.Inputs = append(s.Inputs, in)
	if s.Err != nil {
		return nil, s.Err
	}
	return s.Snapshot, nil
}

// Tickets is a TicketVerifier double. It keeps every ticket whose payload
// parses, unsigned or signed under any head, and rejects the bundle if one
// does not parse; it returns Err instead when that is set.
type Tickets struct {
	Err error
}

// VerifyTickets returns the double's answer.
func (t Tickets) VerifyTickets(in verify.TicketInput) (verify.TicketResult, error) {
	if t.Err != nil {
		return verify.TicketResult{}, t.Err
	}
	var r verify.TicketResult
	for i, e := range in.Approvals {
		ticket, err := signing.ParseTicket(e.Payload)
		if err != nil {
			return verify.TicketResult{}, fmt.Errorf("approvals[%d]: %w", i, err)
		}
		r.Kept = append(r.Kept, verify.TicketOf(ticket))
	}
	return r, nil
}

// DelegatedSnapshot returns a snapshot numbered policySerial that lists one
// host, with hostKey and the given delegated tags, and a protected tag named
// "locked" that no host carries.
func DelegatedSnapshot(policySerial int64, hostKey string, tags ...string) *verify.Snapshot {
	s := &verify.Snapshot{
		Hash:         signing.HashOf(Privileged(policySerial).Payload).String(),
		PolicySerial: policySerial,
		SignedAt:     1797499800,
		Hosts:        []verify.Host{{Name: "dev-1", HostKey: hostKey, Tags: slices.Sorted(slices.Values(tags))}},
	}
	for _, t := range tags {
		s.Tags = append(s.Tags, verify.Tag{Name: t, Kind: verify.Delegated})
	}
	s.Tags = append(s.Tags, verify.Tag{Name: "locked", Kind: verify.Protected})
	slices.SortFunc(s.Tags, func(a, b verify.Tag) int { return strings.Compare(a.Name, b.Name) })
	return s
}

// C2Example returns the outer payload of the fixture of internal/bundle/outer,
// which is C2's example under "Outer bundle" filled in. Its privileged member
// and its tickets carry placeholder signatures, which the doubles ignore.
func C2Example(t testing.TB) *outer.Payload {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot find the source of verifytest")
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "bundle", "outer", "testdata", "c2-example.json"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := outer.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// C2ExampleSnapshot returns a snapshot that C2Example agrees with: the tags,
// secrets and admin dotfile of C2's example under "Privileged snapshot", with
// one host, dev-1, that has hostKey and the delegated tag dev.
func C2ExampleSnapshot(hostKey string) *verify.Snapshot {
	return &verify.Snapshot{
		Hash:         signing.HashOf(Privileged(18).Payload).String(),
		PolicySerial: 18,
		SignedAt:     1797499800,
		Hosts: []verify.Host{
			{Name: "dev-1", HostKey: hostKey, Tags: []string{"dev"}},
			{Name: "gpu-3", HostKey: HostKey("gpu-3"), Tags: []string{"gpu"}},
			{Name: "inf-1", HostKey: HostKey("inf-1"), Tags: []string{"inference"}},
		},
		Tags: []verify.Tag{
			{Name: "dev", Kind: verify.Delegated},
			{Name: "gpu", Kind: verify.Protected, StandingAdmins: []string{"tim-admin"}, AllowedLocalGroups: []string{"render"}, Addons: []string{"postgres-roles"}},
			{Name: "inference", Kind: verify.Protected, AdminOnly: true, StandingAdmins: []string{"priya-admin", "tim-admin"}},
		},
		AdminAccounts: []verify.AdminAccount{
			{Name: "tim-admin", UID: 25001, Since: 2, Dotfiles: []verify.AdminDotfile{
				{Path: ".bashrc", Mode: 0o644, Hash: "sha256:a060664abcd3cee5daff532740ea13675e80cc26a7c39b45582881a4b0fd983f"},
			}},
		},
		Secrets: []verify.Secret{
			{Name: "aws-research", Generation: 1, Tags: []string{"gpu"}, Readers: "group", Group: "ml-readers", GID: 40112,
				HomeLink: ".aws/credentials", Restart: "manual"},
			{Name: "hf-token", Generation: 1, Tags: []string{"gpu"}, Readers: "group", Group: "ml-research", GID: 40107,
				EnvVar: "HF_TOKEN", Restart: "manual"},
			{Name: "models-deploy-key", Generation: 1, Tags: []string{"inference"}, Readers: "root",
				Services: []string{"model-server.service"}, Restart: "auto"},
		},
	}
}

// Snap is a real snapshot: parsed, with the payload bytes its hash is of.
type Snap = signingtest.Snap

// FirstSnapshot returns the organisation's first snapshot, under the head.
// C2: "The first snapshot of an organisation ... has policy_serial 1, a null
// prev and five empty lists."
func (o *Org) FirstSnapshot(signedAt int64) Snap {
	o.t.Helper()
	return signingtest.First(o.t, o.Head(), signedAt)
}

// NextSnapshot returns the snapshot after prev, signed under the head an
// hour later in the head's epoch, changed by change when it is not nil.
func (o *Org) NextSnapshot(prev Snap, change func(*signing.Snapshot)) Snap {
	o.t.Helper()
	head := o.Head()
	return signingtest.Next(o.t, prev, head.Hash, func(s *signing.Snapshot) {
		s.Epoch = head.Epoch
		if change != nil {
			change(s)
		}
	})
}

// Privileged returns s as the outer payload's privileged member, signed by
// the organisation's admin.
func (o *Org) Privileged(s Snap) signing.Envelope {
	o.t.Helper()
	return s.Envelope(o.t, o.admin)
}

// AddDelegatedHost lists a host called name with the host key HostKey(name)
// and the delegated tags, adding each tag that s does not have
// (signingtest.AddDelegatedHost).
func AddDelegatedHost(s *signing.Snapshot, name string, tags ...string) {
	signingtest.AddDelegatedHost(s, name, tags...)
}

// DelegatedPayload returns the example of C2 cut down to what a delegated
// host with real snapshots takes: the tag dev only, no secrets, admin
// dotfiles or tickets, with privileged and lineage set.
func (o *Org) DelegatedPayload(t testing.TB, serial int64, privileged Snap, lineage ...Snap) *outer.Payload {
	t.Helper()
	p := C2Example(t)
	p.Serial = serial
	p.Tags = slices.DeleteFunc(p.Tags, func(x outer.Tag) bool { return x.Name != "dev" })
	p.Tags[0].LocalGroups = nil
	p.Secrets, p.AdminDotfiles, p.Approvals = nil, nil, nil
	p.Privileged = o.Privileged(privileged)
	p.Lineage = signingtest.Lineage(p.IssuedAt, lineage...)
	return p
}

// ProtectedSnapshot returns a snapshot numbered policySerial that lists one
// host, inf-1, with hostKey and the given tags, each made protected, and the
// admin accounts given. The protected counterpart of DelegatedSnapshot; like
// it, its hash is of a placeholder payload, for the Snapshots double.
func ProtectedSnapshot(policySerial int64, hostKey string, admins []verify.AdminAccount, tags ...verify.Tag) *verify.Snapshot {
	s := &verify.Snapshot{
		Hash:          signing.HashOf(Privileged(policySerial).Payload).String(),
		PolicySerial:  policySerial,
		SignedAt:      1797499800,
		AdminAccounts: slices.Clone(admins),
	}
	var names []string
	for _, t := range tags {
		t.Kind = verify.Protected
		s.Tags = append(s.Tags, t)
		names = append(names, t.Name)
	}
	slices.Sort(names)
	s.Hosts = []verify.Host{{Name: "inf-1", HostKey: hostKey, Tags: names}}
	slices.SortFunc(s.Tags, func(a, b verify.Tag) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(s.AdminAccounts, func(a, b verify.AdminAccount) int { return strings.Compare(a.Name, b.Name) })
	return s
}

// AdminAccount returns the admin account of the person called owner, whose
// UID is ownerUID, as a host keeps it: named owner-admin, UID ownerUID +
// 15000, since as given, and the one key signingtest.LoginKey gives it.
func AdminAccount(owner string, ownerUID, since int64) verify.AdminAccount {
	name := owner + "-admin"
	return verify.AdminAccount{Name: name, UID: ownerUID + 15000, Since: since, Keys: []string{signingtest.LoginKey(name).String()}}
}

// ProtectedPayload returns the example of C2 cut down to what a protected
// host with real snapshots takes, the counterpart of DelegatedPayload: one
// entry of tags for each tag of privileged, with login on each protected
// tag that is not admin-only and empty sudo and addons on each delegated
// one, no local groups, secrets or admin dotfiles, the tickets given as
// approvals in the order C2 asks (by approval_id), and privileged and
// lineage set.
func (o *Org) ProtectedPayload(t testing.TB, serial int64, login []string, tickets []signing.Envelope, privileged Snap, lineage ...Snap) *outer.Payload {
	t.Helper()
	p := C2Example(t)
	p.Serial = serial
	p.Tags = nil
	for _, st := range privileged.Tags {
		tag := outer.Tag{Name: st.Name}
		switch {
		case st.Kind == signing.Delegated:
			tag.Delegated = &outer.Delegated{}
		case !st.AdminOnly:
			tag.Login = slices.Sorted(slices.Values(login))
		}
		p.Tags = append(p.Tags, tag)
	}
	p.Secrets, p.AdminDotfiles = nil, nil
	p.Approvals = slices.Clone(tickets)
	id := func(e signing.Envelope) string {
		ticket, err := signing.ParseTicket(e.Payload)
		if err != nil {
			t.Fatal(err)
		}
		return ticket.ApprovalID
	}
	slices.SortFunc(p.Approvals, func(a, b signing.Envelope) int { return strings.Compare(id(a), id(b)) })
	p.Privileged = o.Privileged(privileged)
	p.Lineage = signingtest.Lineage(p.IssuedAt, lineage...)
	return p
}

// SignTicket returns the envelope of ticket signed by the organisation's
// admin under the head. The members the ticket leaves zero are filled in as
// bunkhouse approve fills them: org_id, epoch and admins_head from the head,
// an approval_id drawn from a hash of the rest, and a reason. The ticket is
// changed in place, so the caller sees what was signed.
func (o *Org) SignTicket(ticket *signing.Ticket) signing.Envelope {
	o.t.Helper()
	head := o.Head()
	if ticket.OrgID == "" {
		ticket.OrgID = head.OrgID
	}
	if ticket.Epoch == 0 {
		ticket.Epoch = head.Epoch
	}
	if ticket.AdminsHead == (signing.Hash{}) {
		ticket.AdminsHead = head.Hash
	}
	if ticket.Reason == "" {
		ticket.Reason = "verifytest"
	}
	if ticket.ApprovalID == "" {
		ticket.ApprovalID = approvalID(fmt.Sprintf("%s %d %s %x %d %d %d", ticket.Account, ticket.UID, ticket.Target.Tag,
			[]byte(ticket.Target.HostKey), ticket.MinPolicySerial, ticket.IssuedAt, ticket.ExpiresAt))
	}
	return signingtest.SignTicket(o.t, ticket, o.admin)
}

// approvalID returns an approval id drawn from the hash of seed.
func approvalID(seed string) string {
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	sum := sha256.Sum256([]byte("verifytest approval id: " + seed))
	id := []byte("apr-")
	for _, b := range sum[:26] {
		id = append(id, alphabet[b%32])
	}
	return string(id)
}
