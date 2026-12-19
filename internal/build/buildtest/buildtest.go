// Package buildtest makes signed policy directories for the tests of the
// builder: the first-login example with an admins chain and a snapshot signed
// by test keys, and the next accepted states after it, signed the way
// bunkhouse sign would sign them.
//
// Only tests use it. It does not import the software security key of
// internal/signing/sshsig/sshsigtest, which only test files may import: a
// test passes its key in as a Signer.
package buildtest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// Signer is an admin's signing key.
type Signer interface {
	// Public returns the public key.
	Public() *sshsig.PublicKey
	// SignSSH signs msg in namespace as ssh-keygen -Y sign does and returns
	// the base64 of the raw SSHSIG blob.
	SignSSH(t testing.TB, namespace string, msg []byte) string
}

// Now is the tests' clock: 2026-12-17T12:00:00Z, 74 days before the example's
// bundle key expires.
var Now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

// exampleDir is the first-login example, from the module's root.
const exampleDir = "internal/policy/testdata/first-login"

// ExampleDir returns the path of the first-login example, found from the
// test's working directory, which is its package's directory.
func ExampleDir(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, exampleDir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("buildtest: no go.mod above the working directory")
		}
		dir = parent
	}
}

// The example's admin and its key line in admins.yaml.
const (
	exampleAdmin     = "tim"
	exampleAdminKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd laptop"
	exampleBundleKey = "4P/tE8TtaP4AUq8eeLPg6Hcw5+im8Bb1hDqXDHIOYZk="
	exampleBundleID  = "build-2026-12"
)

// Org is a policy directory with its signed history, as admins keep it.
type Org struct {
	t testing.TB

	// Tree is the newest state. Change its unsigned files freely; call Sign
	// after a change to a signed one.
	Tree *memsource.Mem

	// Admin signs every record and snapshot, as tim, the only admin.
	Admin Signer

	// BundleKey is the private half of build-2026-12.
	BundleKey ed25519.PrivateKey

	// Chain holds the envelope of each admins record, and Snapshots the
	// envelope of each snapshot signed so far, oldest first.
	Chain     []signing.Envelope
	Snapshots []signing.Envelope

	// Tickets holds the envelope of each ticket Approve has signed, oldest
	// first. Approve also writes each into the tree.
	Tickets []signing.Envelope

	// Clock is the time each new record and snapshot is signed at, in Unix
	// seconds. It starts at Now less three hours.
	Clock int64
}

// New returns the first-login example with tim's key replaced by admin's
// and the bundle key by one made from seed, signed as version 1 of the chain
// and snapshot 1.
func New(t testing.TB, admin Signer, seed string) *Org {
	t.Helper()
	d, err := dirsource.Open(ExampleDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tree, err := memsource.Copy(d, load.MaxFileSize)
	if err != nil {
		t.Fatal(err)
	}
	o := &Org{t: t, Tree: tree, Admin: admin, Clock: Now.Unix() - 3*3600}
	sum := sha256.Sum256([]byte("bunkhouse test bundle key, not a secret: " + seed))
	o.BundleKey = ed25519.NewKeyFromSeed(sum[:])
	o.Edit("admins.yaml", exampleAdminKey, admin.Public().String()+" laptop")
	o.Edit("admins.yaml", exampleBundleKey, signing.EncodeBase64(o.BundleKey.Public().(ed25519.PublicKey)))
	o.Sign()
	return o
}

// Edit replaces the first old in a file of the tree with new.
func (o *Org) Edit(path, old, new string) {
	o.t.Helper()
	data, ok := o.Tree.Read(path)
	if !ok {
		o.t.Fatalf("buildtest: no file %s", path)
	}
	if !strings.Contains(string(data), old) {
		o.t.Fatalf("buildtest: %s does not hold %q", path, old)
	}
	o.Tree.WriteString(path, strings.Replace(string(data), old, new, 1))
}

// Policy loads the tree, and fails the test on any blocking or unsupported
// finding.
func (o *Org) Policy() *load.Policy {
	o.t.Helper()
	p, findings := load.Load(o.Tree)
	findings = append(findings, check.All(p, Now)...)
	for _, f := range findings {
		if f.Severity != load.FollowUp {
			o.t.Fatalf("buildtest: the tree does not pass: %s", f)
		}
	}
	return p
}

// Head returns the newest admins record.
func (o *Org) Head() *signing.AdminsRecord {
	o.t.Helper()
	r, err := signing.ParseAdminsRecord(o.Chain[len(o.Chain)-1].Payload)
	if err != nil {
		o.t.Fatal(err)
	}
	return r
}

// Snapshot returns the newest snapshot.
func (o *Org) Snapshot() *signing.Snapshot {
	o.t.Helper()
	s, err := signing.ParseSnapshot(o.Snapshots[len(o.Snapshots)-1].Payload)
	if err != nil {
		o.t.Fatal(err)
	}
	return s
}

// Sign does what bunkhouse sign does in authoring mode: a new admins record
// if admins.yaml no longer matches the head, and a new snapshot if the
// derived content differs from the newest one or a record was added. It
// writes both signed files into the tree.
func (o *Org) Sign() {
	o.t.Helper()
	o.Clock += 60
	p := o.Policy()

	var prev signing.Hash
	version := int64(1)
	if len(o.Chain) > 0 {
		head := o.Head()
		same, err := derive.Record(p.Admins)
		if err != nil {
			o.t.Fatal(err)
		}
		if derive.SameRecord(same, head) {
			version = 0
		} else {
			version, prev = head.Version+1, head.Hash
		}
	}
	if version > 0 {
		r, err := derive.Record(p.Admins)
		if err != nil {
			o.t.Fatal(err)
		}
		r.Version, r.Prev, r.CreatedAt = version, prev, o.Clock
		payload := []byte(o.payload(r.Payload))
		o.Chain = append(o.Chain, o.envelope(signing.AdminsDomain, payload))
	}
	head := o.Head()

	var base *signing.Snapshot
	if len(o.Snapshots) > 0 {
		base = o.Snapshot()
		same, err := derive.Snapshot(p, head.Hash, base)
		if err != nil {
			o.t.Fatal(err)
		}
		if derive.SameContent(same, base) {
			o.write()
			return
		}
	}
	s, err := derive.Snapshot(p, head.Hash, base)
	if err != nil {
		o.t.Fatal(err)
	}
	s.SignedAt = o.Clock
	payload := []byte(o.payload(s.Payload))
	o.Snapshots = append(o.Snapshots, o.envelope(signing.SnapshotDomain, payload))
	o.write()
}

// Bump signs the snapshot again with unchanged content: the next number, a
// new prev and signed_at, nothing else. C2: "A bump is authoring with
// unchanged content".
func (o *Org) Bump() {
	o.t.Helper()
	o.Clock += 60
	last := o.Snapshot()
	s, err := derive.Snapshot(o.Policy(), o.Head().Hash, last)
	if err != nil {
		o.t.Fatal(err)
	}
	s.SignedAt = o.Clock
	o.Snapshots = append(o.Snapshots, o.envelope(signing.SnapshotDomain, []byte(o.payload(s.Payload))))
	o.write()
}

// Anchor returns the anchor of the head and the newest snapshot.
func (o *Org) Anchor() signing.Anchor {
	o.t.Helper()
	head, s := o.Head(), o.Snapshot()
	return signing.Anchor{OrgID: head.OrgID, Version: head.Version, RecordHash: head.Hash, PolicySerial: s.PolicySerial, SnapshotHash: s.Hash}
}

// State returns a copy of the newest state.
func (o *Org) State() *memsource.Mem { return o.Tree.Clone() }

// write puts the chain and the newest snapshot into the tree.
func (o *Org) write() {
	o.t.Helper()
	chain, err := signed.WriteChain(o.Chain)
	if err != nil {
		o.t.Fatal(err)
	}
	snapshot, err := signed.WriteSnapshot(o.Snapshots[len(o.Snapshots)-1])
	if err != nil {
		o.t.Fatal(err)
	}
	o.Tree.Write(signed.ChainFile, chain)
	o.Tree.Write(signed.SnapshotFile, snapshot)
}

// payload returns what write returns, as a string, and fails the test on an
// error.
func (o *Org) payload(write func() ([]byte, error)) string {
	o.t.Helper()
	b, err := write()
	if err != nil {
		o.t.Fatal(err)
	}
	return string(b)
}

// envelope signs payload in domain with the admin's key.
func (o *Org) envelope(domain string, payload []byte) signing.Envelope {
	o.t.Helper()
	sig, err := signing.DecodeBase64(o.Admin.SignSSH(o.t, domain, payload))
	if err != nil {
		o.t.Fatal(err)
	}
	return signing.Envelope{Payload: payload, Signatures: []signing.AdminSignature{{
		Admin:  exampleAdmin,
		Key:    o.Admin.Public().Fingerprint(),
		SSHSig: sig,
	}}}
}

// AddAdminKeys adds keyLine, a key line as C1 writes one, to
// people/admin-keys/<user>.pub, which it makes when there is none: the file
// that registers the admin account <user>-admin. user must be a person of
// people/people.yaml. Call Sign afterwards, as the file is signed.
func (o *Org) AddAdminKeys(user, keyLine string) {
	o.t.Helper()
	path := "people/admin-keys/" + user + ".pub"
	data, _ := o.Tree.Read(path)
	o.Tree.WriteString(path, string(data)+keyLine+"\n")
}

// Approve does what bunkhouse approve does: it signs a ticket for the admin
// account called account and writes it to approvals/<id>.json, and returns
// the id. target is "tag:<name>" for a tag, or the name of a host of the
// newest snapshot, whose host_key the ticket names. The ticket is issued at
// start and expires length later. C2: "bunkhouse approve sets admins_head
// to the hash of the head and min_policy_serial to the current
// policy_serial"; the UID is the account's in the newest snapshot.
//
// The id is drawn from a hash of the ticket's place in Tickets and its
// values, so a test makes the same bytes on every run.
func (o *Org) Approve(account, target string, start time.Time, length time.Duration, reason string) string {
	o.t.Helper()
	head, s := o.Head(), o.Snapshot()
	i := slices.IndexFunc(s.AdminAccounts, func(a signing.AdminAccount) bool { return a.Name == account })
	if i < 0 {
		o.t.Fatalf("buildtest: approve: the snapshot has no admin account %s", account)
	}
	ticket := &signing.Ticket{
		OrgID:           head.OrgID,
		Epoch:           head.Epoch,
		AdminsHead:      head.Hash,
		Account:         account,
		UID:             s.AdminAccounts[i].UID,
		MinPolicySerial: s.PolicySerial,
		IssuedAt:        start.Unix(),
		ExpiresAt:       start.Add(length).Unix(),
		Reason:          reason,
	}
	if tag, ok := strings.CutPrefix(target, "tag:"); ok {
		ticket.Target.Tag = tag
	} else {
		j := slices.IndexFunc(s.Hosts, func(h signing.SnapshotHost) bool { return h.Name == target })
		if j < 0 {
			o.t.Fatalf("buildtest: approve: the snapshot has no host %s", target)
		}
		ticket.Target.HostKey = s.Hosts[j].HostKey
	}
	ticket.ApprovalID = approvalID(fmt.Sprintf("%d %s %s %d %d %s", len(o.Tickets), account, target, ticket.IssuedAt, ticket.ExpiresAt, reason))
	e := o.envelope(signing.TicketDomain, []byte(o.payload(ticket.Payload)))
	file, err := signed.WriteTicket(e)
	if err != nil {
		o.t.Fatal(err)
	}
	o.Tree.Write(signed.TicketDir+ticket.ApprovalID+".json", file)
	o.Tickets = append(o.Tickets, e)
	return ticket.ApprovalID
}

// approvalID returns an approval id drawn from the hash of seed: apr- and 26
// characters of Crockford's base32 in small letters, as C2 gives it.
func approvalID(seed string) string {
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	sum := sha256.Sum256([]byte("bunkhouse test approval id: " + seed))
	id := []byte("apr-")
	for _, b := range sum[:26] {
		id = append(id, alphabet[b%32])
	}
	return string(id)
}

// Revoke writes id as a line of approvals/revoked, keeping the lines
// sorted, as bunkhouse approve --revoke does. Call Sign afterwards, as the
// file is signed.
func (o *Org) Revoke(id string) {
	o.t.Helper()
	const path = signed.TicketDir + "revoked"
	data, _ := o.Tree.Read(path)
	lines := strings.Fields(string(data))
	if !slices.Contains(lines, id) {
		lines = append(lines, id)
	}
	slices.Sort(lines)
	o.Tree.WriteString(path, strings.Join(lines, "\n")+"\n")
}

// BundleKeyID is the id of the bundle key New makes.
const BundleKeyID = exampleBundleID
