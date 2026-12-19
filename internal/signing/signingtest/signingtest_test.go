package signingtest_test

import (
	"bytes"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

const importPath = "bunkhouse.io/internal/signing/signingtest"

// head returns a record of one admin, signed by nobody: what a snapshot
// names and is judged under.
func head(t *testing.T, admin signingtest.Admin) *signing.AdminsRecord {
	t.Helper()
	r := &signing.AdminsRecord{
		OrgID:     "org-7f3k2m9xq4",
		Version:   1,
		Epoch:     1,
		CreatedAt: 1797499800,
		Quorum:    signing.Quorum{Admins: 1, Privileged: 1, Approval: 1},
		TTL:       signing.TTL{Login: 604800, Privileged: 86400},
		Admins:    []signing.Admin{admin.Entry()},
		BundleKeys: []signing.BundleKey{{
			ID:       "build-1",
			Key:      signingtest.HostKey("bundle key"),
			NotAfter: 1797499800 + signing.MaxBundleKeyLife,
		}},
	}
	payload, err := r.Payload()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := signing.ParseAdminsRecord(payload)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// A line made with First, Next and AddDelegatedHost and signed with Envelope
// passes step 8 with Lineage, and is the same bytes on every run.
func TestLinePassesStep8(t *testing.T) {
	ana := signingtest.NewAdmin(t, "ana", sshsig.KeyTypeEd25519SK, sshsig.KeyTypeEd25519)
	if len(ana.Keys) != 2 || strings.Compare(ana.Keys[0].Public().String(), ana.Keys[1].Public().String()) >= 0 {
		t.Fatal("the keys are not sorted")
	}
	h := head(t, ana)
	s1 := signingtest.First(t, h, h.CreatedAt)
	s2 := signingtest.Next(t, s1, h.Hash, func(s *signing.Snapshot) { signingtest.AddDelegatedHost(s, "dev-2", "dev") })
	s3 := signingtest.Next(t, s2, h.Hash, func(s *signing.Snapshot) { signingtest.AddDelegatedHost(s, "dev-1", "dev", "build") })
	if s1.PolicySerial != 1 || s1.Prev != (signing.Hash{}) || s3.PolicySerial != 3 || s3.Prev != s2.Hash || s3.SignedAt != s1.SignedAt+7200 {
		t.Fatalf("the line is %d, %d", s1.PolicySerial, s3.PolicySerial)
	}
	if len(s3.Hosts) != 2 || s3.Hosts[0].Name != "dev-1" || len(s3.Tags) != 2 || s3.Tags[0].Name != "build" {
		t.Errorf("hosts %+v, tags %+v", s3.Hosts, s3.Tags)
	}
	if !bytes.Equal(signingtest.Next(t, s1, h.Hash, func(s *signing.Snapshot) { signingtest.AddDelegatedHost(s, "dev-2", "dev") }).Payload, s2.Payload) {
		t.Error("one line is two different snapshots")
	}

	check := signing.SnapshotCheck{Head: h, OrgID: h.OrgID, Epoch: h.Epoch, Held: s1.Ref()}
	got, err := check.Verify(s3.Envelope(t, ana), signingtest.Lineage(h.CreatedAt, s2))
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash != s3.Hash {
		t.Error("another snapshot")
	}
	if e := s2.Entry(5); e.LastCarried != 5 || !bytes.Equal(e.Snapshot, s2.Payload) {
		t.Errorf("entry %+v", e)
	}

	// The envelope is signed with each admin's first key, in the order of
	// C2, and nobody else's signature passes.
	bo := signingtest.NewAdmin(t, "bo", sshsig.KeyTypeECDSASK)
	sigs := signingtest.SignedBy(t, s3.Payload, signing.SnapshotDomain, bo, ana)
	if len(sigs) != 2 || sigs[0].Admin != "ana" || sigs[0].Key != ana.Keys[0].Public().Fingerprint() {
		t.Errorf("signatures %+v", sigs)
	}
	if _, err := check.Verify(s3.Envelope(t, bo), signingtest.Lineage(0, s2)); err == nil {
		t.Error("a snapshot signed by someone the head does not list passed")
	}
	if sig := ana.Signature(t, ana.Keys[1], s3.Payload, signing.SnapshotDomain); sig.Key != ana.Keys[1].Public().Fingerprint() {
		t.Errorf("signature %+v", sig)
	}
	if _, err := sshsig.ParsePublicKey(ana.Keys[1].Public().String()); err != nil {
		t.Error(err)
	}
}

// A snapshot made with AddAdminAccount, AddProtectedTag and AddProtectedHost
// obeys the table of a snapshot, and a ticket signed with SignTicket passes
// rules 1 and 2 under the head it names.
func TestProtectedHelpers(t *testing.T) {
	ana := signingtest.NewAdmin(t, "ana", sshsig.KeyTypeEd25519SK)
	h := head(t, ana)
	s1 := signingtest.First(t, h, h.CreatedAt)
	s2 := signingtest.Next(t, s1, h.Hash, func(s *signing.Snapshot) {
		signingtest.AddAdminAccount(s, "sarah", 10042, 2)
		signingtest.AddAdminAccount(s, "bo", 10001, 2, signingtest.LoginKey("x"), signingtest.LoginKey("y"))
		signingtest.AddProtectedTag(s, "inference", true, []string{"bo-admin"}, nil)
		signingtest.AddProtectedHost(s, "inf-1", "inference", "gpu")
		signingtest.AddProtectedTag(s, "gpu", false, nil, []string{"video", "render"})
	})
	if len(s2.AdminAccounts) != 2 || s2.AdminAccounts[1].Name != "sarah-admin" || s2.AdminAccounts[1].UID != 25042 ||
		s2.AdminAccounts[1].Since != 2 || s2.AdminAccounts[1].Keys[0].String() != signingtest.LoginKey("sarah-admin").String() ||
		len(s2.AdminAccounts[0].Keys) != 2 {
		t.Errorf("admin accounts %+v", s2.AdminAccounts)
	}
	if len(s2.Tags) != 2 || s2.Tags[0].Name != "gpu" || s2.Tags[0].Kind != signing.Protected ||
		strings.Join(s2.Tags[0].AllowedLocalGroups, " ") != "render video" ||
		!s2.Tags[1].AdminOnly || strings.Join(s2.Tags[1].StandingAdmins, " ") != "bo-admin" {
		t.Errorf("tags %+v", s2.Tags)
	}
	if len(s2.Hosts) != 1 || strings.Join(s2.Hosts[0].Tags, " ") != "gpu inference" {
		t.Errorf("hosts %+v", s2.Hosts)
	}

	ticket := &signing.Ticket{
		OrgID: h.OrgID, Epoch: h.Epoch, AdminsHead: h.Hash,
		ApprovalID: "apr-01jf3k9t7q2m8x4v6b0n5c1d2e", Account: "sarah-admin", UID: 25042,
		Target: signing.TicketTarget{Tag: "gpu"}, MinPolicySerial: 2,
		IssuedAt: h.CreatedAt, ExpiresAt: h.CreatedAt + 3600, Reason: "test",
	}
	e := signingtest.SignTicket(t, ticket, ana)
	parsed, err := signing.WellFormedTicket(e)
	if err != nil {
		t.Fatal(err)
	}
	record := &signing.SignedRecord{AdminsRecord: h}
	if err := signing.VerifyTicket(parsed, e, record, h.OrgID); err != nil {
		t.Error(err)
	}
}

// Host keys and age recipients depend only on the name, and the recipient
// follows the pattern a snapshot requires.
func TestHostIdentities(t *testing.T) {
	if !bytes.Equal(signingtest.HostKey("dev-1"), signingtest.HostKey("dev-1")) || bytes.Equal(signingtest.HostKey("dev-1"), signingtest.HostKey("dev-2")) {
		t.Error("host keys")
	}
	r := signingtest.AgeRecipient("dev-1")
	if r != signingtest.AgeRecipient("dev-1") || r == signingtest.AgeRecipient("dev-2") || !strings.HasPrefix(r, "age1") || len(r) != 62 {
		t.Errorf("age recipient %s", r)
	}
}

// "Only test files and other test-support packages import this package."
func TestOnlyTestFilesImportThis(t *testing.T) {
	sshsigtest.OnlyTestsImport(t, importPath)
}
