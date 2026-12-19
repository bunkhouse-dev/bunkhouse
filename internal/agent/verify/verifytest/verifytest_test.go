package verifytest_test

import (
	"testing"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
)

const (
	created = 1797499800 // the head's created_at
	wall    = 1797500200
)

// A protected line made with the helpers passes steps 1 to 10 with real
// snapshots, and its tickets pass rules 1 and 2 under the head.
func TestProtectedPayload(t *testing.T) {
	o := verifytest.NewOrg(t, created)
	s1 := o.FirstSnapshot(created)
	s2 := o.NextSnapshot(s1, func(s *signing.Snapshot) {
		signingtest.AddAdminAccount(s, "sarah", 10042, 2)
		signingtest.AddAdminAccount(s, "tim", 10000, 2)
		signingtest.AddProtectedTag(s, "inference", true, []string{"tim-admin"}, nil)
		signingtest.AddProtectedHost(s, "inf-1", "gpu", "inference")
		signingtest.AddProtectedTag(s, "gpu", false, nil, []string{"render"})
		signingtest.AddDelegatedHost(s, "dev-1", "dev")
	})
	ticket := &signing.Ticket{
		Account: "sarah-admin", UID: 25042, Target: signing.TicketTarget{Tag: "gpu"},
		MinPolicySerial: 2, IssuedAt: wall - 60, ExpiresAt: wall + 7200,
	}
	e := o.SignTicket(ticket)
	other := o.SignTicket(&signing.Ticket{
		Account: "sarah-admin", UID: 25042, Target: signing.TicketTarget{HostKey: signingtest.HostKey("inf-1")},
		MinPolicySerial: 2, IssuedAt: wall, ExpiresAt: wall + 60,
	})
	if ticket.OrgID != verifytest.OrgID || ticket.AdminsHead != o.Head().Hash || signing.ValidApprovalID(ticket.ApprovalID) != nil {
		t.Fatalf("the ticket was not filled in: %+v", ticket)
	}
	head := &signing.SignedRecord{AdminsRecord: o.Head()}
	for _, env := range []signing.Envelope{e, other} {
		parsed, err := signing.WellFormedTicket(env)
		if err != nil {
			t.Fatal(err)
		}
		if err := signing.VerifyTicket(parsed, env, head, verifytest.OrgID); err != nil {
			t.Error(err)
		}
	}

	p := o.ProtectedPayload(t, 7, []string{"sarah", "tim"}, []signing.Envelope{e, other}, s2, s1)
	if len(p.Approvals) != 2 || len(p.Tags) != 3 || len(p.Tags[2].Login) != 0 || len(p.Tags[1].Login) != 2 || p.Tags[0].Delegated == nil {
		t.Fatalf("payload tags %+v, %d approvals", p.Tags, len(p.Approvals))
	}
	v := verify.Verifier{Snapshots: verify.Signed{}, Tickets: verifytest.Tickets{}}
	st := verify.State{Pin: o.Pin(), Held: verify.Held{Hash: s1.Hash, PolicySerial: s1.PolicySerial}}
	c, err := v.Verify(o.Bundle(p), st, wall, wall)
	if err != nil {
		t.Fatal(err)
	}
	if c.Snapshot.PolicySerial != 2 || len(c.Snapshot.AdminAccounts) != 2 || len(c.Tickets) != 2 {
		t.Errorf("candidate: snapshot %d, %d admin accounts, tickets %v", c.Snapshot.PolicySerial, len(c.Snapshot.AdminAccounts), c.Tickets)
	}
}

// ProtectedSnapshot and AdminAccount make the double's protected snapshot.
func TestProtectedSnapshot(t *testing.T) {
	key := verifytest.HostKey("inf-1")
	s := verifytest.ProtectedSnapshot(4, key, []verify.AdminAccount{verifytest.AdminAccount("tim", 10000, 2), verifytest.AdminAccount("sarah", 10042, 3)},
		verify.Tag{Name: "inference", AdminOnly: true, StandingAdmins: []string{"tim-admin"}},
		verify.Tag{Name: "gpu", AllowedLocalGroups: []string{"render"}})
	if s.PolicySerial != 4 || len(s.Hosts) != 1 || s.Hosts[0].HostKey != key || s.Hosts[0].Tags[0] != "gpu" ||
		s.Tags[0].Name != "gpu" || s.Tags[1].Kind != verify.Protected || s.AdminAccounts[0].Name != "sarah-admin" ||
		s.AdminAccounts[0].UID != 25042 || s.AdminAccounts[1].Keys[0] != signingtest.LoginKey("tim-admin").String() {
		t.Errorf("snapshot %+v", s)
	}
}
