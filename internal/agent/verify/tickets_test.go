package verify_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
)

// SignedTickets is step 9: a well-formed ticket that passes rules 1 and 2 is
// kept, with what the host keeps of it; one that fails rule 1 or 2 is
// dropped and the bundle applied; one that is not well-formed rejects the
// bundle.
func TestSignedTickets(t *testing.T) {
	s := newSetup(t)
	s.verifier.Tickets = verify.SignedTickets{}
	good := &signing.Ticket{
		Account: "sarah-admin", UID: 25042, Target: signing.TicketTarget{Tag: "inference"},
		MinPolicySerial: 18, IssuedAt: issued, ExpiresAt: issued + 3600,
	}
	host := &signing.Ticket{
		Account: "tim-admin", UID: 25001, Target: signing.TicketTarget{HostKey: signingtest.HostKey("inf-1")},
		MinPolicySerial: 18, IssuedAt: issued, ExpiresAt: issued + 60,
	}
	// Signed under another admins record: rule 1.
	stale := &signing.Ticket{
		Account: "sarah-admin", UID: 25042, Target: signing.TicketTarget{Tag: "inference"},
		MinPolicySerial: 18, IssuedAt: issued, ExpiresAt: issued + 7200, AdminsHead: signing.HashOf([]byte("another record")),
	}
	// Its signature does not cover its payload: rule 2.
	forged := &signing.Ticket{
		Account: "sarah-admin", UID: 25042, Target: signing.TicketTarget{Tag: "inference"},
		MinPolicySerial: 18, IssuedAt: issued, ExpiresAt: issued + 600,
	}
	forgedEnv := s.org.SignTicket(forged)
	forged.ExpiresAt += 3600
	b, err := forged.Payload()
	if err != nil {
		t.Fatal(err)
	}
	forgedEnv.Payload = b
	s.payload.Approvals = sortedTickets(t, s.org.SignTicket(good), s.org.SignTicket(host), s.org.SignTicket(stale), forgedEnv)

	c, err := s.verify(s.org.Bundle(s.payload))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tickets) != 2 || len(c.Dropped) != 2 {
		t.Fatalf("kept %+v, dropped %v", c.Tickets, c.Dropped)
	}
	for _, e := range c.Dropped {
		if !errors.Is(e, signing.ErrTicketDropped) {
			t.Errorf("dropped for %v", e)
		}
	}
	want := map[string]verify.Ticket{
		good.ApprovalID: {ApprovalID: good.ApprovalID, Account: "sarah-admin", UID: 25042, Tag: "inference", MinPolicySerial: 18, IssuedAt: issued, ExpiresAt: issued + 3600},
		host.ApprovalID: {ApprovalID: host.ApprovalID, Account: "tim-admin", UID: 25001, HostKey: verifytest.HostKey("inf-1"), MinPolicySerial: 18, IssuedAt: issued, ExpiresAt: issued + 60},
	}
	for _, k := range c.Tickets {
		if k != want[k.ApprovalID] {
			t.Errorf("kept %+v, want %+v", k, want[k.ApprovalID])
		}
	}

	// A ticket whose target has two members is not well-formed: C2, "A
	// ticket with two members in target is not well-formed and rejects it
	// at step 9."
	env := s.org.SignTicket(&signing.Ticket{
		Account: "sarah-admin", UID: 25042, Target: signing.TicketTarget{Tag: "inference"},
		MinPolicySerial: 18, IssuedAt: issued, ExpiresAt: issued + 60,
	})
	env.Payload = bytes.Replace(env.Payload, []byte(`{"tag":"inference"}`), []byte(`{"host_key":"`+verifytest.HostKey("inf-1")+`","tag":"inference"}`), 1)
	s.payload.Approvals = []signing.Envelope{env}
	_, err = s.verify(s.org.Bundle(s.payload))
	rejected(t, err, 9, verify.Rejected)
	if !errors.Is(err, signing.ErrTicketTarget) {
		t.Errorf("got %v", err)
	}
}

// sortedTickets returns the envelopes in the order of approval_id, as a
// payload holds them.
func sortedTickets(t *testing.T, envs ...signing.Envelope) []signing.Envelope {
	t.Helper()
	slices.SortFunc(envs, func(a, b signing.Envelope) int { return strings.Compare(id(t, a), id(t, b)) })
	return envs
}

func id(t *testing.T, e signing.Envelope) string {
	t.Helper()
	k, err := signing.ParseTicket(e.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return k.ApprovalID
}
