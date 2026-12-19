package verify

import (
	"errors"
	"fmt"

	"bunkhouse.io/internal/signing"
)

// Ticket is what a host keeps of a ticket that passed step 9: the members
// that rules 3 to 8 of "Approval ticket" in C2 read. C2: "A host keeps no
// ticket apart from the bundle it holds"; the checkpoint keeps the bundle,
// and these are read from it once, at step 9, so that a reconcile does not
// verify the tickets again.
//
// The JSON names are those of the ticket's own members, because the state
// store keeps the list with the checkpoint.
type Ticket struct {
	ApprovalID string `json:"approval_id"`
	Account    string `json:"account"`
	UID        int64  `json:"uid"`

	// Tag is the target's tag, or "" for a host target.
	Tag string `json:"tag,omitempty"`

	// HostKey is the target's host key in the form the snapshot writes a
	// host key, "ed25519:" and base64, or "" for a tag target.
	HostKey string `json:"host_key,omitempty"`

	MinPolicySerial int64 `json:"min_policy_serial"`
	IssuedAt        int64 `json:"issued_at"`
	ExpiresAt       int64 `json:"expires_at"`
}

// TicketOf returns what a host keeps of t.
func TicketOf(t *signing.Ticket) Ticket {
	k := Ticket{
		ApprovalID:      t.ApprovalID,
		Account:         t.Account,
		UID:             t.UID,
		Tag:             t.Target.Tag,
		MinPolicySerial: t.MinPolicySerial,
		IssuedAt:        t.IssuedAt,
		ExpiresAt:       t.ExpiresAt,
	}
	if t.Target.HostKey != nil {
		k.HostKey = "ed25519:" + signing.EncodeBase64(t.Target.HostKey)
	}
	return k
}

// TicketResult is what step 9 makes of the tickets of a bundle that it does
// not reject.
type TicketResult struct {
	// Kept holds the tickets that passed rules 1 and 2, in the order of
	// approvals.
	Kept []Ticket

	// Dropped says why each of the others was dropped. C2: "A ticket that
	// fails one is dropped and reported, and the rest of the bundle is
	// unaffected."
	Dropped []error
}

// SignedTickets is the TicketVerifier of a real host: step 9 as signing
// carries it out. Every element of approvals must pass
// signing.WellFormedTicket, or the bundle is rejected; each one that fails
// signing.VerifyTicket, rules 1 and 2 under the head, is dropped.
//
// Every host runs step 9, whatever its kind: the step decides whether the
// bundle is accepted. A delegated host then honours none of the tickets it
// keeps (C3, R7); that is resolution's.
type SignedTickets struct{}

var _ TicketVerifier = SignedTickets{}

// VerifyTickets runs step 9 on in.Approvals. "Every element of approvals
// must be a well-formed ticket, and they must be in strictly increasing order
// of approval_id. Then each ticket is checked against rules 1 and 2 under
// 'Approval ticket', and the ones that fail are dropped."
func (SignedTickets) VerifyTickets(in TicketInput) (TicketResult, error) {
	var r TicketResult
	parsed := make([]*signing.Ticket, len(in.Approvals))
	for i, e := range in.Approvals {
		t, err := signing.WellFormedTicket(e)
		if err != nil {
			return TicketResult{}, fmt.Errorf("approvals[%d] is not a well-formed ticket: %w", i, err)
		}
		// outer.Parse checks the order as well (step 5); it is checked
		// here too because step 9 is where C2 places it.
		if i > 0 && t.ApprovalID <= parsed[i-1].ApprovalID {
			return TicketResult{}, fmt.Errorf("approvals[%d]: %s is not after %s: the tickets are in strictly increasing order of approval_id", i, t.ApprovalID, parsed[i-1].ApprovalID)
		}
		parsed[i] = t
	}
	if len(parsed) > 0 && in.Head == nil {
		return TicketResult{}, errors.New("step 9 has no head to check the tickets under")
	}
	head := &signing.SignedRecord{AdminsRecord: in.Head}
	for i, t := range parsed {
		if err := signing.VerifyTicket(t, in.Approvals[i], head, in.OrgID); err != nil {
			r.Dropped = append(r.Dropped, err)
			continue
		}
		r.Kept = append(r.Kept, TicketOf(t))
	}
	return r, nil
}

// NoTickets passes a bundle with no tickets and rejects any other. It is for
// tools that verify a bundle they know carries none; the agent uses
// SignedTickets.
type NoTickets struct{}

// ErrTicketsUnsupported is the error of NoTickets.
var ErrTicketsUnsupported = errors.New("a bundle that carries tickets is not supported here")

// VerifyTickets passes a bundle with no tickets, and rejects any other.
func (NoTickets) VerifyTickets(in TicketInput) (TicketResult, error) {
	if len(in.Approvals) == 0 {
		return TicketResult{}, nil
	}
	return TicketResult{}, ErrTicketsUnsupported
}
