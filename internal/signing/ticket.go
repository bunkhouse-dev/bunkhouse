package signing

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"bunkhouse.io/internal/names"
)

// TicketDomain is the domain of an approval ticket: the value of its domain
// member and the namespace of the signatures on it. C2, Approval ticket:
// "Domain bunkhouse-approval-v1."
const TicketDomain = "bunkhouse-approval-v1"

// MaxTicketDuration is how much later than issued_at a ticket's expires_at may
// be, in seconds. C2: "expires_at is later than issued_at by at most 604800 (7
// days)."
const MaxTicketDuration = 604800

// maxReason is the longest reason. C2, Value rules: a reason "is 1 to 200
// printable ASCII characters (0x20 to 0x7E)".
const maxReason = 200

// The ways ParseTicket refuses a payload, one for each row of the table
// under "Approval ticket" in C2 that has a rule of its own. The value rules
// and the shape of objects give the errors that ParseAdminsRecord gives for
// them: ErrPayload, ErrMembers, ErrValueKind, ErrDomain, ErrOrgID and
// ErrEpoch. Test for them with errors.Is; the message says which rule.
var (
	// ErrTicketHead: admins_head is not a hash.
	ErrTicketHead = errors.New("signing: the ticket's admins_head is not a hash")
	// ErrApprovalID: approval_id is not an approval id.
	ErrApprovalID = errors.New("signing: approval_id is not an approval id")
	// ErrTicketAccount: account is not an admin account name, or uid is
	// outside 25000-39999.
	ErrTicketAccount = errors.New("signing: the ticket's account or uid breaks its table")
	// ErrTicketTarget: target is not "an object with exactly one member: tag
	// (a tag name) or host_key (a host key)".
	ErrTicketTarget = errors.New("signing: the ticket's target breaks its table")
	// ErrMinPolicySerial: min_policy_serial is 0. "integer, at least 1".
	ErrMinPolicySerial = errors.New("signing: min_policy_serial is not 1 or more")
	// ErrTicketTimes: expires_at is not later than issued_at, or is later by
	// more than MaxTicketDuration.
	ErrTicketTimes = errors.New("signing: expires_at is not later than issued_at by 1 to 604800 seconds")
	// ErrReason: reason is not 1 to 200 printable ASCII characters.
	ErrReason = errors.New("signing: reason is not 1 to 200 printable ASCII characters")
	// ErrTicketEnvelope: the envelope of a ticket is not well-formed or not
	// within the limits.
	ErrTicketEnvelope = errors.New("signing: the ticket's envelope is malformed or over a limit")
)

// ErrTicketDropped is what every error of VerifyTicket wraps. C2: "Rules 1
// and 2 cannot change while the host holds this bundle. A ticket that fails
// one is dropped and reported, and the rest of the bundle is unaffected."
var ErrTicketDropped = errors.New("signing: the ticket is dropped")

// TicketTarget is what a ticket names: one protected tag, or one host by its
// key. Exactly one of the two is set.
type TicketTarget struct {
	Tag     string            // a tag target, or ""
	HostKey ed25519.PublicKey // a host target, or nil
}

// Ticket is an approval ticket. ParseTicket returns only tickets that obey
// the table under "Approval ticket" in C2. That says nothing about who signed
// it or whether a host honours it.
type Ticket struct {
	OrgID string
	Epoch int64 // at least 1

	// AdminsHead is the hash of the admins record the ticket was signed
	// under.
	AdminsHead Hash

	ApprovalID string
	Account    string // an admin account name
	UID        int64  // in MinAdminUID to MaxAdminUID

	Target TicketTarget

	MinPolicySerial int64 // at least 1

	// IssuedAt and ExpiresAt are Unix seconds. ExpiresAt is later than
	// IssuedAt by 1 to MaxTicketDuration.
	IssuedAt  int64
	ExpiresAt int64

	Reason string
}

// ticketRules is how a ticket payload is decoded: within its size limit,
// printable ASCII only, and no null. C2, Limits: "One ticket payload: 4 KiB".
var ticketRules = Rules{MaxBytes: MaxTicket}

// ticketMembers are the members of a ticket, from its table.
var ticketMembers = []string{"domain", "org_id", "epoch", "admins_head", "approval_id", "account", "uid",
	"target", "min_policy_serial", "issued_at", "expires_at", "reason"}

// ParseTicket reads the payload of an approval ticket and checks it against
// every row of the table under "Approval ticket" in C2: the size limit, the
// value rules with printable ASCII only and no null, exactly the members of
// the table, and the rule of each member. The rules that compare the ticket
// with anything else are not here: rules 1 and 2 are VerifyTicket's, and
// rules 3 to 8 the host's.
//
// A host does not require canonical form, so neither does this (C2, Value
// rules).
func ParseTicket(payload []byte) (*Ticket, error) {
	obj, err := Decode(payload, ticketRules)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	return ticketFrom(obj)
}

// ticketFrom reads the table from a payload that Decode accepted, in the
// order of the table.
func ticketFrom(obj Object) (*Ticket, error) {
	if err := obj.CheckMembers(ticketMembers, nil); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMembers, err)
	}
	t := new(Ticket)

	// domain: "bunkhouse-approval-v1".
	domain, err := tableString(obj, "domain")
	if err != nil {
		return nil, err
	}
	if domain != TicketDomain {
		return nil, fmt.Errorf("%w: it is %s, and a ticket has %s", ErrDomain, quote(domain), TicketDomain)
	}

	// org_id: "org id".
	if t.OrgID, err = tableString(obj, "org_id"); err != nil {
		return nil, err
	}
	if !isOrgID(t.OrgID) {
		return nil, fmt.Errorf("%w: %s does not match ^org-[a-z0-9]{10}$", ErrOrgID, quote(t.OrgID))
	}

	// epoch: "integer, at least 1".
	if t.Epoch, err = tableInt(obj, "epoch"); err != nil {
		return nil, err
	}
	if t.Epoch < 1 {
		return nil, fmt.Errorf("%w: it is %d", ErrEpoch, t.Epoch)
	}

	// admins_head: "hash".
	head, err := tableString(obj, "admins_head")
	if err != nil {
		return nil, err
	}
	if t.AdminsHead, err = ParseHash(head); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrTicketHead, quote(head), err)
	}

	// approval_id: "approval id".
	if t.ApprovalID, err = tableString(obj, "approval_id"); err != nil {
		return nil, err
	}
	if err := checkApprovalID(t.ApprovalID); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrApprovalID, quote(t.ApprovalID), err)
	}

	// account: "admin account name". A host refuses the reserved prefixes
	// in every admin account name it reads (C2, Identity).
	if t.Account, err = tableString(obj, "account"); err != nil {
		return nil, err
	}
	if err := checkAdminAccount(t.Account); err != nil {
		return nil, fmt.Errorf("%w: account is %s: %v", ErrTicketAccount, quote(t.Account), err)
	}

	// uid: "integer in 25000-39999".
	if t.UID, err = tableInt(obj, "uid"); err != nil {
		return nil, err
	}
	if t.UID < MinAdminUID || t.UID > MaxAdminUID {
		return nil, fmt.Errorf("%w: uid is %d, outside 25000-39999", ErrTicketAccount, t.UID)
	}

	if t.Target, err = ticketTargetFrom(obj); err != nil {
		return nil, err
	}

	// min_policy_serial: "integer, at least 1".
	if t.MinPolicySerial, err = tableInt(obj, "min_policy_serial"); err != nil {
		return nil, err
	}
	if t.MinPolicySerial < 1 {
		return nil, fmt.Errorf("%w: it is %d", ErrMinPolicySerial, t.MinPolicySerial)
	}

	// issued_at, expires_at: "Unix seconds. expires_at is later than
	// issued_at by at most 604800 (7 days)."
	if t.IssuedAt, err = tableInt(obj, "issued_at"); err != nil {
		return nil, err
	}
	if t.ExpiresAt, err = tableInt(obj, "expires_at"); err != nil {
		return nil, err
	}
	if t.ExpiresAt <= t.IssuedAt || t.ExpiresAt-t.IssuedAt > MaxTicketDuration {
		return nil, fmt.Errorf("%w: issued_at is %d and expires_at %d", ErrTicketTimes, t.IssuedAt, t.ExpiresAt)
	}

	// reason: "1 to 200 printable ASCII characters". Decode has held every
	// string to printable ASCII.
	if t.Reason, err = tableString(obj, "reason"); err != nil {
		return nil, err
	}
	if len(t.Reason) < 1 || len(t.Reason) > maxReason {
		return nil, fmt.Errorf("%w: it has %d characters", ErrReason, len(t.Reason))
	}
	return t, nil
}

// ticketTargetFrom reads target: "an object with exactly one member: tag (a
// tag name) or host_key (a host key)".
func ticketTargetFrom(obj Object) (TicketTarget, error) {
	v, _ := obj.Get("target")
	inner, ok := v.(Object)
	if !ok {
		return TicketTarget{}, fmt.Errorf("%w: target: want an object, and this is %s", ErrValueKind, kindOf(v))
	}
	if len(inner) != 1 {
		return TicketTarget{}, fmt.Errorf("%w: target has %d members, and has exactly one: tag or host_key", ErrTicketTarget, len(inner))
	}
	m := inner[0]
	text, ok := m.Value.(String)
	if !ok && (m.Name == "tag" || m.Name == "host_key") {
		return TicketTarget{}, fmt.Errorf("%w: target.%s: want a string, and this is %s", ErrValueKind, m.Name, kindOf(m.Value))
	}
	switch m.Name {
	case "tag":
		if err := names.TagHostSecret(string(text)); err != nil {
			return TicketTarget{}, fmt.Errorf("%w: target.tag is %s: %v", ErrTicketTarget, quote(string(text)), err)
		}
		return TicketTarget{Tag: string(text)}, nil
	case "host_key":
		key, err := parseHostKey(string(text))
		if err != nil {
			return TicketTarget{}, fmt.Errorf("%w: target.host_key is %s: %v", ErrTicketTarget, quote(string(text)), err)
		}
		return TicketTarget{HostKey: key}, nil
	}
	return TicketTarget{}, fmt.Errorf("%w: target has the member %s, and has exactly one: tag or host_key", ErrTicketTarget, quote(m.Name))
}

// Payload returns the payload of t: the canonical bytes that admins sign for
// it. It fails if t breaks the table, so that no tool signs a ticket a host
// would refuse. C2, Value rules: "a tool refuses to sign bytes that are not
// canonical".
func (t *Ticket) Payload() ([]byte, error) {
	var target Object
	switch {
	case t.Target.Tag != "" && t.Target.HostKey != nil:
		return nil, fmt.Errorf("%w: the target names both a tag and a host", ErrTicketTarget)
	case t.Target.Tag != "":
		target = Object{{Name: "tag", Value: String(t.Target.Tag)}}
	case t.Target.HostKey != nil:
		target = Object{{Name: "host_key", Value: String(hostKeyPrefix + EncodeBase64(t.Target.HostKey))}}
	default:
		return nil, fmt.Errorf("%w: the target names neither a tag nor a host", ErrTicketTarget)
	}
	payload, err := Canonical(Object{
		{Name: "account", Value: String(t.Account)},
		{Name: "admins_head", Value: String(t.AdminsHead.String())},
		{Name: "approval_id", Value: String(t.ApprovalID)},
		{Name: "domain", Value: String(TicketDomain)},
		{Name: "epoch", Value: Int(t.Epoch)},
		{Name: "expires_at", Value: Int(t.ExpiresAt)},
		{Name: "issued_at", Value: Int(t.IssuedAt)},
		{Name: "min_policy_serial", Value: Int(t.MinPolicySerial)},
		{Name: "org_id", Value: String(t.OrgID)},
		{Name: "reason", Value: String(t.Reason)},
		{Name: "target", Value: target},
		{Name: "uid", Value: Int(t.UID)},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if _, err := ParseTicket(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// ValidApprovalID applies the rule for an approval id. C2, Value rules: it
// "matches ^apr-[0-9a-hjkmnp-tv-z]{26}$".
func ValidApprovalID(s string) error {
	if err := checkApprovalID(s); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrApprovalID, quote(s), err)
	}
	return nil
}

// WellFormedTicket is the test of step 9 for one element of approvals. C2: "A
// ticket is well-formed when its envelope is well-formed and within the
// limits, and its payload obeys this table. All of that can be checked from
// the ticket alone. A bundle with an element of approvals that is not a
// well-formed ticket is rejected."
//
// The envelope's limits are MaxTicket on the payload and the rules of "Admin
// signatures" on the entries; the payload's table is ParseTicket's. A failure
// rejects the bundle.
func WellFormedTicket(e Envelope) (*Ticket, error) {
	if len(e.Payload) > MaxTicket {
		return nil, fmt.Errorf("%w: the payload has %d bytes, over the limit of %d", ErrTicketEnvelope, len(e.Payload), MaxTicket)
	}
	if err := checkSignatureList(e.Signatures); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTicketEnvelope, err)
	}
	return ParseTicket(e.Payload)
}

// VerifyTicket applies rules 1 and 2 of "Approval ticket" in C2 to t, which
// was parsed from e's payload, under head, the head of the admins chain, with
// pinnedOrgID the org_id the host has pinned:
//
//  1. "org_id equals the pinned one, epoch equals the head's, and
//     admins_head equals the hash of the head."
//  2. "It passes as an admin-signed object under the head, with
//     quorum.approval."
//
// Every error wraps ErrTicketDropped, and a failure of rule 2 wraps the error
// of VerifyAdminSigned as well. Rules 3 to 8 depend on the clock and on the
// host, and are the host's.
func VerifyTicket(t *Ticket, e Envelope, head *SignedRecord, pinnedOrgID string) error {
	if t == nil || head == nil || head.AdminsRecord == nil {
		return fmt.Errorf("%w: there is no ticket or no head", ErrTicketDropped)
	}
	if t.OrgID != pinnedOrgID {
		return fmt.Errorf("%w: %s: org_id is %s, and the pinned one is %s", ErrTicketDropped, t.ApprovalID, t.OrgID, quote(pinnedOrgID))
	}
	if t.Epoch != head.Epoch {
		return fmt.Errorf("%w: %s: epoch is %d, and the head's is %d", ErrTicketDropped, t.ApprovalID, t.Epoch, head.Epoch)
	}
	if t.AdminsHead != head.Hash {
		return fmt.Errorf("%w: %s: admins_head is %s, and the head, version %d, is %s", ErrTicketDropped, t.ApprovalID, t.AdminsHead, head.Version, head.Hash)
	}
	// ParseTicket required the payload's domain to be TicketDomain, and t
	// was parsed from e's payload.
	if _, err := VerifyAdminSigned(e.Payload, TicketDomain, e.Signatures, Judge{
		Admins: head.Admins,
		Quorum: head.Quorum.Approval,
		Domain: TicketDomain,
	}); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrTicketDropped, t.ApprovalID, err)
	}
	return nil
}
