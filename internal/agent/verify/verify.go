package verify

import (
	"errors"
	"fmt"
	"slices"

	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// MaxAhead is how far a candidate's issued_at may be ahead of the wall clock.
// C2, step 7: "issued_at must be at most 300 seconds ahead of the wall
// clock."
const MaxAhead = 300

// State is what verification reads of the host's records (C3, "What the host
// remembers"): the pinned head, the retired bundle keys, and from the
// checkpoint its payload hash, epoch, serial and snapshot, with the run of
// its payload as the held run (RunOf). A host with no checkpoint yet has the
// anchor's record as its pin and the anchor's snapshot as Held, with no run,
// and HasCheckpoint false.
type State struct {
	Pin     signing.Pin
	Retired signing.RetiredKeys

	HasCheckpoint bool
	PayloadHash   signing.Hash
	Epoch         int64
	Serial        int64

	Held Held
}

// Candidate is a bundle that passed steps 1 to 10, with what the commit
// stores from it.
type Candidate struct {
	// Bundle is the whole file, which becomes the checkpoint.
	Bundle []byte

	// PayloadHash is the SHA-256 of the payload bytes.
	PayloadHash signing.Hash

	// Head is the head of the admins chain, which becomes the pin.
	Head *signing.SignedRecord

	// Retired is the host's retired bundle keys with those the walk saw
	// retired, which the commit stores.
	Retired signing.RetiredKeys

	// KeyID names the bundle key whose signature passed.
	KeyID string

	Payload  *outer.Payload
	Snapshot *Snapshot

	// Tickets holds what the host keeps of the tickets that passed rules 1
	// and 2, and Dropped says why each other one was dropped (step 9).
	Tickets []Ticket
	Dropped []error
}

// Reason sorts a rejection into the kinds a host reports apart.
type Reason int

// The kinds of rejection.
const (
	// Rejected is every rejection that is not one of the others.
	Rejected Reason = iota + 1

	// DatedAhead: the head's created_at (step 3) or the bundle's issued_at
	// (step 7) is more than 300 seconds ahead of the wall clock. C3, Time:
	// "The agent reports every bundle it refuses for its date."
	DatedAhead

	// BehindLineage and PolicyFork are two of the three failures of step 8
	// that C2 has the host report apart (ErrBehindLineage, ErrPolicyFork).
	BehindLineage
	PolicyFork

	// Older is the third (ErrOlder): "If S is built on the offered
	// snapshot, that snapshot is older, not a fork, and the host reports
	// it as older."
	Older
)

func (r Reason) String() string {
	switch r {
	case Rejected:
		return "rejected"
	case DatedAhead:
		return "dated ahead"
	case BehindLineage:
		return "behind the lineage"
	case PolicyFork:
		return "policy fork"
	case Older:
		return "older"
	}
	return fmt.Sprintf("Reason(%d)", int(r))
}

// Rejection is the error of a bundle that failed a step: C2, "Reject the
// bundle and change nothing".
type Rejection struct {
	Step   int
	Reason Reason
	Err    error
}

func (r *Rejection) Error() string {
	return fmt.Sprintf("bundle rejected at step %d (%s): %v", r.Step, r.Reason, r.Err)
}

func (r *Rejection) Unwrap() error { return r.Err }

func reject(step int, err error) *Rejection {
	return &Rejection{Step: step, Reason: Rejected, Err: err}
}

// ErrAlreadyHeld is step 2: the candidate's payload is the checkpoint's.
// "Stop without error": the caller does what it would have done if nothing
// had been offered.
var ErrAlreadyHeld = errors.New("the bundle is the one already held")

// Verifier runs steps 1 to 10. Both fields must be set; Unavailable serves
// for both where nothing else exists.
type Verifier struct {
	Snapshots SnapshotVerifier
	Tickets   TicketVerifier
}

// Verify runs steps 1 to 10 of "How a host verifies a bundle" on the bytes
// of a candidate bundle.json. wall is the host's wall clock and now is the
// later of it and the time floor (C3, "now and the time floor").
//
// It returns ErrAlreadyHeld for the held bundle, a *Rejection for a bundle
// that fails, and otherwise the Candidate. It changes nothing: "Nothing from
// a candidate touches the host before step 12 has completed."
func (v Verifier) Verify(file []byte, st State, wall, now int64) (*Candidate, error) {
	// Step 1, bounds. "Check the size of the file. Parse the outer
	// envelope, check the limits on admins_chain, and decode payload."
	if len(file) > signing.MaxBundleFile {
		return nil, reject(1, fmt.Errorf("the file is %d bytes, over the limit of %d", len(file), signing.MaxBundleFile))
	}
	env, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		return nil, reject(1, err)
	}

	// Step 2, already held. "If the SHA-256 of the payload bytes equals
	// the payload hash in the checkpoint, stop without error. This comes
	// before any signature is checked".
	hash := signing.HashOf(env.Payload)
	if st.HasCheckpoint && hash == st.PayloadHash {
		return nil, ErrAlreadyHeld
	}

	// Step 3, admins chain, against the pin and the retired keys, with the
	// head's created_at against the wall clock.
	head, retired, err := signing.HostWalk(env.AdminsChain, st.Pin, st.Retired, wall)
	if err != nil {
		r := reject(3, err)
		if errors.Is(err, signing.ErrDatedAhead) {
			r.Reason = DatedAhead
		}
		return nil, r
	}

	// Step 4, bundle signature: "One signature must verify under a bundle
	// key of the head whose not_after is later than now."
	keyID, err := signing.VerifyBundle(env.Payload, env.Signatures, head.BundleKeys, now)
	if err != nil {
		return nil, reject(4, err)
	}

	// Step 5, header: the payload under the value rules and its table,
	// then org_id, epoch and admins_head against the pin and the head.
	payload, err := outer.Parse(env.Payload)
	if err != nil {
		return nil, reject(5, err)
	}
	if err := payload.CheckHeader(st.Pin.OrgID, head.Epoch, head.Hash); err != nil {
		return nil, reject(5, err)
	}

	// Step 6, epoch. "If epoch is lower than the stored epoch, reject. If
	// it is higher, use 0 as the stored serial in step 7."
	storedSerial := st.Serial
	if st.HasCheckpoint {
		if payload.Epoch < st.Epoch {
			return nil, reject(6, fmt.Errorf("epoch %d is lower than the stored epoch %d", payload.Epoch, st.Epoch))
		}
		if payload.Epoch > st.Epoch {
			storedSerial = 0
		}
	}

	// Step 7, serial and time. "serial must be higher than the stored
	// serial. issued_at must be at most 300 seconds ahead of the wall
	// clock. A bundle is not rejected for being old."
	if payload.Serial <= storedSerial {
		return nil, reject(7, fmt.Errorf("serial %d is not higher than the stored serial %d", payload.Serial, storedSerial))
	}
	if payload.IssuedAt > wall+MaxAhead {
		return nil, &Rejection{Step: 7, Reason: DatedAhead,
			Err: fmt.Errorf("issued_at %d is more than %d seconds ahead of the wall clock %d", payload.IssuedAt, MaxAhead, wall)}
	}

	// Step 8, snapshot.
	snap, err := v.Snapshots.VerifySnapshot(SnapshotInput{
		Privileged: payload.Privileged,
		Lineage:    payload.Lineage,
		Head:       head.AdminsRecord,
		OrgID:      st.Pin.OrgID,
		Epoch:      payload.Epoch,
		Held:       st.Held,
	})
	if err != nil {
		r := reject(8, err)
		switch {
		case errors.Is(err, ErrOlder):
			r.Reason = Older
		case errors.Is(err, ErrBehindLineage):
			r.Reason = BehindLineage
		case errors.Is(err, ErrPolicyFork):
			r.Reason = PolicyFork
		}
		return nil, r
	}
	if snap == nil {
		return nil, reject(8, errors.New("the snapshot verifier returned no snapshot"))
	}

	// Step 9, tickets. outer.Parse has checked the envelopes, their limits
	// and the order of approval_id.
	tickets, err := v.Tickets.VerifyTickets(TicketInput{
		Approvals: payload.Approvals,
		Head:      head.AdminsRecord,
		OrgID:     st.Pin.OrgID,
		Epoch:     payload.Epoch,
	})
	if err != nil {
		return nil, reject(9, err)
	}

	// Step 10, outer structure: the rules of the outer table that refer to
	// the snapshot. outer.Parse has applied the rest. Entries that
	// contradict the bindings are skipped at resolution, not rejected.
	if err := CheckAgainstSnapshot(payload, snap); err != nil {
		return nil, reject(10, err)
	}

	return &Candidate{
		Bundle:      file,
		PayloadHash: hash,
		Head:        head,
		Retired:     retired,
		KeyID:       keyID,
		Payload:     payload,
		Snapshot:    snap,
		Tickets:     tickets.Kept,
		Dropped:     tickets.Dropped,
	}, nil
}

// CheckAgainstSnapshot applies the rules of the table under "Outer bundle"
// in C2 that refer to the snapshot, which internal/bundle/outer leaves to the
// code that has it:
//
//   - tags: "Every name is in the snapshot's tags."
//   - tags[].sudo and tags[].addons: "Required when the snapshot says the tag
//     is delegated, absent when it says protected."
//   - tags[].login: "Empty for a tag the snapshot marks admin_only."
//   - tags[].user_limits: "Absent for a tag the snapshot marks admin_only."
//   - tags[].local_groups: "On a tag the snapshot marks protected, every
//     group must be in that tag's allowed_local_groups."
//   - secrets: "Every name is in the snapshot's secrets."
//   - admin_dotfiles: "the dotfiles of at least one admin account in the
//     snapshot lists that hash."
func CheckAgainstSnapshot(p *outer.Payload, s *Snapshot) error {
	for i, t := range p.Tags {
		st, ok := s.Tag(t.Name)
		if !ok {
			return fmt.Errorf("tags[%d]: %s is not a tag of the snapshot", i, t.Name)
		}
		switch {
		case st.Kind == Delegated && t.Delegated == nil:
			return fmt.Errorf("tags[%d]: %s is delegated, and has no sudo or addons", i, t.Name)
		case st.Kind == Protected && t.Delegated != nil:
			return fmt.Errorf("tags[%d]: %s is protected, and has sudo or addons", i, t.Name)
		case st.Kind != Protected && st.Kind != Delegated:
			return fmt.Errorf("tags[%d]: %s has the kind %q", i, t.Name, st.Kind)
		}
		if st.Kind == Protected && st.AdminOnly && len(t.Login) > 0 {
			return fmt.Errorf("tags[%d]: %s is admin-only, and its login is not empty", i, t.Name)
		}
		if st.Kind == Protected && st.AdminOnly && t.UserLimits != nil {
			return fmt.Errorf("tags[%d]: %s is admin-only, and has user_limits", i, t.Name)
		}
		if st.Kind == Protected {
			for _, lg := range t.LocalGroups {
				if !slices.Contains(st.AllowedLocalGroups, lg.Group) {
					return fmt.Errorf("tags[%d]: %s is protected, and its local group %s is not in allowed_local_groups", i, t.Name, lg.Group)
				}
			}
		}
	}
	for i, sec := range p.Secrets {
		if !slices.ContainsFunc(s.Secrets, func(x Secret) bool { return x.Name == sec.Name }) {
			return fmt.Errorf("secrets[%d]: %s is not a secret of the snapshot", i, sec.Name)
		}
	}
	for i, d := range p.AdminDotfiles {
		listed := false
		for _, a := range s.AdminAccounts {
			if slices.ContainsFunc(a.Dotfiles, func(f AdminDotfile) bool { return f.Hash == d.Hash.String() }) {
				listed = true
				break
			}
		}
		if !listed {
			return fmt.Errorf("admin_dotfiles[%d]: %s is listed by no admin account of the snapshot", i, d.Hash)
		}
	}
	return nil
}
