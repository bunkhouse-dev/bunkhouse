// Package publish carries out "Publishing" in C2: it builds bundle.json from
// a state of the policy directory that has passed the release check, signs
// it with the bundle key, and writes it to the publishing location only if
// nothing else was published since it read what was there.
//
// The steps, in the order of C2:
//
//  1. Read the published bundle with the location's version token for it.
//  2. Verify it as a host would, with C2's differences (Verify).
//  3. The builder keeps no record of its own between runs. C2 leaves this
//     open; what a location that goes backwards can then do is L30.
//  4. Order: the same epoch gives the published serial plus one, and the
//     state built must be the published state or an accepted state after
//     it, else the build is stale and stops; a higher epoch starts at 1; a
//     lower one stops.
//  5. Build and sign, with issued_at from the clock.
//  6. Write conditionally. If the location says the object changed, start
//     again at step 1.
//
// A first publish and a recovery are explicit modes. A first publish writes
// serial 1, and only where nothing is published. A recovery is for a
// published object that is missing, does not verify, or went backwards: the
// operator names the serial to start above. A normal build stops at either
// of the first two, and so no build publishes until an operator acts. C2:
// "Scheduled jobs never use this mode."
package publish

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// Mode is how a build treats what is published.
type Mode int

// The modes. C2, Publishing: "First publish is an explicit mode" and
// "Recovery is an explicit mode".
const (
	// Normal builds on the published bundle, which must exist and verify.
	Normal Mode = iota
	// FirstPublish writes serial 1, only where no object exists.
	FirstPublish
	// Recovery writes a serial above the one the operator gives, over a
	// published object that is missing, does not verify, or went
	// backwards.
	Recovery
)

// String names the mode.
func (m Mode) String() string {
	switch m {
	case Normal:
		return "normal"
	case FirstPublish:
		return "first publish"
	case Recovery:
		return "recovery"
	}
	return "unknown"
}

// The ways a build stops on what is published. Test for them with
// errors.Is.
var (
	// ErrNothingPublished: a normal build found no published object.
	ErrNothingPublished = errors.New("publish: nothing is published: the first build is a first publish, and a lost object needs a recovery")
	// ErrPublishedInvalid: a normal build found a published object that
	// does not verify. C2: "Until an operator runs recovery, no build
	// publishes".
	ErrPublishedInvalid = errors.New("publish: the published bundle does not verify: an operator runs a recovery")
	// ErrAlreadyPublished: a first publish found an object.
	ErrAlreadyPublished = errors.New("publish: a bundle is already published, and a first publish writes only where none is")
	// ErrStale: the state built is neither the published state nor an
	// accepted state after it. C2, step 4: "If it is not, the build is
	// stale and stops."
	ErrStale = errors.New("publish: the build is stale: the published bundle was built from a state that is not this one or before it")
	// ErrEpochBehind: the policy directory's epoch is lower than the
	// published one. C2, step 4: "If it is lower, stop."
	ErrEpochBehind = errors.New("publish: the policy directory's epoch is lower than the published bundle's")
	// ErrSerial: the serial would pass 2^53 - 1, or a recovery's serial is
	// not above the published one. C2: "If serial would pass 2^53 - 1, the
	// build stops. The way out is a new epoch."
	ErrSerial = errors.New("publish: no serial can be issued")
	// ErrContention: the location kept changing under the build.
	ErrContention = errors.New("publish: the published bundle changed under every attempt")
)

// Options are what a build needs.
type Options struct {
	// History holds the accepted states; its newest is built.
	History history.History

	// Anchor is the builder's anchor, configured outside the policy
	// directory.
	Anchor signing.Anchor

	// Location is where the bundle is published.
	Location location.Location

	// Key is the bundle key.
	Key ed25519.PrivateKey

	// Mode is the mode, and RecoverAbove the serial a recovery starts
	// above.
	Mode         Mode
	RecoverAbove int64

	// Clock gives issued_at and the time of the release check. Nil means
	// time.Now.
	Clock func() time.Time

	// Attempts is how many times step 1 to 6 run before the build gives up
	// on a location that keeps changing. Zero means 5.
	Attempts int
}

// Result says what was published.
type Result struct {
	Location string
	Mode     Mode

	Epoch    int64
	Serial   int64
	IssuedAt int64
	Size     int // bytes of bundle.json

	SourceID     string
	PolicySerial int64  // of the snapshot in privileged
	Tickets      int    // tickets carried in approvals
	KeyID        string // the bundle key that signed
	KeyNotAfter  int64  // when that key expires, in Unix seconds

	// Lineage is how many entries lineage holds, Reaches the first number
	// of the run a host can follow back to, and Cut whether a limit cut it
	// short. C2: "reports how far back the bundle now reaches".
	Lineage int
	Reaches int64
	Cut     bool

	// Previous is the serial and epoch of the bundle replaced, when one
	// verified.
	Previous *struct{ Epoch, Serial int64 }

	// FollowUps are the follow-up findings of the release check.
	FollowUps []load.Finding

	// Attempts is how many times the steps ran.
	Attempts int
}

// Publish runs the release check and then the publishing steps.
func Publish(ctx context.Context, o Options) (*Result, error) {
	clock := o.Clock
	if clock == nil {
		clock = time.Now
	}
	attempts := o.Attempts
	if attempts == 0 {
		attempts = 5
	}
	switch o.Mode {
	case Normal, FirstPublish:
	case Recovery:
		if o.RecoverAbove < 0 || o.RecoverAbove >= signing.MaxInt {
			return nil, fmt.Errorf("%w: a recovery starts above a serial from 0 to 2^53 - 2", ErrSerial)
		}
	default:
		return nil, fmt.Errorf("publish: unknown mode %d", o.Mode)
	}

	v, err := release.Check(ctx, o.History, o.Anchor, clock())
	if err != nil {
		return nil, err
	}
	defer v.Close()

	for attempt := 1; attempt <= attempts; attempt++ {
		r, err := once(ctx, o, v, clock)
		if errors.Is(err, location.ErrChanged) || (errors.Is(err, location.ErrExists) && o.Mode != FirstPublish) {
			continue // C2, step 6: "start again at step 1"
		}
		if err != nil {
			return nil, err
		}
		r.Attempts = attempt
		r.FollowUps = v.FollowUps
		return r, nil
	}
	return nil, fmt.Errorf("%w: %d attempts at %s", ErrContention, attempts, o.Location)
}

// once runs steps 1 to 6 one time.
func once(ctx context.Context, o Options, v *release.Verified, clock func() time.Time) (*Result, error) {
	head := v.Head()

	// Step 1.
	file, token, err := o.Location.Read(ctx, signing.MaxBundleFile)
	exists := err == nil
	if err != nil && !errors.Is(err, location.ErrNotFound) {
		return nil, err
	}

	// Step 2.
	var pub *Published
	var verifyErr error
	if exists {
		pub, verifyErr = Verify(file, v.Chain, v.Records, o.Anchor.OrgID)
	}

	// Step 4, and the modes.
	r := &Result{Location: o.Location.String(), Mode: o.Mode, Epoch: head.Epoch, SourceID: v.State.ID, PolicySerial: v.Snapshot.PolicySerial}
	if pub != nil {
		r.Previous = &struct{ Epoch, Serial int64 }{pub.Payload.Epoch, pub.Payload.Serial}
	}
	// C2, step 3: an entry stays for 30 days, the longest ttl.login can be,
	// after the last bundle that carried it. A host's window runs from the
	// ttl.login its own checkpoint carries, which may be longer than the
	// head's now.
	lineage := signing.LineageInput{OrgID: o.Anchor.OrgID, Snapshot: v.Privileged.Payload, Keep: signing.MaxTTL}
	switch o.Mode {
	case FirstPublish:
		if exists {
			return nil, fmt.Errorf("%w: %s", ErrAlreadyPublished, o.Location)
		}
		// C2: "its lineage holds every accepted snapshot that the new one is
		// built on, up to the limits. Each entry gets the new bundle's
		// issued_at as last_carried." NextLineage gives that last_carried
		// when there is no published bundle.
		r.Serial = 1
		lineage.Between = v.BuiltOn()
	case Normal:
		switch {
		case !exists:
			return nil, fmt.Errorf("%w: %s", ErrNothingPublished, o.Location)
		case verifyErr != nil:
			return nil, fmt.Errorf("%w: %s: %w", ErrPublishedInvalid, o.Location, verifyErr)
		case head.Epoch < pub.Payload.Epoch:
			return nil, fmt.Errorf("%w: %d, and the published bundle is of epoch %d", ErrEpochBehind, head.Epoch, pub.Payload.Epoch)
		case head.Epoch == pub.Payload.Epoch:
			if pub.Payload.Serial >= signing.MaxInt {
				return nil, fmt.Errorf("%w: the published serial is 2^53 - 1: raise the epoch", ErrSerial)
			}
			r.Serial = pub.Payload.Serial + 1
			between, found, err := since(v, pub)
			if err != nil {
				return nil, err
			}
			if !found {
				return nil, fmt.Errorf("%w: it names %s, and this build is of %s", ErrStale, pub.Payload.SourceID, v.State.ID)
			}
			lineage.Published, lineage.Between = pub.lineage(), between
		default:
			// "If the policy directory's epoch is higher: the new serial is
			// 1 and the state being built is not compared with the
			// published state."
			r.Serial = 1
			fromPublished(v, pub, &lineage)
		}
	case Recovery:
		r.Serial = o.RecoverAbove + 1
		if pub != nil && verifyErr == nil {
			if head.Epoch < pub.Payload.Epoch {
				return nil, fmt.Errorf("%w: %d, and the published bundle is of epoch %d", ErrEpochBehind, head.Epoch, pub.Payload.Epoch)
			}
			if head.Epoch == pub.Payload.Epoch && pub.Payload.Serial > o.RecoverAbove {
				return nil, fmt.Errorf("%w: the published bundle has serial %d, above the %d the recovery starts above", ErrSerial, pub.Payload.Serial, o.RecoverAbove)
			}
			// Step 4 holds in a recovery too: in the same epoch, the state
			// built is the published state or an accepted state after it.
			// A recovery changes the serial, never the order of states.
			if head.Epoch == pub.Payload.Epoch {
				if _, found, err := since(v, pub); err != nil {
					return nil, err
				} else if !found {
					return nil, fmt.Errorf("%w: it names %s, and this build is of %s", ErrStale, pub.Payload.SourceID, v.State.ID)
				}
			}
		}
		// C2: "A recovery starts the same way" as a first publish, "and its
		// entries get the same last_carried": the new bundle's issued_at.
		lineage.Between = v.BuiltOn()
	}

	// The comparisons with the base run after step 2, against the published
	// state (C2, Publishing). A published bundle that is missing or does
	// not verify names no base, and neither does one whose state is not
	// among the accepted states at a higher epoch.
	if pub != nil && verifyErr == nil {
		if err := compare(v, pub); err != nil {
			return nil, err
		}
	}

	// Step 5.
	issuedAt := clock().Unix()
	key, err := bundlekey.Find(o.Key, head.BundleKeys, issuedAt)
	if err != nil {
		return nil, err
	}
	r.KeyID, r.KeyNotAfter, r.IssuedAt = key.ID, key.NotAfter, issuedAt
	p, err := derive.Outer(v.Policy, v.Snapshot)
	if err != nil {
		return nil, err
	}
	p.Serial, p.IssuedAt, p.SourceID, p.AdminsHead, p.Privileged = r.Serial, issuedAt, v.State.ID, head.Hash, v.Privileged
	if p.Approvals, err = liveTickets(v.Policy, head, v.Snapshot, o.Anchor.OrgID, issuedAt); err != nil {
		return nil, err
	}
	r.Tickets = len(p.Approvals)
	// C2, Limits: bundle.json is at most 64 MiB. A bundle over it is
	// refused here, with its largest parts, before anything is signed.
	size, err := release.BundleSize(p, v.Chain)
	if err != nil {
		return nil, err
	}
	if err := size.Check(); err != nil {
		return nil, err
	}

	// The room lineage may take is what the limit on bundle.json leaves.
	empty, err := sign(p, v.Chain, o.Key, key.ID)
	if err != nil {
		return nil, err
	}
	lineage.IssuedAt = issuedAt
	lineage.MaxBytes = lineageRoom(len(empty.file), len(empty.payload))
	if lineage.MaxValues, err = lineageValueRoom(empty.payload); err != nil {
		return nil, err
	}
	next, err := signing.NextLineage(lineage)
	if err != nil {
		return nil, fmt.Errorf("publish: lineage: %w", err)
	}
	p.Lineage = next.Lineage
	r.Lineage, r.Reaches, r.Cut = len(next.Lineage), next.Reaches, next.Cut
	if err := derive.CheckAgainst(p, v.Snapshot); err != nil {
		return nil, fmt.Errorf("publish: the bundle built breaks the outer table: %w", err)
	}
	built, err := sign(p, v.Chain, o.Key, key.ID)
	if err != nil {
		return nil, err
	}
	// The bundle is read back as step 2 will read it on the next build,
	// so that nothing is published that the next build, or a host, would
	// refuse.
	if _, err := Verify(built.file, v.Chain, v.Records, o.Anchor.OrgID); err != nil {
		return nil, fmt.Errorf("publish: the bundle built does not verify: %w", err)
	}
	r.Size = len(built.file)

	// Step 6.
	if exists {
		err = o.Location.Replace(ctx, built.file, token)
	} else {
		err = o.Location.Create(ctx, built.file)
	}
	if err != nil {
		if errors.Is(err, location.ErrExists) && o.Mode == FirstPublish {
			return nil, fmt.Errorf("%w: %w", ErrAlreadyPublished, err)
		}
		return nil, err
	}
	return r, nil
}

// ErrTooManyTickets: more live tickets than a bundle carries. C2, Outer
// bundle: approvals holds "at most 256 well-formed tickets". C1's check of
// the limit on "Tickets in approvals/ that have not expired" keeps a tree
// that passes from getting here.
var ErrTooManyTickets = errors.New("publish: more live tickets than a bundle carries")

// liveTickets returns the tickets of p that a bundle issued at issuedAt
// carries in approvals, sorted by approval_id. C2, "What the builder
// guarantees": "Tickets are written sorted by approval_id. A ticket is left
// out when its expires_at is at or before the bundle's issued_at, when it
// does not pass under the head (its admins_head names an earlier record, or
// its signatures fall short), and when it is revoked."
//
// Each is well-formed (signing.WellFormedTicket), as a host requires of
// every ticket in a bundle; passes rules 1 and 2 under head with orgID, the
// anchor's, as the pinned one (signing.VerifyTicket); expires after
// issuedAt; and is not among the revoked_approvals of s, the snapshot the
// bundle carries.
func liveTickets(p *load.Policy, head *signing.SignedRecord, s *signing.Snapshot, orgID string, issuedAt int64) ([]signing.Envelope, error) {
	type live struct {
		id string
		e  signing.Envelope
	}
	var kept []live
	for _, tf := range p.Tickets {
		t, err := signing.WellFormedTicket(tf.Envelope)
		if err != nil || signing.VerifyTicket(t, tf.Envelope, head, orgID) != nil ||
			t.ExpiresAt <= issuedAt || slices.Contains(s.RevokedApprovals, t.ApprovalID) {
			continue
		}
		kept = append(kept, live{t.ApprovalID, tf.Envelope})
	}
	if len(kept) > outer.MaxApprovals {
		return nil, fmt.Errorf("%w: %d, and the limit is %d", ErrTooManyTickets, len(kept), outer.MaxApprovals)
	}
	slices.SortFunc(kept, func(a, b live) int { return strings.Compare(a.id, b.id) })
	out := make([]signing.Envelope, len(kept))
	for i, k := range kept {
		out[i] = k.e
	}
	return out, nil
}

// since runs check 9's steps from the published state to the one built, and
// returns the snapshots between them. found is false when the published
// state is not an accepted state at or before the one built.
func since(v *release.Verified, pub *Published) ([][]byte, bool, error) {
	published, between, found, err := v.Since(pub.Payload.SourceID)
	if err != nil || !found {
		return nil, found, err
	}
	if !bytes.Equal(published, pub.Payload.Privileged.Payload) {
		return nil, true, fmt.Errorf("publish: the published bundle's snapshot is not the one of the state %s, which its source_id names", pub.Payload.SourceID)
	}
	return between, true, nil
}

// compare runs the comparisons with the published state, when it is an
// accepted state, and stops on a blocking finding.
func compare(v *release.Verified, pub *Published) error {
	findings, found, err := v.Compare(pub.Payload.SourceID)
	if err != nil || !found || !load.Blocked(findings) {
		return err
	}
	var stops []string
	for _, f := range findings {
		if f.Severity == load.Blocking {
			stops = append(stops, f.String())
		}
	}
	return fmt.Errorf("%w: against the published state %s:\n  %s", release.ErrFindings, pub.Payload.SourceID, strings.Join(stops, "\n  "))
}

// fromPublished fills in the lineage of a build at a higher epoch, which is
// not compared with the published state: from the published bundle when its
// state is an accepted state before this one, and as at a first publish when
// it is not. C2 says nothing of lineage at a new epoch; carrying what the
// published bundle carried keeps hosts that hold it able to follow.
func fromPublished(v *release.Verified, pub *Published, in *signing.LineageInput) {
	if between, found, err := since(v, pub); err == nil && found {
		in.Published, in.Between = pub.lineage(), between
		return
	}
	in.Published, in.Between = nil, v.BuiltOn()
}

// built is a signed bundle.
type built struct {
	payload []byte
	file    []byte
}

// sign builds the payload, signs it and writes bundle.json.
func sign(p *outer.Payload, chain []signing.Envelope, key ed25519.PrivateKey, keyID string) (built, error) {
	payload, err := outer.Build(p)
	if err != nil {
		return built{}, fmt.Errorf("publish: the outer payload: %w", err)
	}
	sig, err := signing.SignBundle(key, keyID, payload)
	if err != nil {
		return built{}, fmt.Errorf("publish: sign: %w", err)
	}
	file, err := signing.OuterEnvelope{AdminsChain: chain, Payload: payload, Signatures: []signing.BundleSignature{sig}}.Encode()
	if err != nil {
		return built{}, fmt.Errorf("publish: bundle.json: %w", err)
	}
	return built{payload: payload, file: file}, nil
}

// lineageValueRoom returns how many values the lineage member's value may
// count, given the payload when lineage is empty ("[]", one value), so that
// the payload stays within the limit on values. C2, Limits: "Values in any
// payload: 4,194,304".
func lineageValueRoom(payload []byte) (int, error) {
	obj, err := signing.Decode(payload, signing.Rules{MaxBytes: signing.MaxBundleFile, Unicode: true})
	if err != nil {
		return 0, fmt.Errorf("publish: the outer payload: %w", err)
	}
	return signing.MaxValues - signing.Values(obj) + signing.LineageValues(nil), nil
}

// lineageRoom returns how many bytes the lineage member's value may take,
// given the size of bundle.json and of its payload when lineage is empty
// ("[]"), so that bundle.json stays within its limit. The payload is in
// bundle.json as base64.
func lineageRoom(file, payload int) int {
	b64 := base64.StdEncoding.EncodedLen
	room := signing.MaxBundleFile - file + b64(payload) // for the payload's base64
	most := room / 4 * 3                                // the payload that fits it
	return most - payload + len("[]")
}
