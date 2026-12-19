// Package release is the release check that bunkhouse build runs before it
// builds: C1, "Signing, co-signing and the release check": "The release check
// verifies everything from the anchor. bunkhouse check runs every check
// below, and bunkhouse build runs it first."
//
// It runs as much of it as the code on this branch can:
//
//   - check 1 to 16 as far as packages load and check make them on one state;
//     the comparisons with the base that keep IDs from being bound twice are
//     Verified.Compare, which the build runs against the published state;
//   - check 8: the chain verifies from version 1 (signing.ToolWalk), contains
//     the anchor's record, and admins.yaml matches the last record;
//   - check 9: privileged.sig.json names the last record, verifies against it
//     with quorum.privileged, equals the snapshot derived from the files with
//     each admin account's since taken from the signed file, and is the
//     anchor's snapshot or built on it (signing.TrustFrom), with the
//     snapshots in between taken from earlier accepted states;
//   - follow-up 1: a secret's recipient labels against the expected
//     recipients of the verified snapshot (check.Recipients);
//   - follow-up 4: a ticket in approvals/ that has expired, or that no longer
//     verifies under the last record of the chain.
//
// The other half of check 9 at a build, the steps from the published state to
// this one, needs the published bundle, and is Verified.Since. The
// comparisons with the base that need the signed files or the chain (since,
// check 10, and the tickets of check 14 that are gone) are Verified.Compare.
//
// It also measures the bundle the builder would write (check 15, "The
// bundle: at most 64 MiB"; BundleSize).
package release

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"time"

	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
)

// The ways the release check refuses a state, beyond the errors of the
// signing package it wraps. Test for them with errors.Is.
var (
	// ErrFindings: the state has a blocking finding. C2, Outer bundle: "It
	// never builds from a tree that fails a blocking check (C1)".
	ErrFindings = errors.New("release: the policy directory does not pass bunkhouse check")
	// ErrChain: admins.chain.json cannot be read, does not verify from
	// version 1, or does not contain the anchor's record (check 8).
	ErrChain = errors.New("release: admins.chain.json does not pass the release check")
	// ErrAdminsYAML: admins.yaml does not match the last record of the
	// chain (check 8).
	ErrAdminsYAML = errors.New("release: admins.yaml does not match the last record of admins.chain.json")
	// ErrSnapshot: privileged.sig.json does not name the last record, does
	// not reach its quorum, or does not equal the derivation (check 9).
	ErrSnapshot = errors.New("release: privileged.sig.json does not pass the release check")
	// ErrStep: two accepted states in a row whose snapshots are not one
	// step apart (check 9, "Lineage").
	ErrStep = errors.New("release: an accepted snapshot is not the one before it, or built on it by one link")
	// ErrNotAccepted: the state a published bundle names is not among the
	// accepted states.
	ErrNotAccepted = errors.New("release: the state is not the accepted policy or an earlier accepted state")
)

// Verified is the state to build, once it has passed the release check.
type Verified struct {
	// State is the accepted policy, and Policy its files.
	State  history.State
	Policy *load.Policy

	// FollowUps are the follow-up findings: reported, never a stop.
	FollowUps []load.Finding

	// Chain holds the envelope of each record of admins.chain.json, and
	// Records the records, from version 1 to the head.
	Chain   []signing.Envelope
	Records []*signing.SignedRecord

	// Privileged is the envelope of privileged.sig.json, and Snapshot what
	// it says.
	Privileged signing.Envelope
	Snapshot   *signing.Snapshot

	// Anchor is the anchor it was verified from.
	Anchor signing.Anchor

	states *walker
	now    time.Time // the clock the check ran at
}

// Head returns the last record of the chain.
func (v *Verified) Head() *signing.SignedRecord { return v.Records[len(v.Records)-1] }

// Close releases the walk over the history.
func (v *Verified) Close() { v.states.close() }

// Check runs the release check on the accepted policy of h, from anchor, at
// now. On success the caller closes the result.
func Check(ctx context.Context, h history.History, anchor signing.Anchor, now time.Time) (_ *Verified, err error) {
	w := newWalker(ctx, h)
	defer func() {
		if err != nil {
			w.close()
		}
	}()
	head, ok, err := w.at(0)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("release: the history holds no state")
	}
	v := &Verified{State: head.State, Anchor: anchor, states: w, now: now}

	// C1, check 1 to 16, as far as they run on one state.
	p, findings := load.Load(head.Files)
	findings = append(findings, check.All(p, now)...)
	load.Sort(findings)
	var stops []string
	for _, f := range findings {
		if f.Severity == load.FollowUp {
			v.FollowUps = append(v.FollowUps, f)
		} else {
			stops = append(stops, f.String())
		}
	}
	if len(stops) > 0 {
		return nil, fmt.Errorf("%w:\n  %s", ErrFindings, strings.Join(stops, "\n  "))
	}
	v.Policy = p
	if p.Admins.OrgID.V != anchor.OrgID {
		return nil, fmt.Errorf("%w: admins.yaml is of %s, and the anchor of %s", signing.ErrAnchorOrg, p.Admins.OrgID.V, anchor.OrgID)
	}

	// Check 8: the chain verifies from version 1 and contains the anchor's
	// record; admins.yaml matches the last record.
	file, err := head.Files.ReadFile(signed.ChainFile, signed.MaxChainFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChain, err)
	}
	if v.Chain, err = signed.ReadChain(file); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChain, err)
	}
	if v.Records, err = signing.ToolWalk(v.Chain, now.Unix()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChain, err)
	}
	if err := anchor.CheckChain(v.Records); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChain, err)
	}
	last := v.Head()
	derived, err := derive.Record(p.Admins)
	if err != nil {
		return nil, err
	}
	if !derive.SameRecord(derived, last.AdminsRecord) {
		return nil, fmt.Errorf("%w: version %d", ErrAdminsYAML, last.Version)
	}

	// Check 9: the snapshot names the last record, reaches its quorum under
	// it, equals the derivation, and is the anchor's or built on it.
	if head.SnapshotErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrSnapshot, head.SnapshotErr)
	}
	v.Privileged = head.Snapshot
	if v.Snapshot, err = signing.ParseSnapshot(v.Privileged.Payload); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSnapshot, err)
	}
	s := v.Snapshot
	switch {
	case s.AdminsHead != last.Hash:
		return nil, fmt.Errorf("%w: it names %s in admins_head, and the last record, version %d, is %s", ErrSnapshot, s.AdminsHead, last.Version, last.Hash)
	case s.OrgID != last.OrgID || s.Epoch != last.Epoch:
		return nil, fmt.Errorf("%w: its org_id and epoch are %s and %d, and the last record's %s and %d", ErrSnapshot, s.OrgID, s.Epoch, last.OrgID, last.Epoch)
	}
	if err := quorum(v.Privileged, last.AdminsRecord); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSnapshot, err)
	}
	// C2: bunkhouse check "takes policy_serial, prev, signed_at and each
	// account's since from the signed file, and checks them against the
	// base (C1)". The comparison with the base is Compare's.
	want, err := derive.SnapshotWith(p, last.Hash, nil, derive.SinceRule{Signed: s})
	if err != nil {
		return nil, err
	}
	if !derive.SameContent(want, s) {
		return nil, fmt.Errorf("%w: it differs from the snapshot derived from the files: run bunkhouse sign", ErrSnapshot)
	}
	if err := signing.TrustFrom(anchor, v.Records, s, w.find); err != nil {
		return nil, fmt.Errorf("%w: from the anchor: %w", ErrSnapshot, err)
	}
	v.FollowUps = append(v.FollowUps, deadTickets(p, last, anchor.OrgID, now)...)
	// Follow-up 1, against the snapshot now verified from the anchor: C1,
	// "Host recipients are never taken from machines/enrolled.yaml
	// directly, only from the snapshot after its signatures have been
	// checked from a trusted anchor".
	v.FollowUps = append(v.FollowUps, check.Recipients(p, s)...)
	load.Sort(v.FollowUps)

	// Check 15, the last row: "The bundle: at most 64 MiB", measured as
	// the builder would write it.
	if err := v.measure(); err != nil {
		return nil, err
	}
	return v, nil
}

// measure makes the row of check 15 on the bundle: "bunkhouse check
// measures ... the bundle as the builder would write it". The tickets
// counted are every ticket file that is well-formed, which is at least as
// many as the builder carries.
func (v *Verified) measure() error {
	p, err := derive.Outer(v.Policy, v.Snapshot)
	if err != nil {
		return err
	}
	p.Serial, p.IssuedAt, p.SourceID, p.AdminsHead, p.Privileged = 1, v.now.Unix(), "", v.Head().Hash, v.Privileged
	for _, tf := range v.Policy.Tickets {
		if _, err := signing.WellFormedTicket(tf.Envelope); err == nil {
			p.Approvals = append(p.Approvals, tf.Envelope)
		}
	}
	size, err := BundleSize(p, v.Chain)
	if err != nil {
		return err
	}
	return size.Check()
}

// deadTickets is follow-up 4: "A ticket in approvals/ that has expired, or
// that no longer verifies under the last chain record." C1, "approvals/":
// "the builder leaves it out (C2)". A ticket has expired once now is at or
// past its expires_at (C2, rule 3: "issued_at <= now < expires_at"). A file
// that did not parse has its blocking finding instead.
func deadTickets(p *load.Policy, last *signing.SignedRecord, orgID string, now time.Time) []load.Finding {
	var r load.Report
	for _, tf := range p.Tickets {
		t := tf.Ticket
		if t == nil {
			continue
		}
		if expired(t, now) {
			r.Add(load.FollowUp, 4, tf.Pos, "the ticket %s for %s expired at %s: the builder leaves it out, and the file may be deleted", tf.ID, t.Account, time.Unix(t.ExpiresAt, 0).UTC().Format(time.RFC3339))
			continue
		}
		if err := signing.VerifyTicket(t, tf.Envelope, last, orgID); err != nil {
			r.Add(load.FollowUp, 4, tf.Pos, "the ticket %s for %s no longer verifies under the last record of %s, version %d: the builder leaves it out, and the file may be deleted: %s", tf.ID, t.Account, signed.ChainFile, last.Version, load.Quote(err.Error()))
		}
	}
	return r.Findings
}

// expired reports whether a ticket has expired at now.
func expired(t *signing.Ticket, now time.Time) bool { return now.Unix() >= t.ExpiresAt }

// quorum checks that a snapshot passes as an admin-signed object under r
// with quorum.privileged.
func quorum(e signing.Envelope, r *signing.AdminsRecord) error {
	_, err := signing.VerifyAdminSigned(e.Payload, signing.SnapshotDomain, e.Signatures, signing.Judge{
		Admins: r.Admins,
		Quorum: r.Quorum.Privileged,
		Domain: signing.SnapshotDomain,
	})
	return err
}

// Since returns what the build needs of the accepted states from the one
// named id to the accepted policy: the snapshot of the state id, and the
// payloads of the accepted snapshots between it and the accepted policy's,
// oldest first, neither included. found is false when id is not an accepted
// state at or before the accepted policy.
//
// It checks each step on the way, as check 9 does at a build: "From each
// state to the next, the snapshot is unchanged, has only gained signatures,
// or has as its prev the hash of the previous state's snapshot. Each
// snapshot reached its quorum under the admins record it names." Each record
// a snapshot names must be in the verified chain.
func (v *Verified) Since(id string) (published []byte, between [][]byte, found bool, err error) {
	at := -1
	for i := 0; ; i++ {
		e, ok, err := v.states.at(i)
		if err != nil {
			return nil, nil, false, err
		}
		if !ok {
			return nil, nil, false, nil
		}
		if e.ID == id {
			at = i
			break
		}
	}
	steps := make([]*state, 0, at+1)
	for i := at; i >= 0; i-- {
		e, _, _ := v.states.at(i)
		if e.SnapshotErr != nil {
			return nil, nil, true, fmt.Errorf("%w: the accepted state %s: %s: %w", ErrStep, e.ID, signed.SnapshotFile, e.SnapshotErr)
		}
		steps = append(steps, e)
	}
	prev, err := signing.ParseSnapshot(steps[0].Snapshot.Payload)
	if err != nil {
		return nil, nil, true, fmt.Errorf("%w: the accepted state %s: %w", ErrStep, id, err)
	}
	for _, e := range steps[1:] {
		s, err := signing.ParseSnapshot(e.Snapshot.Payload)
		if err != nil {
			return nil, nil, true, fmt.Errorf("%w: the accepted state %s: %w", ErrStep, e.ID, err)
		}
		if s.Hash == prev.Hash {
			continue // unchanged, or only gained signatures
		}
		if s.Prev != prev.Hash || s.PolicySerial != prev.PolicySerial+1 {
			return nil, nil, true, fmt.Errorf("%w: the accepted state %s has snapshot %d, which does not link to %d, the snapshot of the state before it",
				ErrStep, e.ID, s.PolicySerial, prev.PolicySerial)
		}
		var named *signing.SignedRecord
		for _, r := range v.Records {
			if r.Hash == s.AdminsHead {
				named = r
			}
		}
		if named == nil {
			return nil, nil, true, fmt.Errorf("%w: the accepted state %s has snapshot %d, which names an admins record that is not in the chain", ErrStep, e.ID, s.PolicySerial)
		}
		if err := quorum(e.Snapshot, named.AdminsRecord); err != nil {
			return nil, nil, true, fmt.Errorf("%w: the accepted state %s has snapshot %d: %w", ErrStep, e.ID, s.PolicySerial, err)
		}
		if s.Hash != v.Snapshot.Hash {
			between = append(between, e.Snapshot.Payload)
		}
		prev = s
	}
	if prev.Hash != v.Snapshot.Hash {
		return nil, nil, true, fmt.Errorf("%w: the steps from %s end at snapshot %d, not at the accepted policy's", ErrStep, id, prev.PolicySerial)
	}
	return steps[0].Snapshot.Payload, between, true, nil
}

// Compare makes the comparisons with the base, with the accepted state id as
// the base and the accepted policy as the change: those of the files alone
// (check.AgainstBase), and those that need the signed files or the chain
// (againstSigned). C1: "A build is checked against the published state: the
// state that the source_id of the published bundle names". found is false
// when id is not an accepted state at or before the accepted policy.
func (v *Verified) Compare(id string) (findings []load.Finding, found bool, err error) {
	for i := 0; ; i++ {
		e, ok, err := v.states.at(i)
		if err != nil || !ok {
			return nil, false, err
		}
		if e.ID == id {
			base, baseFindings := load.Load(e.Files)
			findings := check.AgainstBase(base, baseFindings, v.Policy)
			if !load.Blocked(baseFindings) {
				findings = append(findings, v.againstSigned(e, base)...)
			}
			load.Sort(findings)
			return findings, true, nil
		}
	}
}

// againstSigned makes the comparisons with the base e, whose files are base,
// that need the signed snapshots or the chain:
//
//   - Check 9, since: "an account that is also at the base has the same
//     since as there, or, after a reinstatement ..., one that is above the
//     base's policy_serial and not above the snapshot's own. An account that
//     is not at the base has a since above the base's policy_serial and not
//     above the snapshot's own."
//   - Check 10: "A line present at the base is still present, unless the
//     snapshot names a later admins record than the base's snapshot does."
//     Later is further along the verified chain. A base snapshot that names
//     a record the chain does not hold names no earlier one, so its lines
//     stay.
//   - Check 14, a ticket file at the base that is gone: it "was allowed to
//     go: its ID is on a line of approvals/revoked at the base, it names an
//     admins record that is not the last one, or it verifies under the
//     record it names and its expires_at has passed", by the clock the
//     release check ran at.
func (v *Verified) againstSigned(e *state, base *load.Policy) []load.Finding {
	var r load.Report
	at := load.Pos{File: signed.SnapshotFile}
	if e.SnapshotErr != nil {
		r.Block(9, at, "the base's %s cannot be read, so the admin accounts and approvals/revoked cannot be compared with it: %s", signed.SnapshotFile, load.Quote(e.SnapshotErr.Error()))
		return r.Findings
	}
	was, err := signing.ParseSnapshot(e.Snapshot.Payload)
	if err != nil {
		r.Block(9, at, "the base's %s does not parse, so the admin accounts and approvals/revoked cannot be compared with it: %s", signed.SnapshotFile, load.Quote(err.Error()))
		return r.Findings
	}
	s := v.Snapshot

	// Check 9, since.
	since := map[string]int64{}
	for _, a := range was.AdminAccounts {
		since[a.Name] = a.Since
	}
	for _, a := range s.AdminAccounts {
		fresh := a.Since > was.PolicySerial && a.Since <= s.PolicySerial
		old, atBase := since[a.Name]
		switch {
		case atBase && (a.Since == old || fresh):
		case atBase:
			r.Block(9, at, "the admin account %s has since %d, and %d at the base: it keeps the base's since, or after a reinstatement takes one above the base's policy_serial %d and not above the snapshot's own %d", a.Name, a.Since, old, was.PolicySerial, s.PolicySerial)
		case !fresh:
			r.Block(9, at, "the admin account %s is not at the base, and has since %d: a new account's since is above the base's policy_serial %d and not above the snapshot's own %d", a.Name, a.Since, was.PolicySerial, s.PolicySerial)
		}
	}

	// Check 10.
	record := func(h signing.Hash) int {
		for i, rec := range v.Records {
			if rec.Hash == h {
				return i
			}
		}
		return -1
	}
	baseRecord := record(was.AdminsHead)
	later := baseRecord >= 0 && record(s.AdminsHead) > baseRecord
	revokedNow := map[string]bool{}
	for _, l := range v.Policy.Revoked {
		revokedNow[l.V] = true
	}
	revokedAtBase := map[string]bool{}
	for _, l := range base.Revoked {
		revokedAtBase[l.V] = true
		if !revokedNow[l.V] && !later {
			r.Block(10, load.Pos{File: signed.TicketDir + "revoked"}, "%s, line %d at the base, is missing: a revocation lasts as long as the admins record its ticket was signed under, so the line stays until the snapshot names a later admins record than the base's snapshot does", l.V, l.Line)
		}
	}

	// Check 14, the files that are gone.
	present := map[string]bool{}
	for _, tf := range v.Policy.Tickets {
		present[tf.ID] = true
	}
	head := v.Head()
	for _, tf := range base.Tickets {
		if present[tf.ID] || revokedAtBase[tf.ID] {
			continue
		}
		t := tf.Ticket
		if t != nil && t.AdminsHead != head.Hash {
			continue
		}
		verified := t != nil && signing.VerifyTicket(t, tf.Envelope, head, v.Anchor.OrgID) == nil
		switch {
		case verified && expired(t, v.now):
			continue
		case verified:
			r.Block(14, tf.Pos, "the ticket file was deleted while its ticket is live until %s and not revoked: deleting the file is not a revocation; put its approval_id in approvals/revoked instead, or wait until it expires", time.Unix(t.ExpiresAt, 0).UTC().Format(time.RFC3339))
		default:
			r.Block(14, tf.Pos, "the ticket file was deleted: it names the last admins record and does not verify under it, and a file in approvals/ may go only when it is revoked at the base, names an earlier record, or verifies and has expired")
		}
	}
	return r.Findings
}

// BuiltOn returns the accepted snapshots that the accepted policy's snapshot
// is built on, oldest first, as far back as the history holds them. A first
// publish carries them in lineage. C2: "A first publish has no published
// bundle, and its lineage holds every accepted snapshot that the new one is
// built on, up to the limits."
func (v *Verified) BuiltOn() [][]byte {
	var out [][]byte
	cur := v.Snapshot.Link()
	for cur.Prev != (signing.Hash{}) {
		payload, ok := v.states.find(cur.Prev)
		if !ok {
			break
		}
		l, err := signing.ParseLink(payload, v.Snapshot.OrgID)
		if err != nil || l.PolicySerial != cur.PolicySerial-1 {
			break
		}
		out = append(out, payload)
		cur = l
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// state is one accepted state with its signed snapshot, read once.
type state struct {
	history.State
	Snapshot    signing.Envelope
	SnapshotErr error
}

// walker reads the accepted states newest first, as far as it is asked to,
// and keeps what it read.
type walker struct {
	next   func() (history.State, error, bool)
	stop   func()
	states []*state
	byHash map[signing.Hash][]byte
	done   bool
	err    error
}

func newWalker(ctx context.Context, h history.History) *walker {
	next, stop := iter.Pull2(h.States(ctx))
	return &walker{next: next, stop: stop, byHash: map[signing.Hash][]byte{}}
}

func (w *walker) close() { w.stop() }

// at returns the i-th state, counting from the accepted policy at 0, and
// false when the history holds fewer.
func (w *walker) at(i int) (*state, bool, error) {
	for len(w.states) <= i {
		if !w.pull() {
			return nil, false, w.err
		}
	}
	return w.states[i], true, nil
}

// pull reads one more state, and reports whether there was one.
func (w *walker) pull() bool {
	if w.done {
		return false
	}
	s, err, ok := w.next()
	if !ok || err != nil {
		w.done, w.err = true, err
		return false
	}
	e := &state{State: s}
	file, err := s.Files.ReadFile(signed.SnapshotFile, signed.MaxSnapshotFile)
	if err == nil {
		e.Snapshot, err = signed.ReadSnapshot(file)
	}
	e.SnapshotErr = err
	if err == nil {
		h := signing.HashOf(e.Snapshot.Payload)
		if _, seen := w.byHash[h]; !seen {
			w.byHash[h] = e.Snapshot.Payload
		}
	}
	w.states = append(w.states, e)
	return true
}

// find returns the payload of the snapshot whose hash is h, from the
// accepted states, reading further back until it finds it. C2: "Each is
// checked by its hash, so any copy will do."
func (w *walker) find(h signing.Hash) ([]byte, bool) {
	for {
		if payload, ok := w.byHash[h]; ok {
			return payload, true
		}
		if !w.pull() {
			return nil, false
		}
	}
}
