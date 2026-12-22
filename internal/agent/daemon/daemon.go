package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"time"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/sshdrop"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/paths"
	"bunkhouse.io/internal/signing"
)

// Agent is one host agent: a configuration, where its bundle comes from,
// how it verifies, the host it changes and the records it keeps.
type Agent struct {
	Config   Config
	Source   source.Source
	Verifier verify.Verifier
	Sys      system.System
	Store    *state.Store
	Log      *slog.Logger

	// Clock returns the wall clock. Nil means time.Now.
	Clock func() time.Time

	// SSHD, when not nil, is the host whose sshd drop-in each reconcile
	// keeps in line with the local accounts (refreshDropIn). The daemon
	// sets it to the host itself.
	SSHD sshdrop.Host

	// Wake, when not nil, makes Run tick at once whenever it receives,
	// instead of waiting for the timer: bunkhoused tick sends the running
	// agent a signal that ends up here, so that a removal is applied now
	// and not at the next tick.
	Wake <-chan struct{}

	anchor  signing.Anchor
	version source.Version

	// held is the checkpoint as resolution reads it, parsed once per
	// payload hash.
	held     *core.Checkpoint
	heldHash string

	// sudo remembers the answer of the sudo check between runs, so that
	// sudo is asked, and logs, only when what it reads has changed.
	sudo apply.SudoMemo

	// sshd remembers the last check of condition 7.
	sshd sshdMemo
}

// SSHDRecheck is the longest the agent answers C3, condition 7, from a
// remembered check while nothing it fingerprints has changed.
const SSHDRecheck = time.Hour

// sshdMemo is the last check of condition 7: what sshd read then, when, and
// what failed, or "".
type sshdMemo struct {
	held  bool
	sum   [32]byte
	at    time.Time
	fault string
}

// facts gathers the host's facts, with the agent's memory of the sudo
// check.
func (a *Agent) facts(l apply.Lookups) (core.Facts, error) {
	a.sudo.Now = a.Clock
	return apply.GatherFacts(a.Sys, l, &a.sudo)
}

func (a *Agent) wall() int64 {
	if a.Clock != nil {
		return a.Clock().Unix()
	}
	return time.Now().Unix()
}

// Run reconciles at once, then fetches and reconciles at every tick, until
// ctx ends. C3: "A reconcile runs on every start, on every tick and after
// every commit." A failure is logged and the loop goes on; Run returns only
// when ctx ends, or at once if the configuration cannot be used.
func (a *Agent) Run(ctx context.Context) error {
	anchor, err := signing.ParseAnchor(a.Config.Anchor)
	if err != nil {
		return err
	}
	a.anchor = anchor
	if err := a.Reconcile(); err != nil {
		a.Log.Error("reconcile at start", "error", err)
	}
	for {
		if err := a.Tick(ctx); err != nil && ctx.Err() == nil {
			a.Log.Error("tick", "error", err)
		}
		if !a.wait(ctx) {
			return nil
		}
	}
}

// wait waits for the next tick, a wake or the end of ctx, and reports
// whether to tick. While it waits it also reconciles at each start and end
// of a ticket the checkpoint holds, so that a ticket starts, and the
// sessions of an account whose last ticket ended are ended, within seconds
// and not at the next tick. C3: "A ticket that fails rule 3 only because it
// has not started is honoured when its time comes, with no new bundle
// needed."
func (a *Agent) wait(ctx context.Context) bool {
	timer := time.NewTimer(a.nextTick())
	defer timer.Stop()
	for {
		boundary := time.NewTimer(time.Hour)
		boundary.Stop()
		if d := a.untilBoundary(); d > 0 {
			boundary.Reset(d)
		}
		select {
		case <-ctx.Done():
			boundary.Stop()
			return false
		case <-timer.C:
			boundary.Stop()
			return true
		case <-a.Wake:
			boundary.Stop()
			a.Log.Info("woken: fetching and reconciling now")
			return true
		case <-boundary.C:
			a.Log.Info("a ticket starts or ends: reconciling now")
			if err := a.Reconcile(); err != nil {
				a.Log.Error("reconcile", "error", err)
			}
		}
	}
}

// boundarySlack is how long after a ticket's start or end the agent
// reconciles, so that now, in whole seconds, has reached it.
const boundarySlack = time.Second

// untilBoundary returns how long until the next start or end of a ticket
// that the checkpoint holds, or 0 when there is none ahead.
func (a *Agent) untilBoundary() time.Duration {
	st := a.Store.State()
	if st.Checkpoint == nil {
		return 0
	}
	now := max(a.wall(), st.TimeFloor)
	var next int64
	for _, t := range st.Checkpoint.Tickets {
		for _, at := range []int64{t.IssuedAt, t.ExpiresAt} {
			if at > now && (next == 0 || at < next) {
				next = at
			}
		}
	}
	if next == 0 {
		return 0
	}
	// The timer runs on the wall clock, which may be behind the floor:
	// next-now would then come round again and again until it caught up.
	return time.Duration(next-a.wall())*time.Second + boundarySlack
}

// nextTick is the tick with up to Jitter added, so that a fleet of hosts
// does not fetch at the same second.
func (a *Agent) nextTick() time.Duration {
	d := time.Duration(a.Config.Tick)
	if j := time.Duration(a.Config.Jitter); j > 0 {
		d += rand.N(j)
	}
	return d
}

// Tick fetches the bundle, verifies it, commits it if it passes, and then
// reconciles, whatever the fetch and verification came to. It records when
// it started and how it ended (state.Tick), which bunkhoused tick waits for.
func (a *Agent) Tick(ctx context.Context) (err error) {
	started := time.Now()
	defer func() { a.recordTick(started, err) }()
	if a.anchor.OrgID == "" {
		anchor, err := signing.ParseAnchor(a.Config.Anchor)
		if err != nil {
			return err
		}
		a.anchor = anchor
	}
	offerErr := a.offer(ctx)
	if offerErr != nil {
		a.Log.Warn("no new bundle", "error", offerErr)
	}
	return errors.Join(offerErr, a.Reconcile())
}

// maxTickError is the most of a tick's error that is recorded.
const maxTickError = 2000

// recordTick records the end of a tick. A failure to record it is logged:
// it costs bunkhoused tick its answer, and nothing else.
func (a *Agent) recordTick(started time.Time, tickErr error) {
	t := &state.Tick{Started: started.UnixNano()}
	if tickErr != nil {
		t.Error = tickErr.Error()
		if len(t.Error) > maxTickError {
			t.Error = t.Error[:maxTickError] + "..."
		}
	}
	if err := a.Store.Update(func(st *state.State) error { st.LastTick = t; return nil }); err != nil {
		a.Log.Error("record the tick", "error", err)
	}
}

// offer fetches a bundle and runs C2's steps 1 to 12 on it.
func (a *Agent) offer(ctx context.Context) error {
	r, err := a.Source.Fetch(ctx, a.version)
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	if r.NotModified {
		return nil
	}

	st := a.Store.State()
	vst, err := a.verifyState(st)
	if err != nil {
		return err
	}
	wall := a.wall()
	now := max(wall, st.TimeFloor)
	cand, err := a.Verifier.Verify(r.Bundle, vst, wall, now)
	if errors.Is(err, verify.ErrAlreadyHeld) {
		// The fetched payload hashes to the checkpoint's, so it is the
		// held bundle: one whose file cannot be read is restored from it.
		if _, cerr := a.checkpoint(st); cerr != nil {
			if err := a.Store.Commit(r.Bundle, func(*state.State) error { return nil }); err != nil {
				return fmt.Errorf("restore the held bundle: %w", err)
			}
			a.Log.Warn("the held bundle could not be read, and was restored from the same bundle fetched again", "error", cerr)
		}
		a.version = r.Version
		return nil
	}
	if err != nil {
		var rej *verify.Rejection
		if errors.As(err, &rej) && rej.Reason != verify.Rejected {
			// C3, Time: "The agent reports every bundle it refuses
			// for its date"; C2 has the three failures of step 8
			// reported apart.
			a.Log.Error("bundle refused", "step", rej.Step, "reason", rej.Reason.String(), "error", rej.Err)
		}
		return err
	}

	if st.Checkpoint == nil {
		// C2, Enrollment, step 2: "It also requires issued_at +
		// ttl.privileged to be later than the host's clock. A host with a
		// wrong clock, or offered an old bundle, does not enroll." The
		// host's own ttl counts when it is shorter (C3, Deadlines).
		ttl := cand.Head.TTL.Privileged
		if l := a.Config.TTL.Privileged; l > 0 && l < ttl {
			ttl = l
		}
		if end := cand.Payload.IssuedAt + ttl; end <= wall {
			return fmt.Errorf("enrollment: the bundle's privileged window ended at %s, before this host's clock, %s: a host does not enroll from an old bundle, or with its clock wrong",
				time.Unix(end, 0).UTC().Format(time.RFC3339), time.Unix(wall, 0).UTC().Format(time.RFC3339))
		}
	}

	// Step 11: resolve under the checkpoint and under the candidate, with
	// the facts of both, for the teardowns the change creates.
	old, unreadable := a.checkpoint(st)
	next := &core.Checkpoint{
		Payload:  cand.Payload,
		Snapshot: cand.Snapshot,
		IssuedAt: cand.Payload.IssuedAt,
		TTL:      state.TTL{Login: cand.Head.TTL.Login, Privileged: cand.Head.TTL.Privileged},
		Tickets:  cand.Tickets,
	}
	var oldPayload *outer.Payload
	var oldSnapshot *verify.Snapshot
	if old != nil {
		oldPayload, oldSnapshot = old.Payload, old.Snapshot
	}
	lookups := apply.LookupsFor(next.Payload, next.Snapshot, st.Bindings)
	more := apply.LookupsFor(oldPayload, oldSnapshot, st.Bindings)
	lookups.Accounts = append(lookups.Accounts, more.Accounts...)
	lookups.Groups = append(lookups.Groups, more.Groups...)
	facts, err := a.facts(lookups)
	if err != nil {
		return fmt.Errorf("gather the host's facts: %w", err)
	}
	floor := max(st.TimeFloor, next.IssuedAt)
	oldPlan := core.Resolve(a.input(st, old, facts, wall, st.TimeFloor))

	// C3, At the commit, item 2: "The bindings, revocations, holds and
	// retired keys it brings are added." The new resolution is made with
	// the holds and revocations the commit stores. Revocations go with the
	// admins record: the set is emptied first when the bundle's head is a
	// later record than the pinned one.
	holds := core.NextHolds(st.Holds, next.Snapshot, next.Payload)
	laterHead := st.Checkpoint != nil && cand.Head.Version > st.Checkpoint.HeadVersion
	revoked := core.NextRevoked(st.Revoked, laterHead, next.Snapshot)
	in := a.input(st, next, facts, wall, floor)
	in.Commit = true
	in.Holds, in.Revoked = holds, revoked
	newPlan := core.Resolve(in)
	owed := core.Teardowns(oldPlan, newPlan, newPlan.Now)
	if unreadable != nil {
		// What the held bundle granted cannot be known, so neither can
		// what this change takes away. Every account the table serves as
		// active is torn down once, which ends its sessions; one the new
		// plan keeps active keeps its login.
		owed = unknownChange(st.InPlace.Table, owed, newPlan.Now)
		a.Log.Warn("the held bundle cannot be read; every active account's sessions end once", "error", unreadable)
	}

	// Step 12: commit, in one atomic, durable step (C3, "At the commit").
	err = a.Store.Commit(cand.Bundle, func(s *state.State) error {
		s.Checkpoint = &state.Checkpoint{
			OrgID:        cand.Head.OrgID,
			HeadVersion:  cand.Head.Version,
			HeadHash:     cand.Head.Hash.String(),
			Epoch:        cand.Payload.Epoch,
			Serial:       cand.Payload.Serial,
			IssuedAt:     cand.Payload.IssuedAt,
			PayloadHash:  cand.PayloadHash.String(),
			PolicySerial: cand.Snapshot.PolicySerial,
			SnapshotHash: cand.Snapshot.Hash,
			SignedAt:     cand.Snapshot.SignedAt,
			TTL:          next.TTL,
			Snapshot:     *cand.Snapshot,
			Tickets:      cand.Tickets,
		}
		s.TimeFloor = max(s.TimeFloor, cand.Payload.IssuedAt)
		for _, b := range newPlan.Bind.Accounts {
			s.Bindings.AddAccount(b.Name, b.ID)
		}
		for _, b := range newPlan.Bind.Groups {
			s.Bindings.AddGroup(b.Name, b.ID)
		}
		for _, b := range newPlan.Bind.SubIDs {
			s.Bindings.AddSubID(b.UID, b.Start)
		}
		s.RetiredKeys = retiredRecord(cand.Retired)
		s.Holds, s.Revoked = holds, revoked
		// R5: the kind the host is first managed under is recorded, and
		// never one other than the kind it was enrolled with.
		if s.Kind == "" && newPlan.Kind != "" && (s.EnrolledKind == "" || s.EnrolledKind == newPlan.Kind) {
			s.Kind = newPlan.Kind
		}
		for _, t := range owed {
			s.AddOwed(t)
		}
		// Item 4: "For each admin account the host has recorded as
		// active: if the recorded end of its sources is at or before now,
		// a teardown is added to the owed teardowns. Then the record is
		// rewritten from the new checkpoint. now is read here after item
		// 1 has raised the floor."
		now := max(a.wall(), s.TimeFloor)
		for _, name := range slices.Sorted(maps.Keys(s.InPlace.AdminSources)) {
			rec := s.InPlace.AdminSources[name]
			if rec.End != 0 && rec.End <= now {
				s.AddOwed(state.Teardown{Name: name, UID: rec.UID, Since: now, Event: core.EventAdminInactive,
					Reason: "its sources ended at " + time.Unix(rec.End, 0).UTC().Format(time.RFC3339)})
			}
		}
		s.InPlace.AdminSources = newPlan.AdminSources
		return nil
	})
	if err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	a.version = r.Version
	// C2, Approval ticket: a ticket that fails rule 1 or 2 "is dropped and
	// reported, and the rest of the bundle is unaffected."
	for _, d := range cand.Dropped {
		a.Log.Warn("ticket dropped", "error", d)
	}
	a.Log.Info("bundle accepted", "serial", cand.Payload.Serial, "epoch", cand.Payload.Epoch, "issued_at", cand.Payload.IssuedAt,
		"policy_serial", cand.Snapshot.PolicySerial, "key", cand.KeyID, "teardowns", len(owed))
	return nil
}

// Reconcile resolves the checkpoint with the host's facts and carries the
// plan out (C3, "Order within a reconcile").
func (a *Agent) Reconcile() error {
	return a.reconcile(a.Config.HostKey, true)
}

// Withdraw resolves the checkpoint as for a host that no signed host list
// names, and carries that plan out. R5: "If it managed something before, it
// withdraws all of it: every sudo rule, key and secret is removed and every
// account becomes a locked entry and is torn down." Unenrolling does this
// first. A host that was never managed has nothing to withdraw.
func (a *Agent) Withdraw() error {
	return a.reconcile("", false)
}

// reconcile resolves and applies once, and with again once more when the
// first pass served an account that sudo was not asked about.
func (a *Agent) reconcile(hostKey string, again bool) error {
	st := a.Store.State()
	cp, err := a.checkpoint(st)
	if err != nil {
		return err
	}
	var p *outer.Payload
	var snap *verify.Snapshot
	if cp != nil {
		p, snap = cp.Payload, cp.Snapshot
	}
	// The drop-in first, so that a name it no longer lists as local is
	// held to its policy keys before the table serves it.
	var sshLocal []string
	var dropErr error
	sshFault := ""
	if hostKey != "" && a.SSHD != nil {
		if sshLocal, dropErr = a.refreshDropIn(st); dropErr != nil {
			dropErr = fmt.Errorf("the sshd drop-in: %w", dropErr)
			a.Log.Error("reconcile", "error", dropErr)
		}
		sshFault = a.checkSSHD(st, dropErr)
	}
	facts, err := a.facts(apply.LookupsFor(p, snap, st.Bindings))
	if err != nil {
		return errors.Join(dropErr, fmt.Errorf("gather the host's facts: %w", err))
	}
	facts.SSHLocal = sshLocal
	facts.SSHFault = sshFault
	in := a.input(st, cp, facts, a.wall(), st.TimeFloor)
	in.HostKey = hostKey
	plan := core.Resolve(in)
	r := apply.Reconciler{Sys: a.Sys, Store: a.Store, Log: a.Log}
	err = r.Reconcile(plan)
	if again && hostKey != "" && servesUnasked(plan, facts) {
		// C3, condition 3: sudo is asked about the accounts of the table
		// on disk, so an account served for the first time is asked about
		// at once, in a second pass, and not at the next tick.
		return errors.Join(dropErr, err, a.reconcile(hostKey, false))
	}
	return errors.Join(dropErr, err)
}

// servesUnasked reports whether the plan serves an account that the sudo
// check of the facts did not ask about.
func servesUnasked(plan core.Plan, facts core.Facts) bool {
	for _, acct := range plan.Table.Accounts {
		if !slices.Contains(facts.SudoAsked, acct.Name) {
			return true
		}
	}
	return false
}

// checkSSHD returns why condition 7 fails, or "". A drop-in that could not
// be written or checked fails it. Else the effective configuration is
// checked again whenever what sshd reads has changed, and at least once an
// hour, not only when the agent rewrites its drop-in.
func (a *Agent) checkSSHD(st state.State, dropErr error) string {
	if dropErr != nil {
		a.sshd = sshdMemo{}
		return dropErr.Error() + ". Fix: make sshd's configuration hold managed names to the key lookup, then restart bunkhoused"
	}
	local, logins, err := sshdrop.LocalAccounts(a.SSHD)
	if err != nil {
		return "cannot read the local accounts: " + err.Error()
	}
	c := sshdrop.Check{Local: local, Logins: logins, Addrs: slices.Clone(sshdrop.ProbeAddrs)}
	if t := st.InPlace.Table; t != nil {
		for _, acct := range t.Accounts {
			if len(c.Managed) < 20 {
				c.Managed = append(c.Managed, acct.Name)
			}
		}
	}
	sum := sshdrop.Fingerprint(a.SSHD, c)
	now := time.Now()
	if a.Clock != nil {
		now = a.Clock()
	}
	m := a.sshd
	if m.held && m.sum == sum && !now.Before(m.at) && now.Sub(m.at) < SSHDRecheck {
		return m.fault
	}
	fault := ""
	if err := sshdrop.Verify(a.SSHD, c); err != nil {
		fault = err.Error() + ". Fix: remove the earlier Match block or file that sets it, so that sshd -T shows the key lookup for a managed name"
		a.Log.Error("C3, condition 7 fails: no keys are published", "error", err)
	}
	a.sshd = sshdMemo{held: true, sum: sum, at: now, fault: fault}
	return fault
}

// refreshDropIn rewrites the sshd drop-in when the local accounts are not
// the ones it lists, or it is missing. C3, condition 7: "The exceptions are
// the accounts in the host's local files, and the agent rewrites the list
// when those files change." It is written and checked as enrollment does
// (sshdrop.Install), with the accounts the table serves among the names
// checked. It returns the names the drop-in on disk lists as local
// afterwards, whether or not the rewrite succeeded.
func (a *Agent) refreshDropIn(st state.State) ([]string, error) {
	old, err := a.SSHD.ReadFile(sshdrop.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	onDisk := sshdrop.Excepted(old)
	local, logins, err := sshdrop.LocalAccounts(a.SSHD)
	if err != nil {
		return onDisk, err
	}
	if want, err := sshdrop.Content(local); err != nil {
		return onDisk, err
	} else if bytes.Equal(old, want) {
		return onDisk, nil
	}
	c := sshdrop.Check{Local: local, Logins: logins, Addrs: slices.Clone(sshdrop.ProbeAddrs)}
	if t := st.InPlace.Table; t != nil {
		for _, acct := range t.Accounts {
			if len(c.Managed) < 20 {
				c.Managed = append(c.Managed, acct.Name)
			}
		}
	}
	_, installErr := sshdrop.Install(a.SSHD, c)
	if installErr == nil {
		a.Log.Info("rewrote the sshd drop-in for the local accounts", "local", local)
	}
	now, err := a.SSHD.ReadFile(sshdrop.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return onDisk, errors.Join(installErr, err)
	}
	return sshdrop.Excepted(now), installErr
}

func (a *Agent) input(st state.State, cp *core.Checkpoint, facts core.Facts, wall, floor int64) core.Input {
	return core.Input{
		Checkpoint:   cp,
		HostKey:      a.Config.HostKey,
		Kind:         st.Kind,
		EnrolledKind: st.EnrolledKind,
		Bindings:     st.Bindings,
		InPlace:      st.InPlace,
		Facts:        facts,
		Wall:         wall,
		Floor:        floor,
		LocalTTL:     state.TTL{Login: a.Config.TTL.Login, Privileged: a.Config.TTL.Privileged},
		Holds:        st.Holds,
		Revoked:      st.Revoked,
	}
}

// unknownChange adds a teardown, after owed, for each account that table
// serves as active and owed does not already tear down: a commit whose
// held bundle cannot be read does not know what the change takes away.
func unknownChange(table *state.Table, owed []state.Teardown, now int64) []state.Teardown {
	if table == nil {
		return owed
	}
	for _, acct := range table.Accounts {
		if acct.Locked || slices.ContainsFunc(owed, func(t state.Teardown) bool { return t.Name == acct.Name }) {
			continue
		}
		owed = append(owed, state.Teardown{Name: acct.Name, UID: acct.UID, Since: now, Event: core.EventSensitive,
			Reason: "the held bundle could not be read, so what the new one takes away is not known"})
	}
	return owed
}

// checkpoint returns the checkpoint as resolution reads it, or nil before
// the first commit. The bundle is read back from the store, which checks
// its hash, and its payload parsed again.
func (a *Agent) checkpoint(st state.State) (*core.Checkpoint, error) {
	if st.Checkpoint == nil {
		return nil, nil
	}
	if a.held != nil && a.heldHash == st.Checkpoint.PayloadHash {
		return a.held, nil
	}
	b, err := a.Store.Bundle()
	if err != nil {
		return nil, fmt.Errorf("read the checkpoint: %w", err)
	}
	env, err := signing.ParseOuterEnvelope(b)
	if err != nil {
		return nil, fmt.Errorf("read the checkpoint: %w", err)
	}
	if got := signing.HashOf(env.Payload).String(); got != st.Checkpoint.PayloadHash {
		return nil, fmt.Errorf("read the checkpoint: its payload hash is %s, not %s", got, st.Checkpoint.PayloadHash)
	}
	p, err := outer.Parse(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("read the checkpoint: %w", err)
	}
	snap := st.Checkpoint.Snapshot
	if snap.Legacy() {
		if snap, err = rederive(p, st.Checkpoint.SnapshotHash); err != nil {
			return nil, fmt.Errorf("read the checkpoint: %w", err)
		}
	}
	a.held = &core.Checkpoint{Payload: p, Snapshot: &snap, IssuedAt: st.Checkpoint.IssuedAt, TTL: st.Checkpoint.TTL, Tickets: st.Checkpoint.Tickets}
	a.heldHash = st.Checkpoint.PayloadHash
	return a.held, nil
}

// rederive returns what the host takes from the snapshot in the
// checkpoint's own bundle, for a checkpoint stored when the host kept only
// the names of the snapshot's secrets (verify.Snapshot.Legacy). The bundle
// passed step 8 when it was committed and the store checked its hash, so its
// privileged snapshot is the one the checkpoint holds: rederive parses it
// and checks that its hash is the stored snapshot_hash. An upgraded host
// needs no new bundle to know who reads each secret.
func rederive(p *outer.Payload, want string) (verify.Snapshot, error) {
	if got := signing.HashOf(p.Privileged.Payload).String(); got != want {
		return verify.Snapshot{}, fmt.Errorf("the snapshot of the bundle is %s, not %s", got, want)
	}
	s, err := signing.ParseSnapshot(p.Privileged.Payload)
	if err != nil {
		return verify.Snapshot{}, err
	}
	return *verify.FromSigning(s), nil
}

// verifyState is what verification reads of the records. Before the first
// commit the anchor stands in for the pin and the held snapshot. C2,
// Enrollment: the host verifies "using the anchor's record in place of a
// pinned record".
func (a *Agent) verifyState(st state.State) (verify.State, error) {
	retired, err := retiredSet(st.RetiredKeys)
	if err != nil {
		return verify.State{}, err
	}
	vs := verify.State{Retired: retired}
	cp := st.Checkpoint
	if cp == nil {
		vs.Pin = a.anchor.Pin()
		vs.Held = verify.Held{Hash: a.anchor.SnapshotHash, PolicySerial: a.anchor.PolicySerial}
		return vs, nil
	}
	if cp.OrgID != a.anchor.OrgID {
		return verify.State{}, fmt.Errorf("the checkpoint is of %s and the anchor of %s", cp.OrgID, a.anchor.OrgID)
	}
	head, err := signing.ParseHash(cp.HeadHash)
	if err != nil {
		return verify.State{}, fmt.Errorf("the checkpoint's head: %w", err)
	}
	payload, err := signing.ParseHash(cp.PayloadHash)
	if err != nil {
		return verify.State{}, fmt.Errorf("the checkpoint's payload hash: %w", err)
	}
	snap, err := signing.ParseHash(cp.SnapshotHash)
	if err != nil {
		return verify.State{}, fmt.Errorf("the checkpoint's snapshot hash: %w", err)
	}
	vs.Pin = signing.Pin{OrgID: cp.OrgID, Version: cp.HeadVersion, Hash: head}
	vs.HasCheckpoint = true
	vs.PayloadHash = payload
	vs.Epoch = cp.Epoch
	vs.Serial = cp.Serial
	vs.Held = verify.Held{Hash: snap, PolicySerial: cp.PolicySerial}

	// The held run tells an older snapshot from a policy fork. C2, step 8:
	// "The held run is the run of the held bundle, worked out the same
	// way." It decides only which rejection is reported, so a checkpoint
	// whose run cannot be read, or whose bundle cannot be read at all,
	// leaves the held snapshot alone to stand for it. A bundle file that
	// is lost or damaged must not keep the host from taking the next one,
	// which replaces it.
	held, err := a.checkpoint(st)
	if err != nil {
		a.Log.Warn("the held bundle cannot be read; lower snapshots are reported as older until a new bundle replaces it", "error", err)
		return vs, nil
	}
	if vs.Held.Run, err = verify.RunOf(held.Payload, cp.OrgID); err != nil {
		a.Log.Warn("the held run cannot be read; lower snapshots are reported as older", "error", err)
		vs.Held.Run = nil
	}
	return vs, nil
}

// retiredSet reads the retired bundle keys of the records.
func retiredSet(r state.RetiredKeys) (signing.RetiredKeys, error) {
	var s signing.RetiredKeys
	for _, id := range r.IDs {
		s.AddID(id)
	}
	for _, k := range r.Ed25519 {
		b, err := signing.DecodeBase64(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return signing.RetiredKeys{}, fmt.Errorf("a retired bundle key in the records is not an Ed25519 key")
		}
		s.AddKey(b)
	}
	return s, nil
}

// retiredRecord writes the retired bundle keys for the records.
func retiredRecord(s signing.RetiredKeys) state.RetiredKeys {
	var r state.RetiredKeys
	r.IDs = s.IDs()
	for _, k := range s.Keys() {
		r.Ed25519 = append(r.Ed25519, signing.EncodeBase64(k))
	}
	return r
}

// New returns the agent of a configuration on the real host: the
// configured source, the host itself, and the records in the state
// directory, which owner must own (0 in production), with the verification
// this build has.
func New(cfg Config, owner uint32, log *slog.Logger) (*Agent, error) {
	src, err := cfg.NewSource(0)
	if err != nil {
		return nil, err
	}
	store, err := state.Open(cfg.StateDir, owner)
	if err != nil {
		return nil, err
	}
	host := system.Host{Root: paths.SystemRoot(), Run: system.Exec}
	return &Agent{
		Config: cfg,
		Source: src,
		// Steps 8 and 9 are signing's.
		Verifier: verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}},
		Sys:      host,
		SSHD:     host,
		Store:    store,
		Log:      log,
	}, nil
}
