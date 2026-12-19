package daemon_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
)

// The times of C3's examples: Sarah's ticket runs from 09:30:00Z to
// 13:30:00Z on 2026-12-17, and the first bundle is issued at 09:35:00Z.
const (
	at0930 = 1797499800
	at1330 = 1797514200
)

// newProtectedWorld is a world whose host is protected: its one tag,
// inference, lets priya and sarah log in, tim-admin is a standing admin,
// and sarah-admin may have tickets.
func newProtectedWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.snaps.Snapshot = verifytest.ProtectedSnapshot(18, hostKey,
		[]verify.AdminAccount{verifytest.AdminAccount("sarah", 10042, 12), verifytest.AdminAccount("tim", 10001, 2)},
		verify.Tag{Name: "inference", StandingAdmins: []string{"tim-admin"}, AllowedLocalGroups: []string{"render"}})
	w.fake.Files["/etc/group"] = append(w.fake.Files["/etc/group"], "render:x:109:\n"...)
	w.fake.Files["/etc/gshadow"] = append(w.fake.Files["/etc/gshadow"], "render:!::\n"...)
	w.start()
	return w
}

// publishProtected writes a bundle issued at issuedAt with the tickets.
func (w *world) publishProtected(serial, issuedAt int64, tickets ...*signing.Ticket) {
	w.t.Helper()
	w.publish(serial, func(p *outer.Payload) {
		p.IssuedAt = issuedAt
		p.Tags = []outer.Tag{{Name: "inference", Login: []string{"priya", "sarah"},
			LocalGroups: []outer.LocalGroup{{Group: "render", Members: []string{"sarah"}}}}}
		p.Secrets, p.AdminDotfiles, p.Approvals = nil, nil, nil
		for _, t := range tickets {
			p.Approvals = append(p.Approvals, w.org.SignTicket(t))
		}
	})
}

func sarahTicket(from, to int64) *signing.Ticket {
	return &signing.Ticket{Account: "sarah-admin", UID: 25042, Target: signing.TicketTarget{Tag: "inference"},
		MinPolicySerial: 18, IssuedAt: from, ExpiresAt: to}
}

// C3, The window: Sarah's ticket on inf-1. Her sudo rule says
// NOTAFTER=20261217132959Z; at 13:30:00Z the agent locks the entry and ends
// her sessions.
func TestWindowExampleOnTheHost(t *testing.T) {
	w := newProtectedWorld(t)
	w.publishProtected(7, issued, sarahTicket(at0930, at1330))
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if a, ok := w.account("sarah-admin"); !ok || !a.Login || a.UID != 25042 || a.Home != "/var/lib/bunkhouse/admin-homes/sarah-admin" {
		t.Fatalf("sarah-admin %+v", a)
	}
	rule := string(w.fake.Files[system.SudoersDir+"/bunkhouse-sarah-admin"])
	if !strings.Contains(rule, "sarah-admin ALL=(ALL:ALL) NOTAFTER=20261217132959Z NOPASSWD: ALL") {
		t.Errorf("sudo rule %q", rule)
	}
	if k, err := keyfile.Parse(w.fake.Files[keyfile.Dir+"/sarah-admin"]); err != nil || k.Deadline != at1330 {
		t.Errorf("keys %+v %v", k, err)
	}
	if _, ok := w.fake.Files[system.SudoersDir+"/bunkhouse-sarah"]; ok {
		t.Error("sarah, a normal account, has a sudo rule on a protected host")
	}
	for _, op := range []string{"adminhome /var/lib/bunkhouse/admin-homes/sarah-admin", "gpasswd -a sarah render"} {
		if !slices.Contains(w.fake.Ops, op) {
			t.Errorf("no %q in %v", op, w.fake.Ops)
		}
	}
	st := w.agent.Store.State()
	if st.InPlace.AdminSources["sarah-admin"] != (state.AdminSource{UID: 25042, End: at1330}) || len(st.Checkpoint.Tickets) != 1 {
		t.Errorf("admin sources %+v, tickets %+v", st.InPlace.AdminSources, st.Checkpoint.Tickets)
	}

	w.fake.Running[25042] = true
	w.wall = at1330
	w.fake.Ops = nil
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if a, _ := w.account("sarah-admin"); a.Login || a.Shell != core.LockedShell {
		t.Errorf("sarah-admin at 13:30 %+v", a)
	}
	if w.fake.Running[25042] || !slices.Contains(w.fake.Ops, "end 25042") {
		t.Errorf("sarah-admin's sessions are left: %v", w.fake.Ops)
	}
	if _, ok := w.fake.Files[system.SudoersDir+"/bunkhouse-sarah-admin"]; ok {
		t.Error("the sudo rule is left")
	}
}

// C3, At the commit, item 4: sarah-admin is active through a ticket that
// ends at 13:30, and the agent is stopped at 13:00. At 14:00 it starts and
// commits a bundle that makes her a standing admin, before any reconcile has
// run. The commit records a teardown, and the session she left open is ended
// before the standing entry is honoured.
func TestCommitItem4Example(t *testing.T) {
	w := newProtectedWorld(t)
	w.publishProtected(7, issued, sarahTicket(at0930, at1330))
	w.wall = at1330 - 1800
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	w.fake.Running[25042] = true

	// Stopped at 13:00; at 14:00 a bundle makes her standing.
	w.start()
	w.wall = at1330 + 1800
	w.snaps.Snapshot.Tags[0].StandingAdmins = []string{"sarah-admin", "tim-admin"}
	w.publishProtected(8, at1330+1700)
	w.fake.Ops = nil
	w.fake.CrashAt = w.fake.Changes() + 1 // stop right after the commit
	crashed := func() (crashed bool) {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(fakesystem.Crash); !ok {
					panic(r)
				}
				crashed = true
			}
		}()
		w.tick()
		return false
	}()
	w.fake.CrashAt = 0
	if !crashed {
		t.Fatal("the reconcile after the commit made no change")
	}
	st := w.agent.Store.State()
	if st.Checkpoint.Serial != 8 || len(st.Owed) != 1 || st.Owed[0].Name != "sarah-admin" || st.Owed[0].Event != core.EventAdminInactive {
		t.Fatalf("serial %d, owed %+v", st.Checkpoint.Serial, st.Owed)
	}
	if st.InPlace.AdminSources["sarah-admin"].End != 0 {
		t.Errorf("the record was not rewritten from the new checkpoint: %+v", st.InPlace.AdminSources)
	}

	w.start()
	w.fake.Ops = nil
	if err := w.agent.Reconcile(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	end := slices.Index(w.fake.Ops, "end 25042")
	sudo := slices.Index(w.fake.Ops, "sudoers bunkhouse-sarah-admin")
	if end < 0 || sudo < 0 || sudo < end || w.fake.Running[25042] {
		t.Errorf("ops %v", w.fake.Ops)
	}
	if a, _ := w.account("sarah-admin"); !a.Login {
		t.Errorf("sarah-admin under her standing entry %+v", a)
	}
	if st := w.agent.Store.State(); len(st.Owed) != 0 {
		t.Errorf("owed %+v", st.Owed)
	}
}

// "two tickets for one account with a gap between them that the agent slept
// through": the first ends at 13:30, the second starts at 14:30, and the
// agent runs again at 15:00. The session from the first ticket is ended
// before the second is honoured.
func TestTicketGapOnTheHost(t *testing.T) {
	w := newProtectedWorld(t)
	w.publishProtected(7, issued, sarahTicket(at0930, at1330), sarahTicket(at1330+3600, at1330+7200))
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	w.fake.Running[25042] = true
	w.start()
	w.wall = at1330 + 5400
	w.fake.Ops = nil
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	end := slices.Index(w.fake.Ops, "end 25042")
	sudo := slices.Index(w.fake.Ops, "sudoers bunkhouse-sarah-admin")
	if end < 0 || sudo < end || w.fake.Running[25042] {
		t.Errorf("ops %v", w.fake.Ops)
	}
	// Once torn down, the record holds the second ticket, and the next
	// reconcile ends nothing.
	if st := w.agent.Store.State(); st.InPlace.AdminSources["sarah-admin"].End != at1330+7200 {
		t.Errorf("admin sources %+v", st.InPlace.AdminSources)
	}
	w.fake.Running[25042] = true
	w.fake.Ops = nil
	w.wall += 60
	if err := w.agent.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if !w.fake.Running[25042] || slices.Contains(w.fake.Ops, "end 25042") {
		t.Errorf("the second ticket's session was ended: %v", w.fake.Ops)
	}
	// At its end the record leads to one more teardown, and is cleared.
	w.wall = at1330 + 7200
	if err := w.agent.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if st := w.agent.Store.State(); w.fake.Running[25042] || len(st.InPlace.AdminSources) != 1 || len(st.Owed) != 0 {
		t.Errorf("running %v, sources %+v, owed %+v", w.fake.Running, st.InPlace.AdminSources, st.Owed)
	}
}

// "a crash after every durable write ... a crash between commit and
// reconcile with a restart a day later": the commit is the bundle file and
// then state.json. A crash after the first leaves the old checkpoint and a
// stray bundle file; a crash after the second leaves the new checkpoint and
// its owed teardowns. Either way, the restart a day later ends where a run
// without the crash does.
func TestCrashAroundTheCommit(t *testing.T) {
	setup := func(t *testing.T) *world {
		w := newProtectedWorld(t)
		w.publishProtected(7, issued, sarahTicket(at0930, at1330))
		if err := w.tick(); err != nil {
			t.Fatalf("%v\n%s", err, w.log.String())
		}
		w.fake.Running[25042] = true
		w.fake.Running[10042] = true
		// Bundle 8 suspends sarah: her account is removed, so sarah-admin's
		// owner is not active.
		w.wall = issued + 7200
		w.publish(8, func(p *outer.Payload) {
			p.IssuedAt = issued + 7000
			p.Tags = []outer.Tag{{Name: "inference", Login: []string{"priya"}}}
			p.Accounts[2].Status, p.Accounts[2].Keys = outer.Removed, nil
			p.OwnDotfiles = nil // a removed account has no own dotfiles in a bundle
			for i := range p.Groups {
				p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
			}
			p.Secrets, p.AdminDotfiles = nil, nil
			p.Approvals = []signing.Envelope{w.org.SignTicket(sarahTicket(at0930, at1330))}
		})
		return w
	}
	check := func(t *testing.T, w *world) {
		t.Helper()
		st := w.agent.Store.State()
		if st.Checkpoint.Serial != 8 || len(st.Owed) != 0 || st.Holds["sarah-admin"] != 18 {
			t.Errorf("serial %d, owed %+v, holds %v", st.Checkpoint.Serial, st.Owed, st.Holds)
		}
		if w.fake.Running[25042] || w.fake.Running[10042] {
			t.Errorf("running %v", w.fake.Running)
		}
		if a, _ := w.account("sarah-admin"); a.Login || a.Shell != core.LockedShell {
			t.Errorf("sarah-admin %+v", a)
		}
		bundles, _ := filepath.Glob(filepath.Join(w.dir, "bundle-*.json"))
		if len(bundles) != 1 {
			t.Errorf("bundle files %v", bundles)
		}
	}

	t.Run("after the bundle file", func(t *testing.T) {
		w := setup(t)
		b, err := os.ReadFile(w.bundle)
		if err != nil {
			t.Fatal(err)
		}
		// What the crash leaves: the candidate's bundle file, and
		// state.json as it was.
		if err := os.WriteFile(filepath.Join(w.dir, fmt.Sprintf("bundle-%x.json", sha256.Sum256(b))), b, 0o600); err != nil {
			t.Fatal(err)
		}
		w.start()
		w.wall += 86400
		if err := w.agent.Reconcile(); err != nil {
			t.Fatalf("%v\n%s", err, w.log.String())
		}
		if err := w.tick(); err != nil {
			t.Fatalf("%v\n%s", err, w.log.String())
		}
		check(t, w)
	})
	t.Run("after state.json", func(t *testing.T) {
		w := setup(t)
		w.fake.CrashAt = w.fake.Changes() + 1
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(fakesystem.Crash); !ok {
						panic(r)
					}
				}
			}()
			w.tick()
		}()
		w.fake.CrashAt = 0
		if st := w.agent.Store.State(); st.Checkpoint.Serial != 8 || len(st.Owed) != 2 {
			t.Fatalf("after the crash: serial %d, owed %+v", st.Checkpoint.Serial, st.Owed)
		}
		w.start()
		w.wall += 86400
		if err := w.tick(); err != nil {
			t.Fatalf("%v\n%s", err, w.log.String())
		}
		check(t, w)
	})
}

// "a ticket ... before and after a new admins record", with real
// signatures: a ticket signed under the head is honoured; once the bundle
// carries a later admins record, the same ticket fails rule 1 at step 9 and
// is dropped, the account is torn down, and the remembered revocations go
// with the old record. The single admin, tim, signs everything with every
// quorum at 1: his own ticket and the reinstatement work like anyone's.
func TestTicketAcrossAdminsRecord(t *testing.T) {
	w := newWorld(t)
	org := w.org
	s1 := org.FirstSnapshot(issued - 86400)
	other := "apr-0000000000000000000000000z"
	s2 := org.NextSnapshot(s1, func(s *signing.Snapshot) {
		signingtest.AddAdminAccount(s, "sarah", 10042, 2)
		signingtest.AddAdminAccount(s, "tim", 10001, 2)
		signingtest.AddProtectedHost(s, "dev-1", "inference")
		s.RevokedApprovals = []string{other}
	})
	w.agent.Config.Anchor = signing.Anchor{OrgID: verifytest.OrgID, Version: 1, RecordHash: org.First().Hash, PolicySerial: 1, SnapshotHash: s1.Hash}.String()
	w.agent.Verifier = verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}
	publish := func(p *outer.Payload) {
		t.Helper()
		if err := os.WriteFile(w.bundle, org.Bundle(p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mine := org.SignTicket(&signing.Ticket{Account: "tim-admin", UID: 25001, Target: signing.TicketTarget{Tag: "inference"},
		MinPolicySerial: 2, IssuedAt: issued, ExpiresAt: issued + 7200})
	publish(org.ProtectedPayload(t, 7, []string{"sarah", "tim"}, []signing.Envelope{mine}, s2, s1))
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if a, _ := w.account("tim-admin"); !a.Login {
		t.Fatalf("tim-admin under his own ticket %+v", a)
	}
	if st := w.agent.Store.State(); !slices.Equal(st.Revoked, []string{other}) {
		t.Errorf("revoked %v", st.Revoked)
	}
	w.fake.Running[25001] = true

	// A new admins record. The ticket names the old one.
	org.Rotate(issued+60, "build-2", signing.TTL{}, 0)
	s3 := org.NextSnapshot(s2, func(s *signing.Snapshot) { s.RevokedApprovals = nil })
	publish(org.ProtectedPayload(t, 8, []string{"sarah", "tim"}, []signing.Envelope{mine}, s3, s2))
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	st := w.agent.Store.State()
	if len(st.Checkpoint.Tickets) != 0 || !strings.Contains(w.log.String(), "ticket dropped") || st.Revoked != nil {
		t.Errorf("tickets %+v, revoked %v", st.Checkpoint.Tickets, st.Revoked)
	}
	if a, _ := w.account("tim-admin"); a.Login || w.fake.Running[25001] {
		t.Errorf("tim-admin after the new record %+v, running %v", a, w.fake.Running)
	}
}

// The agent reconciles at the end of a ticket it holds, without waiting
// for the next tick: with an hour between ticks, sarah-admin's sessions are
// ended within seconds of the ticket's end.
func TestWakeAtTicketEnd(t *testing.T) {
	w := newProtectedWorld(t)
	base := int64(issued + 3600)
	start := time.Now()
	w.agent.Clock = func() time.Time { return time.Unix(base, 0).Add(time.Since(start)) }
	w.agent.Config.Tick = daemon.Duration(time.Hour)
	w.agent.Config.Jitter = 0
	w.publishProtected(7, issued, sarahTicket(at0930, base+2))
	w.fake.Running[25042] = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan struct{}, 1)
	w.fake.After = func(f *fakesystem.Fake, op string) {
		if op == "end 25042" {
			select {
			case ended <- struct{}{}:
			default:
			}
			cancel()
		}
	}
	done := make(chan error, 1)
	go func() { done <- w.agent.Run(ctx) }()
	select {
	case <-ended:
	case <-time.After(15 * time.Second):
		cancel()
		<-done
		t.Fatalf("the ticket's end did not reconcile\n%s", w.log.String())
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.log.String(), "a ticket starts or ends") {
		t.Errorf("log %s", w.log.String())
	}
}

// R6 on the host: "a host that becomes admin-only while normal accounts
// have sessions". Every normal account is torn down, and no admin account
// is granted before that teardown is done.
func TestBecomesAdminOnlyOnTheHost(t *testing.T) {
	w := newProtectedWorld(t)
	w.publishProtected(7, issued)
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	w.fake.Running[10042] = true
	w.fake.Running[10007] = true
	w.fake.Stubborn[10042] = true
	w.snaps.Snapshot.Tags[0].AdminOnly = true
	w.snaps.Snapshot.Tags[0].AllowedLocalGroups = nil
	w.snaps.Snapshot.Tags[0].StandingAdmins = []string{"sarah-admin", "tim-admin"}
	w.publish(8, func(p *outer.Payload) {
		p.Tags = []outer.Tag{{Name: "inference"}}
		p.Secrets, p.AdminDotfiles, p.Approvals = nil, nil, nil
	})
	w.fake.Ops = nil
	if err := w.tick(); err == nil {
		t.Fatal("a teardown that cannot finish passed")
	}
	st := w.agent.Store.State()
	if len(st.Owed) != 1 || st.Owed[0].UID != 10042 || st.Owed[0].Event != core.EventAdminOnly {
		t.Errorf("owed %+v", st.Owed)
	}
	if _, ok := w.account("sarah-admin"); ok && slices.Contains(w.fake.Ops, "sudoers bunkhouse-sarah-admin") {
		t.Errorf("an admin account was granted while a teardown of event 6 is owed: %v", w.fake.Ops)
	}
	if _, ok := w.account("sarah"); ok {
		t.Error("an admin-only host serves sarah")
	}
	w.fake.Stubborn[10042] = false
	if err := w.agent.Reconcile(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if a, _ := w.account("sarah-admin"); !a.Login || w.fake.Running[10042] || w.fake.Running[10007] {
		t.Errorf("sarah-admin %+v, running %v", a, w.fake.Running)
	}
}
