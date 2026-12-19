package daemon_test

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/sshdrop"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// TestReviewAgentH8: a bundle that carries a ticket is no longer refused, so
// a removal reaches a delegated host. A delegated host commits a bundle with
// a well-formed ticket that removes sarah: sarah is locked and torn down. A
// ticket that is not well-formed still rejects the bundle at step 9.
func TestReviewAgentH8(t *testing.T) {
	w := newWorld(t)
	org := w.org
	s1 := org.FirstSnapshot(issued - 86400)
	s2 := org.NextSnapshot(s1, func(s *signing.Snapshot) { verifytest.AddDelegatedHost(s, "dev-1", "dev") })
	w.agent.Config.Anchor = signing.Anchor{OrgID: verifytest.OrgID, Version: 1, RecordHash: org.First().Hash, PolicySerial: 1, SnapshotHash: s1.Hash}.String()
	w.agent.Verifier = verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}
	publish := func(p *outer.Payload) {
		t.Helper()
		if err := os.WriteFile(w.bundle, org.Bundle(p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	publish(org.DelegatedPayload(t, 7, s2, s1))
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if a, ok := w.account("sarah"); !ok || !a.Login {
		t.Fatalf("sarah %+v", a)
	}
	w.fake.Running[10042] = true

	ticket := org.SignTicket(&signing.Ticket{
		Account: "sarah-admin", UID: 25042, Target: signing.TicketTarget{Tag: "inference"},
		MinPolicySerial: 2, IssuedAt: issued, ExpiresAt: issued + 3600,
	})
	removal := func(serial int64) *outer.Payload {
		p := org.DelegatedPayload(t, serial, s2, s1)
		p.Accounts[2].Status = outer.Removed
		p.OwnDotfiles = nil // a removed account has no own dotfiles in a bundle
		p.Accounts[2].Keys = nil
		p.Tags[0].Login = []string{"priya", "tim"}
		p.Tags[0].Delegated.Sudo = []string{"priya", "tim"}
		for i := range p.Groups {
			p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
		}
		p.Approvals = []signing.Envelope{ticket}
		return p
	}

	// A ticket that is not well-formed rejects the bundle at step 9.
	bad := removal(8)
	bad.Approvals[0].Payload = bytes.Replace(bad.Approvals[0].Payload, []byte(`"uid":25042`), []byte(`"uid":10042`), 1)
	publish(bad)
	err := w.tick()
	var rej *verify.Rejection
	if !errors.As(err, &rej) || rej.Step != 9 {
		t.Fatalf("a malformed ticket: %v", err)
	}
	if a, _ := w.account("sarah"); !a.Login {
		t.Fatal("a rejected bundle removed sarah")
	}

	// A well-formed one does not.
	publish(removal(8))
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	st := w.agent.Store.State()
	if st.Checkpoint.Serial != 8 || len(st.Checkpoint.Tickets) != 1 || st.Checkpoint.Tickets[0].Account != "sarah-admin" {
		t.Errorf("checkpoint %+v", st.Checkpoint)
	}
	if a, _ := w.account("sarah"); a.Login || a.Shell != core.LockedShell {
		t.Errorf("sarah %+v", a)
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; ok || w.fake.Running[10042] || len(st.Owed) != 0 {
		t.Errorf("sarah is not torn down: keys %v, running %v, owed %+v", ok, w.fake.Running[10042], st.Owed)
	}
}

// TestReviewAgentM11 (the agent's half): each tick records when it started
// and whether it failed, for bunkhoused tick.
func TestReviewAgentM11(t *testing.T) {
	w := newWorld(t)
	before := time.Now().UnixNano()
	if err := w.tick(); err == nil {
		t.Fatal("a tick with no bundle to fetch")
	}
	tk := w.agent.Store.State().LastTick
	if tk == nil || tk.Started < before || tk.Error == "" {
		t.Fatalf("a failed tick recorded %+v", tk)
	}
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	if tk := w.agent.Store.State().LastTick; tk == nil || tk.Error != "" {
		t.Errorf("a tick that did its work recorded %+v", tk)
	}
}

// TestReviewLoginpathC2: the agent rewrites the sshd drop-in when the
// host's local accounts change, and does not serve a managed account that
// a drop-in it could not rewrite still lists as local.
func TestReviewLoginpathC2(t *testing.T) {
	w := newWorld(t)
	w.agent.SSHD = w.fake
	stale, err := sshdrop.Content([]string{"root", "lou", "sarah"})
	if err != nil {
		t.Fatal(err)
	}
	w.fake.Files[sshdrop.Path] = stale
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if got := sshdrop.Excepted(w.fake.Files[sshdrop.Path]); !slices.Equal(got, []string{"root", "lou"}) {
		t.Errorf("the drop-in lists %v as local", got)
	}
	if !slices.Contains(w.fake.Ops, "reload ssh") {
		t.Errorf("sshd was not reloaded: %v", w.fake.Ops)
	}
	if _, ok := w.account("sarah"); !ok {
		t.Error("sarah is not served once the drop-in no longer lists her")
	}

	// A drop-in that cannot be rewritten keeps its exceptions out of the
	// table.
	w = newWorld(t)
	w.agent.SSHD = w.fake
	w.fake.Files[sshdrop.Path] = stale
	w.fake.SSHDCheck = func(f *fakesystem.Fake) string {
		if !bytes.Equal(f.Files[sshdrop.Path], stale) {
			return "line 1: refused"
		}
		return ""
	}
	w.publish(7, nil)
	if err := w.tick(); err == nil {
		t.Error("a tick that could not rewrite the drop-in passed")
	}
	if !bytes.Equal(w.fake.Files[sshdrop.Path], stale) {
		t.Error("the drop-in that failed its check was left")
	}
	if a, ok := w.account("sarah"); ok && (a.Login || a.Shell != core.LockedShell) {
		t.Errorf("sarah is served as %+v while sshd treats her name as a local account", a)
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; ok {
		t.Error("sarah has keys while sshd treats her name as a local account")
	}
	if _, ok := w.account("tim"); !ok {
		t.Error("tim is not served")
	}
}
