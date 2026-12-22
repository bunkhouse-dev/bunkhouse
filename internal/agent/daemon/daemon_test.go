package daemon_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/filesource"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

const issued = 1797500100

var hostKey = verifytest.HostKey("dev-1")

// world is one host with its agent, and an organization that publishes
// bundles to a file.
type world struct {
	t      *testing.T
	org    *verifytest.Org
	bundle string
	fake   *fakesystem.Fake
	snaps  *verifytest.Snapshots
	dir    string
	log    bytes.Buffer
	wall   int64
	agent  *daemon.Agent
}

func anchorOf(t *testing.T, org *verifytest.Org, snap *verify.Snapshot) string {
	t.Helper()
	h, err := signing.ParseHash(snap.Hash)
	if err != nil {
		t.Fatal(err)
	}
	return signing.Anchor{OrgID: verifytest.OrgID, Version: org.First().Version, RecordHash: org.First().Hash, PolicySerial: snap.PolicySerial, SnapshotHash: h}.String()
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t:     t,
		org:   verifytest.NewOrg(t, issued-86400),
		fake:  fakesystem.New(),
		snaps: &verifytest.Snapshots{Snapshot: verifytest.C2ExampleSnapshot(hostKey)},
		dir:   filepath.Join(t.TempDir(), "agent"),
		wall:  issued + 3600,
	}
	w.bundle = filepath.Join(t.TempDir(), "bundle.json")
	w.start()
	return w
}

// start starts the agent afresh on the same host and records, as after a
// restart.
func (w *world) start() {
	w.t.Helper()
	cfg, err := daemon.ParseConfig([]byte(`{"anchor":"` + anchorOf(w.t, w.org, w.snaps.Snapshot) + `","host_key":"` + hostKey +
		`","source":{"type":"file","path":"` + w.bundle + `"},"state_dir":"` + w.dir + `","tick":"1ms","jitter":"1ms"}`))
	if err != nil {
		w.t.Fatal(err)
	}
	if w.agent != nil {
		w.agent.Store.Close()
	}
	store, err := state.Create(w.dir, uint32(os.Getuid()))
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { store.Close() })
	w.agent = &daemon.Agent{
		Config:   cfg,
		Source:   filesource.Source{Path: w.bundle},
		Verifier: verify.Verifier{Snapshots: w.snaps, Tickets: verifytest.Tickets{}},
		Sys:      w.fake,
		Store:    store,
		Log:      slog.New(slog.NewTextHandler(&w.log, nil)),
		Clock:    func() time.Time { return time.Unix(w.wall, 0) },
	}
}

// publish writes a bundle of the example, changed by change.
func (w *world) publish(serial int64, change func(p *outer.Payload)) {
	w.t.Helper()
	p := verifytest.C2Example(w.t)
	p.Serial = serial
	if change != nil {
		change(p)
	}
	if err := os.WriteFile(w.bundle, w.org.Bundle(p), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) tick() error {
	w.t.Helper()
	return w.agent.Tick(context.Background())
}

func (w *world) account(name string) (table.Account, bool) {
	w.t.Helper()
	t, err := table.Parse(w.fake.Files[table.Path])
	if err != nil {
		w.t.Fatal(err)
	}
	accounts, _ := t.Accounts()
	for _, a := range accounts {
		if a.Name == name {
			return a, true
		}
	}
	return table.Account{}, false
}

func TestFirstLogin(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	st := w.agent.Store.State()
	if st.Checkpoint == nil || st.Checkpoint.Serial != 7 || st.TimeFloor != issued || st.Kind != verify.Delegated {
		t.Fatalf("state %+v", st)
	}
	if !slices.ContainsFunc(st.Bindings.Accounts, func(b state.Binding) bool { return b.Name == "sarah" && b.ID == 10042 }) {
		t.Errorf("bindings %+v", st.Bindings)
	}
	if a, ok := w.account("sarah"); !ok || !a.Login {
		t.Errorf("sarah %+v", a)
	}
	k, err := keyfile.Parse(w.fake.Files[keyfile.Dir+"/sarah"])
	if err != nil || k.Deadline != issued+verifytest.TTLLogin {
		t.Errorf("sarah's keys %+v %v", k, err)
	}
	if _, ok := w.fake.Files[system.SudoersDir+"/bunkhouse-priya"]; !ok {
		t.Error("no sudo rule for priya")
	}
	if st.LastReconcile != w.wall {
		t.Errorf("last reconcile %d", st.LastReconcile)
	}

	// The same bundle again stops at step 2 and still reconciles.
	w.fake.Ops = nil
	w.wall += verifytest.TTLPrivileged
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(w.fake.Ops, "unsudoers bunkhouse-priya") {
		t.Errorf("no reconcile after the held bundle: %v", w.fake.Ops)
	}
}

func TestRemovalAcrossRestart(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	w.fake.Running[10042] = true

	w.start()
	if err := w.agent.Reconcile(); err != nil {
		t.Fatal(err)
	}
	w.publish(8, func(p *outer.Payload) {
		p.Accounts[2].Status = outer.Removed
		p.OwnDotfiles = nil // a removed account has no own dotfiles in a bundle
		p.Accounts[2].Keys = nil
		p.Tags[0].Login = []string{"priya", "tim"}
		p.Tags[0].Delegated.Sudo = []string{"priya", "tim"}
		for i := range p.Groups {
			p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
		}
	})
	w.fake.Ops = nil
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	if a, _ := w.account("sarah"); a.Login || a.Shell != core.LockedShell {
		t.Errorf("sarah %+v", a)
	}
	want := []string{"unsudoers bunkhouse-sarah", "remove " + keyfile.Dir + "/sarah", "gpasswd -d sarah docker",
		"edit /etc/subuid", "edit /etc/subgid",
		"remove " + accountview.Dir + "/sarah.env", "remove " + accountview.Dir + "/sarah.json",
		"unwrite " + accountview.OwnDir + "/sarah/.vimrc", "write " + accountview.Manifest,
		"replace " + table.Path, "end 10042"}
	if !slices.Equal(w.fake.Ops, want) {
		t.Errorf("ops %v", w.fake.Ops)
	}
	if w.fake.Running[10042] {
		t.Error("sarah's sessions are left")
	}
}

func TestRefusedBundles(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	before := w.agent.Store.State()

	cases := []struct {
		name   string
		setup  func()
		reason string
	}{
		{"an old serial", func() { w.publish(7, func(p *outer.Payload) { p.IssuedAt++ }) }, "serial 7"},
		{"dated ahead", func() { w.publish(9, func(p *outer.Payload) { p.IssuedAt = w.wall + 1000 }) }, "dated ahead"},
		{"behind the lineage", func() {
			w.publish(9, nil)
			w.snaps.Err = verify.ErrBehindLineage
		}, "behind the lineage"},
		{"not a bundle", func() { os.WriteFile(w.bundle, []byte("{}"), 0o644) }, "step 1"},
		{"no file", func() { os.Remove(w.bundle) }, "fetch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w.snaps.Err = nil
			w.log.Reset()
			c.setup()
			err := w.tick()
			if err == nil || !strings.Contains(err.Error()+w.log.String(), c.reason) {
				t.Errorf("got %v\n%s", err, w.log.String())
			}
			after := w.agent.Store.State()
			if after.Checkpoint.Serial != before.Checkpoint.Serial || after.TimeFloor != before.TimeFloor {
				t.Error("a refused bundle changed the checkpoint")
			}
		})
	}
}

func TestAnchor(t *testing.T) {
	// A bundle from another organization fails against the anchor.
	w := newWorld(t)
	other := verifytest.NewOrg(t, issued-3600)
	other.Rotate(issued-1800, "other-1", signing.TTL{}, 0)
	p := verifytest.C2Example(t)
	if err := os.WriteFile(w.bundle, other.Bundle(p), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := w.tick(); err == nil {
		t.Fatal("accepted a bundle off the anchor")
	}
	if w.agent.Store.State().Checkpoint != nil {
		t.Error("committed")
	}

	// Under a rotated head, a host enrolled on the first record follows
	// the chain, and keeps the retired key.
	w.org.Rotate(issued-600, "build-2", signing.TTL{}, 0)
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	st := w.agent.Store.State()
	if st.Checkpoint.HeadVersion != 2 || !slices.Contains(st.RetiredKeys.IDs, "build-1") || len(st.RetiredKeys.Ed25519) != 1 {
		t.Errorf("checkpoint %+v retired %+v", st.Checkpoint, st.RetiredKeys)
	}
	w.start()
	w.publish(8, nil)
	if err := w.tick(); err != nil {
		t.Fatalf("after a restart: %v", err)
	}
}

func TestBrokenRecords(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	if err := w.agent.Store.Update(func(st *state.State) error {
		st.RetiredKeys.Ed25519 = []string{"AAAA"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w.publish(8, nil)
	if err := w.tick(); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Errorf("got %v", err)
	}
	for _, field := range []func(*state.Checkpoint){
		func(c *state.Checkpoint) { c.HeadHash = "x" },
		func(c *state.Checkpoint) { c.PayloadHash = "x" },
		func(c *state.Checkpoint) { c.SnapshotHash = "x" },
		func(c *state.Checkpoint) { c.OrgID = "org-0000000000" },
	} {
		w.start()
		if err := w.agent.Store.Update(func(st *state.State) error {
			st.RetiredKeys = state.RetiredKeys{}
			field(st.Checkpoint)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := w.tick(); err == nil {
			t.Error("a broken checkpoint record passed")
		}
	}
}

// cancelling is a source that ends the context after a number of fetches.
type cancelling struct {
	source.Source
	n      int
	cancel func()
}

func (c *cancelling) Fetch(ctx context.Context, v source.Version) (source.Result, error) {
	c.n--
	if c.n <= 0 {
		c.cancel()
	}
	return c.Source.Fetch(ctx, v)
}

func TestRun(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.agent.Source = &cancelling{Source: w.agent.Source, n: 3, cancel: cancel}
	if err := w.agent.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if st := w.agent.Store.State(); st.Checkpoint == nil || st.LastReconcile == 0 {
		t.Errorf("state %+v", st)
	}

	w.agent.Config.Anchor = "bha1:bad"
	if err := w.agent.Run(ctx); err == nil {
		t.Error("ran with a bad anchor")
	}
	w.start()
	w.agent.Config.Anchor = "bha1:bad"
	if err := w.tick(); err == nil {
		t.Error("ticked with a bad anchor")
	}
}

// A wake ticks at once: with an hour between ticks, the second fetch comes
// from the wake.
func TestWake(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	w.agent.Config.Tick = daemon.Duration(time.Hour)
	w.agent.Config.Jitter = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wake := make(chan struct{})
	w.agent.Wake = wake
	w.agent.Source = &cancelling{Source: w.agent.Source, n: 2, cancel: cancel}
	done := make(chan error)
	go func() { done <- w.agent.Run(ctx) }()
	select {
	case wake <- struct{}{}:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not wait for a wake")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the wake did not tick")
	}
}

// noGetent is a host whose getent fails.
type noGetent struct{ *fakesystem.Fake }

func (noGetent) Getent(string, string, ...string) ([]string, error) {
	return nil, errors.New("no getent")
}

func TestReconcileFails(t *testing.T) {
	w := newWorld(t)
	w.agent.Sys = noGetent{w.fake}
	w.publish(7, nil)
	if err := w.tick(); err == nil || w.agent.Store.State().Checkpoint != nil {
		t.Error("committed without the host's facts")
	}
	if err := w.agent.Reconcile(); err == nil {
		t.Error("reconciled without the host's facts")
	}
	w.agent.Sys = w.fake
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(w.dir, w.agent.Store.State().Checkpoint.Bundle)); err != nil {
		t.Fatal(err)
	}
	w.start()
	if err := w.agent.Reconcile(); err == nil {
		t.Error("reconciled without the checkpoint's bundle")
	}
}

func TestNew(t *testing.T) {
	cfg, err := daemon.ParseConfig([]byte(`{"anchor":"` + testAnchor + `","host_key":"` + hostKey + `","source":{"type":"file","path":"/b"},"state_dir":"` + filepath.Join(t.TempDir(), "agent") + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	// TestReviewAgentH5: the agent does not take records it cannot find
	// for a host that has none; only enrollment makes them.
	if err := os.Mkdir(cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := daemon.New(cfg, uint32(os.Getuid()), slog.New(slog.DiscardHandler)); !errors.Is(err, state.ErrNoRecords) {
		t.Fatalf("an agent with no records: %v", err)
	}
	if s, err := state.Create(cfg.StateDir, uint32(os.Getuid())); err != nil {
		t.Fatal(err)
	} else {
		s.Close()
	}
	a, err := daemon.New(cfg, uint32(os.Getuid()), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	a.Store.Close()
	if _, ok := a.Verifier.Snapshots.(verify.Signed); !ok {
		t.Errorf("verifier %T", a.Verifier.Snapshots)
	}
	if _, ok := a.Verifier.Tickets.(verify.SignedTickets); !ok {
		t.Errorf("ticket verifier %T", a.Verifier.Tickets)
	}
	cfg.StateDir = "/proc/version/state"
	if _, err := daemon.New(cfg, uint32(os.Getuid()), slog.New(slog.DiscardHandler)); err == nil {
		t.Error("a state directory that cannot be")
	}
	cfg.Source.Type = "ftp"
	if _, err := daemon.New(cfg, uint32(os.Getuid()), slog.New(slog.DiscardHandler)); err == nil {
		t.Error("an unknown source")
	}
}

// TestRealSnapshots runs the whole path with nothing stood in for but the
// host: real admin signatures on the chain and the snapshots, a real bundle
// signature, lineage, step 8 by signing, and the reconcile on the fake host.
func TestRealSnapshots(t *testing.T) {
	w := newWorld(t)
	org := w.org
	s1 := org.FirstSnapshot(issued - 86400)
	s2 := org.NextSnapshot(s1, func(s *signing.Snapshot) { verifytest.AddDelegatedHost(s, "dev-1", "dev") })
	s3 := org.NextSnapshot(s2, nil)
	w.agent.Config.Anchor = signing.Anchor{OrgID: verifytest.OrgID, Version: 1, RecordHash: org.First().Hash, PolicySerial: 1, SnapshotHash: s1.Hash}.String()
	w.agent.Verifier = verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}
	publish := func(p *outer.Payload) {
		t.Helper()
		if err := os.WriteFile(w.bundle, org.Bundle(p), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Enrolled on snapshot 1, the host takes 2, built on it.
	publish(org.DelegatedPayload(t, 7, s2, s1))
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	st := w.agent.Store.State()
	if st.Checkpoint.PolicySerial != 2 || st.Checkpoint.SnapshotHash != s2.Hash.String() {
		t.Fatalf("checkpoint %+v", st.Checkpoint)
	}
	for _, name := range []string{"priya", "sarah", "tim"} {
		if a, ok := w.account(name); !ok || !a.Login {
			t.Errorf("%s %+v", name, a)
		}
		k, err := keyfile.Parse(w.fake.Files[keyfile.Dir+"/"+name])
		if err != nil || k.Account != name || k.Deadline != issued+verifytest.TTLLogin || len(k.Keys) == 0 {
			t.Errorf("keys of %s: %+v %v", name, k, err)
		}
	}
	if a, _ := w.account("sarah"); a.UID != 10042 || a.Shell != "/usr/bin/zsh" || a.Home != "/home/sarah" {
		t.Errorf("sarah %+v", a)
	}
	if _, ok := w.account("batch-runner"); ok {
		t.Error("batch-runner has no login on dev and is served")
	}

	// Snapshot 3, with lineage back to 2, removes sarah.
	w.fake.Running[10042] = true
	p := org.DelegatedPayload(t, 8, s3, s1, s2)
	p.Accounts[2].Status = outer.Removed
	p.OwnDotfiles = nil // a removed account has no own dotfiles in a bundle
	p.Accounts[2].Keys = nil
	p.Tags[0].Login = []string{"priya", "tim"}
	p.Tags[0].Delegated.Sudo = []string{"priya", "tim"}
	for i := range p.Groups {
		p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
	}
	publish(p)
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if a, _ := w.account("sarah"); a.Login || a.Shell != core.LockedShell {
		t.Errorf("sarah %+v", a)
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; ok || w.fake.Running[10042] {
		t.Error("sarah keeps her keys or her sessions")
	}

	// The held run is 1 to 3. Another 2, built on 1, is a fork, though it
	// is numbered below the held snapshot; the 2 that 3 is built on is
	// older.
	other2 := org.NextSnapshot(s1, func(s *signing.Snapshot) { verifytest.AddDelegatedHost(s, "dev-2", "dev") })
	publish(org.DelegatedPayload(t, 9, other2, s1))
	w.log.Reset()
	if err := w.tick(); err == nil || !strings.Contains(w.log.String(), "reason=\"policy fork\"") {
		t.Errorf("another 2: %v\n%s", err, w.log.String())
	}
	publish(org.DelegatedPayload(t, 9, s2, s1))
	w.log.Reset()
	if err := w.tick(); err == nil || !strings.Contains(w.log.String(), "reason=older") {
		t.Errorf("the 2 that 3 is built on: %v\n%s", err, w.log.String())
	}

	// A fork of 3 is refused and reported, and the host keeps its own.
	fork := org.NextSnapshot(s2, func(s *signing.Snapshot) { verifytest.AddDelegatedHost(s, "dev-2", "dev") })
	publish(org.DelegatedPayload(t, 9, fork, s1, s2))
	w.log.Reset()
	if err := w.tick(); err == nil || !strings.Contains(w.log.String(), "policy fork") {
		t.Errorf("got %v\n%s", err, w.log.String())
	}
	if st := w.agent.Store.State(); st.Checkpoint.PolicySerial != 3 {
		t.Errorf("checkpoint %+v", st.Checkpoint)
	}

	// The example's ticket names another admins record: it is dropped and
	// reported, and the bundle applied.
	p = org.DelegatedPayload(t, 9, s3, s2)
	p.Approvals = verifytest.C2Example(t).Approvals
	publish(p)
	if err := w.tick(); err != nil || !strings.Contains(w.log.String(), "ticket dropped") {
		t.Errorf("got %v\n%s", err, w.log.String())
	}
	if st := w.agent.Store.State(); st.Checkpoint.Serial != 9 || len(st.Checkpoint.Tickets) != 0 {
		t.Errorf("checkpoint %+v", st.Checkpoint)
	}
}

func TestEnrollFromAnOldBundle(t *testing.T) {
	// C2, Enrollment, step 2: the first bundle must still be inside its
	// privileged window by the host's clock.
	w := newWorld(t)
	w.publish(7, nil)
	w.wall = issued + verifytest.TTLPrivileged
	err := w.tick()
	if err == nil || !strings.Contains(err.Error(), "does not enroll") {
		t.Fatalf("got %v", err)
	}
	if w.agent.Store.State().Checkpoint != nil {
		t.Fatal("committed an old bundle at enrollment")
	}

	// A host's own shorter ttl counts too.
	w.wall = issued + 3600
	w.agent.Config.TTL.Privileged = 3600
	if err := w.tick(); err == nil {
		t.Fatal("enrolled past the host's own privileged window")
	}
	w.agent.Config.TTL.Privileged = 0
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}

	// Once enrolled, an old bundle is not refused for its age: C2, step 7,
	// "A bundle is not rejected for being old."
	w.publish(8, nil)
	w.wall = issued + 2*verifytest.TTLLogin
	w.tick()
	if st := w.agent.Store.State(); st.Checkpoint.Serial != 8 {
		t.Errorf("serial %d", st.Checkpoint.Serial)
	}
}

func TestWithdraw(t *testing.T) {
	// A host that was never managed has nothing to withdraw.
	w := newWorld(t)
	if err := w.agent.Withdraw(); err != nil {
		t.Fatal(err)
	}
	if len(w.fake.Ops) != 0 {
		t.Errorf("ops %v", w.fake.Ops)
	}

	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	w.fake.Running[10042] = true
	w.fake.Ops = nil
	if err := w.agent.Withdraw(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	for name := range w.fake.Files {
		if strings.HasPrefix(name, keyfile.Dir+"/") || strings.HasPrefix(name, system.SudoersDir+"/") {
			t.Errorf("left %s", name)
		}
	}
	if a, ok := w.account("sarah"); !ok || a.Login || a.Shell != core.LockedShell {
		t.Errorf("sarah %+v", a)
	}
	if w.fake.Running[10042] {
		t.Error("sarah's sessions are left")
	}
	// The checkpoint is kept: withdrawing is not a commit.
	if st := w.agent.Store.State(); st.Checkpoint == nil || st.Checkpoint.Serial != 7 {
		t.Error("the checkpoint changed")
	}
}

// TestSudoAskedOnChange: sudo logs every `sudo -l`, so the agent asks it
// only when something it reads has changed (apply.SudoMemo), and once
// after a restart.
func TestSudoAskedOnChange(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	w.start()
	w.fake.SudoAsked = 0
	asks := func(what string, want bool) {
		t.Helper()
		if err := w.agent.Reconcile(); err != nil {
			t.Fatal(err)
		}
		if asked := w.fake.SudoAsked > 0; asked != want {
			t.Errorf("%s: asked sudo %d times", what, w.fake.SudoAsked)
		}
		w.fake.SudoAsked = 0
	}
	asks("after a restart", true)
	asks("nothing changed", false)
	asks("nothing changed, again", false)

	w.fake.Files["/etc/sudoers.d/admins"] = []byte("%admins ALL=(ALL) ALL\n")
	asks("a new drop-in", true)
	asks("nothing changed since", false)
	w.fake.Files["/etc/sudoers.d/admins"] = []byte("%wheel ALL=(ALL) ALL\n")
	asks("a changed drop-in", true)

	w.fake.Files["/etc/sudoers"] = []byte("@includedir /etc/sudoers.local\n#include extra\n")
	asks("a changed /etc/sudoers", true)
	w.fake.Files["/etc/sudoers.local/a"] = []byte("x ALL=(ALL) ALL\n")
	asks("a file in an included directory", true)
	w.fake.Files["/etc/extra"] = []byte("y ALL=(ALL) ALL\n")
	asks("an included file, relative to /etc/sudoers", true)
	asks("nothing changed since", false)

	w.fake.SudoBuild = "another"
	asks("another sudo program", true)
	w.fake.Files["/etc/group"] = append(w.fake.Files["/etc/group"], "admins:x:1001:\n"...)
	asks("a changed /etc/group", true)
	w.wall += 3600
	asks("an hour later", true)
	asks("nothing changed since", false)

	w.fake.Files["/etc/nsswitch.conf"] = []byte("sudoers: files sss\n")
	asks("rules from a directory service", true)
	asks("rules from a directory service, again", true)
	w.fake.Files["/etc/nsswitch.conf"] = []byte("sudoers: files\n")
	asks("only files", true)
	w.fake.Files["/etc/sudoers"] = []byte("@include /etc/sudoers.%h\n")
	asks("an include that names the host", true)
	asks("an include that names the host, again", true)
}

// A held bundle whose file is lost does not keep the host from taking the
// next one. The same bundle fetched again restores it. A newer one is taken,
// and since what the lost one granted is unknown, every active account's
// sessions end once.
func TestLostHeldBundle(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	lose := func() {
		t.Helper()
		w.start()
		held := filepath.Join(w.dir, w.agent.Store.State().Checkpoint.Bundle)
		if err := os.Remove(held); err != nil {
			t.Fatal(err)
		}
	}

	lose()
	if err := w.tick(); err != nil {
		t.Fatalf("the same bundle again: %v\n%s", err, w.log.String())
	}
	if _, err := os.Stat(filepath.Join(w.dir, w.agent.Store.State().Checkpoint.Bundle)); err != nil {
		t.Errorf("the held bundle was not restored: %v", err)
	}

	lose()
	w.fake.Running[10042] = true
	w.publish(8, nil)
	if err := w.tick(); err != nil {
		t.Fatalf("a newer bundle: %v\n%s", err, w.log.String())
	}
	if st := w.agent.Store.State(); st.Checkpoint.Serial != 8 {
		t.Errorf("serial %d", st.Checkpoint.Serial)
	}
	if w.fake.Running[10042] {
		t.Error("sarah's sessions are left")
	}
	if a, ok := w.account("sarah"); !ok || !a.Login {
		t.Errorf("sarah lost her login: %+v", a)
	}
}

// The time to a ticket's start is counted on the wall clock, which the
// timer runs on, even while the wall clock is behind the floor.
func TestUntilBoundaryBehindFloor(t *testing.T) {
	w := newWorld(t)
	w.publish(7, nil)
	if err := w.tick(); err != nil {
		t.Fatal(err)
	}
	if err := w.agent.Store.Update(func(st *state.State) error {
		st.TimeFloor = w.wall + 200
		st.Checkpoint.Tickets = []verify.Ticket{{IssuedAt: w.wall + 210, ExpiresAt: w.wall + 4000}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if d := w.agent.UntilBoundary(); d != 211*time.Second {
		t.Errorf("until the ticket starts: %v, want 3m31s", d)
	}
}
