package apply_test

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/bundle/outer"
)

const issued = 1797500100

var hostKey = verifytest.HostKey("dev-1")

// host is a fake host with a state directory and a checkpoint, as the
// daemon holds them between reconciles.
type host struct {
	t     *testing.T
	fake  *fakesystem.Fake
	dir   string
	store *state.Store
	cp    *core.Checkpoint
	wall  int64
	log   io.Writer // what the agent logs, when set
}

func newHost(t *testing.T) *host {
	t.Helper()
	h := &host{t: t, fake: fakesystem.New(), dir: filepath.Join(t.TempDir(), "agent"), wall: issued + 3600}
	h.reopen()
	return h
}

func (h *host) reopen() {
	h.t.Helper()
	if h.store != nil {
		h.store.Close()
	}
	s, err := state.Create(h.dir, uint32(os.Getuid()))
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { s.Close() })
	h.store = s
}

// checkpoint returns the example as a checkpoint, changed by change.
func (h *host) checkpoint(change func(p *outer.Payload, s *verify.Snapshot)) *core.Checkpoint {
	h.t.Helper()
	p := verifytest.C2Example(h.t)
	s := verifytest.C2ExampleSnapshot(hostKey)
	if change != nil {
		change(p, s)
	}
	return &core.Checkpoint{Payload: p, Snapshot: s, IssuedAt: issued, TTL: state.TTL{Login: verifytest.TTLLogin, Privileged: verifytest.TTLPrivileged}}
}

// resolve gathers the facts and resolves the held checkpoint.
func (h *host) resolve() core.Plan {
	h.t.Helper()
	return h.resolveWith(h.cp, false)
}

// resolveWith resolves cp, for a commit when commit is set.
func (h *host) resolveWith(cp *core.Checkpoint, commit bool) core.Plan {
	h.t.Helper()
	st := h.store.State()
	var p *outer.Payload
	var snap *verify.Snapshot
	if cp != nil {
		p, snap = cp.Payload, cp.Snapshot
	}
	facts, err := apply.GatherFacts(h.fake, apply.LookupsFor(p, snap, st.Bindings), nil)
	if err != nil {
		h.t.Fatal(err)
	}
	return core.Resolve(core.Input{
		Checkpoint: cp, HostKey: hostKey, Kind: st.Kind, Bindings: st.Bindings,
		InPlace: st.InPlace, Facts: facts, Wall: h.wall, Floor: st.TimeFloor, Commit: commit,
	})
}

// commit makes cp the checkpoint as step 12 does: bindings, floor, kind and
// the teardowns the change creates.
func (h *host) commit(cp *core.Checkpoint) {
	h.t.Helper()
	old := h.resolve()
	next := h.resolveWith(cp, true)
	err := h.store.Update(func(st *state.State) error {
		st.TimeFloor = max(st.TimeFloor, cp.IssuedAt)
		for _, b := range next.Bind.Accounts {
			st.Bindings.AddAccount(b.Name, b.ID)
		}
		for _, b := range next.Bind.Groups {
			st.Bindings.AddGroup(b.Name, b.ID)
		}
		for _, b := range next.Bind.SubIDs {
			st.Bindings.AddSubID(b.UID, b.Start)
		}
		if st.Kind == "" {
			st.Kind = next.Kind
		}
		for _, t := range core.Teardowns(old, next, next.Now) {
			st.AddOwed(t)
		}
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.cp = cp
}

func (h *host) reconcile() error {
	h.t.Helper()
	log := h.log
	if log == nil {
		log = io.Discard
	}
	r := apply.Reconciler{Sys: h.fake, Store: h.store, Log: slog.New(slog.NewTextHandler(log, nil))}
	return r.Reconcile(h.resolve())
}

func (h *host) mustReconcile() {
	h.t.Helper()
	if err := h.reconcile(); err != nil {
		h.t.Fatal(err)
	}
}

// table returns the table on the fake disk.
func (h *host) table() map[string]table.Account {
	h.t.Helper()
	out := map[string]table.Account{}
	b, ok := h.fake.Files[table.Path]
	if !ok {
		return out
	}
	t, err := table.Parse(b)
	if err != nil {
		h.t.Fatalf("the table on disk does not parse: %v", err)
	}
	accounts, _ := t.Accounts()
	for _, a := range accounts {
		out[a.Name] = a
	}
	return out
}

func (h *host) keys(name string) (keyfile.File, bool) {
	b, ok := h.fake.Files[keyfile.Dir+"/"+name]
	if !ok {
		return keyfile.File{}, false
	}
	f, err := keyfile.Parse(b)
	if err != nil {
		h.t.Fatalf("the keys file of %s does not parse: %v", name, err)
	}
	return f, true
}

func (h *host) sudo(name string) (string, bool) {
	b, ok := h.fake.Files[system.SudoersDir+"/bunkhouse-"+name]
	return string(b), ok
}

// invariants checks, after every change, what C3 and C4 require between
// any two writes: a keys file only for an account whose entry in the table
// has login 1 under the same UID; a sudo rule only for an account the table
// serves unlocked; and an account's sessions ended only once what it lost
// is gone ("Withdraw before ending sessions").
func invariants(t *testing.T) func(f *fakesystem.Fake, op string) {
	return func(f *fakesystem.Fake, op string) {
		accounts := map[string]table.Account{}
		if b, ok := f.Files[table.Path]; ok {
			tbl, err := table.Parse(b)
			if err != nil {
				t.Errorf("after %s the table does not parse: %v", op, err)
				return
			}
			list, _ := tbl.Accounts()
			for _, a := range list {
				accounts[a.Name] = a
			}
		}
		for p, b := range f.Files {
			if name, ok := strings.CutPrefix(p, keyfile.Dir+"/"); ok {
				k, err := keyfile.Parse(b)
				a, served := accounts[name]
				if err != nil || !served || !a.Login || a.UID != k.UID {
					t.Errorf("after %s the keys file of %s is there and the table has %+v", op, name, a)
				}
			}
			if name, ok := strings.CutPrefix(p, system.SudoersDir+"/bunkhouse-"); ok {
				if a, served := accounts[name]; !served || a.Shell == core.LockedShell {
					t.Errorf("after %s the sudo rule of %s is there and the table has %+v", op, name, a)
				}
			}
		}
		// Every teardown in these tests follows the loss of sudo or of
		// the login, so by then the account has no sudo rule, and (by
		// the first check) keys only if the table still gives it a login.
		if uid, ok := strings.CutPrefix(op, "end "); ok {
			n, _ := strconv.ParseUint(uid, 10, 32)
			for p := range f.Files {
				name := strings.TrimPrefix(filepath.Base(p), "bunkhouse-")
				if a, served := accounts[name]; served && uint64(a.UID) == n && strings.HasPrefix(p, system.SudoersDir) {
					t.Errorf("sessions of %d ended while %s is still there", n, p)
				}
			}
		}
	}
}

func TestFirstReconcile(t *testing.T) {
	h := newHost(t)
	h.fake.After = invariants(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()

	// The tag dev puts all three in the local group docker: a delegated
	// host follows the outer payload for local groups (R7).
	want := []string{
		"replace " + table.Path,
		"home /home/priya", "home /home/sarah", "home /home/tim",
		"gpasswd -a priya docker", "gpasswd -a sarah docker", "gpasswd -a tim docker",
		"edit /etc/subuid", "edit /etc/subgid",
		// The dotfiles the session hook installs, and the views.
		"write " + accountview.Manifest,
		"write " + accountview.OwnDir + "/sarah/.vimrc", "write " + accountview.TeamDir + "/.bashrc",
		"write " + accountview.Manifest,
		"view priya", "view sarah", "view tim",
		"replace " + keyfile.Dir + "/priya", "replace " + keyfile.Dir + "/sarah", "replace " + keyfile.Dir + "/tim",
		"sudoers bunkhouse-priya", "sudoers bunkhouse-sarah", "sudoers bunkhouse-tim",
	}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops\n%s\nwant\n%s", strings.Join(h.fake.Ops, "\n"), strings.Join(want, "\n"))
	}
	if a := h.table()["sarah"]; !a.Login || a.UID != 10042 || a.Shell != "/usr/bin/zsh" {
		t.Errorf("sarah %+v", a)
	}
	if k, ok := h.keys("sarah"); !ok || k.Deadline != issued+verifytest.TTLLogin || k.UID != 10042 {
		t.Errorf("sarah's keys %+v", k)
	}
	if rule, _ := h.sudo("tim"); rule != "tim ALL=(ALL:ALL) NOTAFTER=20261218093459Z NOPASSWD: ALL\n" {
		t.Errorf("tim's rule %q", rule)
	}
	st := h.store.State()
	if st.LastReconcile != h.wall || st.InPlace.Table == nil || st.InPlace.TableEntered != nil {
		t.Errorf("state %+v", st)
	}
	for _, name := range []string{"priya", "sarah", "tim"} {
		if st.InPlace.Keys[name].Status != state.Done || st.InPlace.Sudo[name].Status != state.Done || st.InPlace.Homes[name] == 0 {
			t.Errorf("records of %s: %+v %+v", name, st.InPlace.Keys[name], st.InPlace.Sudo[name])
		}
	}

	// Again: nothing changes.
	h.fake.Ops = nil
	h.mustReconcile()
	if len(h.fake.Ops) != 0 {
		t.Errorf("a second reconcile changed %v", h.fake.Ops)
	}
}

func TestRemoval(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.fake.Running[10042] = true
	h.fake.Running[10001] = true
	h.fake.Ops = nil
	h.fake.After = invariants(t)

	// sarah is removed and tim loses sudo.
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		p.Accounts[2].Status = outer.Removed
		p.Accounts[2].Keys = nil
		p.Tags[0].Login = []string{"priya", "tim"}
		p.Tags[0].Delegated.Sudo = []string{"priya"}
		for i := range p.Groups {
			p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
		}
	}))
	if owed := h.store.State().Owed; len(owed) != 2 {
		t.Fatalf("owed %+v", owed)
	}
	h.mustReconcile()
	want := []string{
		"unsudoers bunkhouse-sarah", "unsudoers bunkhouse-tim",
		"remove " + keyfile.Dir + "/sarah",
		"gpasswd -d sarah docker",
		"edit /etc/subuid", "edit /etc/subgid",
		// sarah's view and own dotfiles go with her login.
		"remove " + accountview.Dir + "/sarah.env", "remove " + accountview.Dir + "/sarah.json",
		"unwrite " + accountview.OwnDir + "/sarah/.vimrc", "write " + accountview.Manifest,
		"replace " + table.Path,
		"end 10042", "end 10001",
	}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops\n%s\nwant\n%s", strings.Join(h.fake.Ops, "\n"), strings.Join(want, "\n"))
	}
	sarah := h.table()["sarah"]
	if sarah.Login || sarah.Shell != core.LockedShell || sarah.UID != 10042 {
		t.Errorf("sarah %+v", sarah)
	}
	if _, ok := h.keys("tim"); !ok {
		t.Error("tim lost his keys with his sudo")
	}
	if len(h.store.State().Owed) != 0 || h.fake.Running[10042] {
		t.Errorf("owed %+v", h.store.State().Owed)
	}
}

func TestLapse(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.fake.Running[10042] = true
	h.fake.Ops = nil
	h.fake.After = invariants(t)

	// At issued_at + ttl.privileged the sudo rules and, on a delegated
	// host, the local group memberships go, and nothing else.
	h.wall = issued + verifytest.TTLPrivileged
	h.mustReconcile()
	if !slices.Equal(h.fake.Ops, []string{"unsudoers bunkhouse-priya", "unsudoers bunkhouse-sarah", "unsudoers bunkhouse-tim",
		"gpasswd -d priya docker", "gpasswd -d sarah docker", "gpasswd -d tim docker"}) {
		t.Errorf("ops %v", h.fake.Ops)
	}

	// At issued_at + ttl.login the keys files go, then the logins in the
	// table; no session is ended.
	h.fake.Ops = nil
	h.wall = issued + verifytest.TTLLogin
	h.mustReconcile()
	want := []string{"remove " + keyfile.Dir + "/priya", "remove " + keyfile.Dir + "/sarah", "remove " + keyfile.Dir + "/tim", "replace " + table.Path}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops %v", h.fake.Ops)
	}
	if a := h.table()["sarah"]; a.Login || a.Shell != "/usr/bin/zsh" {
		t.Errorf("sarah after the lapse %+v", a)
	}
	if !h.fake.Running[10042] || len(h.store.State().Owed) != 0 {
		t.Error("a lapse ended a session")
	}

	// A fresh bundle writes them again.
	h.fake.Ops = nil
	fresh := h.checkpoint(nil)
	fresh.IssuedAt = h.wall
	fresh.Payload.Serial++
	h.commit(fresh)
	h.mustReconcile()
	if len(h.fake.Ops) != 10 || !h.table()["sarah"].Login {
		t.Errorf("after a fresh bundle %v", h.fake.Ops)
	}
}

func TestTakeAwayAddsNothing(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		p.Tags[0].Login = []string{"priya", "sarah"}
		p.Tags[0].Delegated.Sudo = []string{"priya"}
	}))
	h.mustReconcile()
	h.fake.Running[10007] = true
	h.fake.Ops = nil
	h.fake.After = invariants(t)

	// C3's example: ten days late, a bundle removes priya and adds tim.
	stale := h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		p.Serial++
		p.Accounts[1].Status = outer.Removed
		p.Accounts[1].Keys = nil
		p.Tags[0].Login = []string{"sarah", "tim"}
		p.Tags[0].Delegated.Sudo = []string{"sarah", "tim"}
		for i := range p.Groups {
			p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "priya" })
		}
	})
	h.wall = issued + 10*86400
	h.commit(stale)
	h.mustReconcile()
	tbl := h.table()
	if _, ok := tbl["tim"]; ok {
		t.Error("take-away mode added tim")
	}
	if a := tbl["priya"]; a.Shell != core.LockedShell {
		t.Errorf("priya %+v", a)
	}
	if h.fake.Running[10007] {
		t.Error("priya was not torn down")
	}
	for _, name := range []string{"priya", "sarah", "tim"} {
		if _, ok := h.keys(name); ok {
			t.Errorf("%s has keys in take-away mode", name)
		}
		if _, ok := h.sudo(name); ok {
			t.Errorf("%s has sudo in take-away mode", name)
		}
	}
}

func TestClashAppears(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.fake.Running[10042] = true
	h.fake.Ops = nil
	h.fake.After = invariants(t)

	// A local sarah appears in the files, with another UID.
	h.fake.Files["/etc/passwd"] = append(h.fake.Files["/etc/passwd"], "sarah:x:1001:1001::/home/sarah:/bin/sh\n"...)
	h.mustReconcile()
	if _, ok := h.table()["sarah"]; ok {
		t.Error("sarah is still served")
	}
	if _, ok := h.keys("sarah"); ok {
		t.Error("sarah still has keys")
	}
	if h.fake.Running[10042] || !slices.Contains(h.fake.Ops, "end 10042") {
		t.Errorf("sarah (10042) was not torn down: %v", h.fake.Ops)
	}
}

func TestContestedUID(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.fake.Running[10042] = true
	h.fake.Ops = nil

	// C3's example: another NSS source brings svc with UID 10042.
	h.fake.OtherPasswd = []string{"svc:*:10042:10042::/srv:/bin/sh"}
	h.mustReconcile()
	if _, ok := h.table()["sarah"]; ok {
		t.Error("sarah is still served")
	}
	if !h.fake.Running[10042] || slices.Contains(h.fake.Ops, "end 10042") {
		t.Error("processes were ended by a contested UID")
	}
	if len(h.store.State().Owed) != 0 {
		t.Errorf("owed %+v", h.store.State().Owed)
	}
}

func TestNotClassicSudo(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.fake.Classic = false
	h.fake.Ops = nil
	h.mustReconcile()
	if !slices.Equal(h.fake.Ops, []string{"unsudoers bunkhouse-priya", "unsudoers bunkhouse-sarah", "unsudoers bunkhouse-tim"}) {
		t.Errorf("ops %v", h.fake.Ops)
	}
	if len(h.store.State().InPlace.Sudo) != 0 {
		t.Error("sudo records left")
	}
}

func TestFailuresContinue(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.fake.Fail = map[string]error{"sudoers bunkhouse-sarah": errors.New("visudo: parse error")}
	err := h.reconcile()
	if err == nil || !strings.Contains(err.Error(), "parse error") {
		t.Fatalf("got %v", err)
	}
	if _, ok := h.sudo("tim"); !ok {
		t.Error("one refused rule stopped the others")
	}
	if h.store.State().LastReconcile != 0 {
		t.Error("a reconcile with a failure was recorded as completed")
	}
	h.fake.Fail = nil
	h.mustReconcile()
	if _, ok := h.sudo("sarah"); !ok {
		t.Error("the refused rule was not written again")
	}
}

func TestTeardownStaysOwed(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.fake.Running[10042] = true
	h.fake.Stubborn[10042] = true
	without := h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		p.Serial++
		p.Tags[0].Login = []string{"priya", "tim"}
	})
	h.commit(without)
	if err := h.reconcile(); err == nil {
		t.Fatal("a teardown that left processes succeeded")
	}
	if st := h.store.State(); !st.Owes(10042) {
		t.Fatal("the teardown is not owed")
	}

	// sarah gets her login back while her teardown is owed: nothing is
	// granted to her until it is done.
	back := h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) { p.Serial += 2 })
	h.commit(back)
	h.fake.Ops = nil
	if err := h.reconcile(); err == nil {
		t.Fatal("the teardown succeeded")
	}
	if _, ok := h.keys("sarah"); ok {
		t.Error("sarah has keys while her teardown is owed")
	}
	if a := h.table()["sarah"]; a.Shell != core.LockedShell {
		t.Errorf("sarah %+v", a)
	}
	h.fake.Stubborn[10042] = false
	h.mustReconcile()
	if _, ok := h.keys("sarah"); !ok || !h.table()["sarah"].Login {
		t.Error("sarah did not get her login back after the teardown")
	}
}

func TestWithdrawAll(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.fake.Ops = nil
	h.fake.After = invariants(t)
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		p.Serial++
		s.Hosts = s.Hosts[1:]
	}))
	h.mustReconcile()
	for name, a := range h.table() {
		if a.Login || a.Shell != core.LockedShell {
			t.Errorf("%s %+v", name, a)
		}
	}
	if n := len(h.table()); n != 3 {
		t.Errorf("%d entries", n)
	}
	ends := 0
	for _, op := range h.fake.Ops {
		if strings.HasPrefix(op, "end ") {
			ends++
		}
	}
	if ends != 3 {
		t.Errorf("ops %v", h.fake.Ops)
	}
}

func TestRefuseAndIdle(t *testing.T) {
	h := newHost(t)
	h.mustReconcile() // no checkpoint
	// Tags of two kinds: the host is refused.
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) { s.Hosts[0].Tags = []string{"dev", "gpu"} }))
	h.mustReconcile()
	if len(h.fake.Ops) != 0 {
		t.Errorf("ops %v", h.fake.Ops)
	}
}

// snapshot is a copy of a fake host and its state directory.
type snapshot struct {
	files   map[string][]byte
	homes   map[string]uint32
	running map[uint32]bool
	state   map[string][]byte
	cp      *core.Checkpoint
}

func (h *host) save() snapshot {
	h.t.Helper()
	s := snapshot{files: maps.Clone(h.fake.Files), homes: maps.Clone(h.fake.Homes), running: maps.Clone(h.fake.Running), state: map[string][]byte{}, cp: h.cp}
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(h.dir, e.Name()))
		if err != nil {
			h.t.Fatal(err)
		}
		s.state[e.Name()] = b
	}
	return s
}

func restore(t *testing.T, s snapshot) *host {
	t.Helper()
	h := &host{t: t, fake: fakesystem.New(), dir: filepath.Join(t.TempDir(), "agent"), wall: issued + 3600, cp: s.cp}
	h.fake.Files = maps.Clone(s.files)
	h.fake.Homes = maps.Clone(s.homes)
	h.fake.Running = maps.Clone(s.running)
	if err := os.Mkdir(h.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, b := range s.state {
		if err := os.WriteFile(filepath.Join(h.dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.reopen()
	return h
}

// TestCrashAtEachStep crashes the agent in place of each change of a
// reconcile, restarts it from what is on disk, and checks that what C3 and
// C4 require held at every step and that the host ends where it would have
// without the crash.
func TestCrashAtEachStep(t *testing.T) {
	scenarios := []struct {
		name  string
		setup func(h *host)
	}{
		{"the first grants", func(h *host) {
			h.commit(h.checkpoint(nil))
		}},
		{"a removal and a lost sudo", func(h *host) {
			h.commit(h.checkpoint(nil))
			h.mustReconcile()
			h.fake.Running[10042] = true
			h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
				p.Serial++
				p.Accounts[2].Status = outer.Removed
				p.Accounts[2].Keys = nil
				p.Tags[0].Login = []string{"priya", "tim"}
				p.Tags[0].Delegated.Sudo = []string{"priya"}
				for i := range p.Groups {
					p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
				}
			}))
		}},
		{"a removal and an addition at once", func(h *host) {
			h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
				p.Tags[0].Login = []string{"priya", "sarah"}
			}))
			h.mustReconcile()
			h.fake.Running[10007] = true
			h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
				p.Serial++
				p.Tags[0].Login = []string{"sarah", "tim"}
			}))
		}},
		{"a lapse", func(h *host) {
			h.commit(h.checkpoint(nil))
			h.mustReconcile()
			h.wall = issued + verifytest.TTLLogin
		}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			base := newHost(t)
			sc.setup(base)
			wall := base.wall
			before := base.save()

			// The run without a crash, for its end state and its length.
			clean := restore(t, before)
			clean.wall = wall
			clean.fake.After = invariants(t)
			clean.mustReconcile()
			clean.mustReconcile()
			steps := clean.fake.Changes()
			want := clean.fake.Files
			if steps == 0 {
				t.Fatal("the scenario changes nothing")
			}

			for k := 1; k <= steps; k++ {
				t.Run(fmt.Sprint("crash at ", k), func(t *testing.T) {
					h := restore(t, before)
					h.wall = wall
					h.fake.After = invariants(t)
					h.fake.CrashAt = k
					func() {
						defer func() {
							if r := recover(); r != nil {
								if _, ok := r.(fakesystem.Crash); !ok {
									panic(r)
								}
							}
						}()
						h.reconcile()
					}()
					h.fake.CrashAt = 0
					h.reopen()
					h.mustReconcile()
					h.mustReconcile()
					if !maps.EqualFunc(h.fake.Files, want, func(a, b []byte) bool { return string(a) == string(b) }) {
						t.Errorf("after the restart the files differ:\n%v\nwant\n%v", slices.Sorted(maps.Keys(h.fake.Files)), slices.Sorted(maps.Keys(want)))
					}
					if owed := h.store.State().Owed; len(owed) != 0 {
						t.Errorf("owed after the restart %+v", owed)
					}
					if len(h.fake.Running) != len(clean.fake.Running) {
						t.Errorf("running %v, want %v", h.fake.Running, clean.fake.Running)
					}
				})
			}
		})
	}
}
