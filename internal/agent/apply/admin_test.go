package apply_test

import (
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/signing/signingtest"
)

// The admin account of these tests, and a normal account beside it, on a
// protected host.
const (
	adminName = "sarah-admin"
	adminUID  = 25001
	userName  = "sarah"
	userUID   = 10042
)

var (
	adminKey = signingtest.LoginKey(adminName).String()
	userKey  = signingtest.LoginKey(userName).String()
)

// protected is a hand-written plan for a protected host, as stream A's
// resolution would make it: sarah may log in, and sarah-admin is active
// with the window w when w is not 0, and locked when it is.
type protected struct {
	now, w int64
	end    int64 // the recorded end of sarah-admin's sources

	// lapsed: now has reached w, so sarah-admin stays active with no keys
	// and no sudo rule (a lapse, C3 "Lapse and loss").
	lapsed bool

	// adminOnly: the host is admin-only, and serves no normal account (R6).
	adminOnly bool
}

func (pr protected) plan() core.Plan {
	admin := state.Account{Name: adminName, UID: adminUID, GID: adminUID, Gecos: adminName,
		Home: system.AdminHomesDir + "/" + adminName, Shell: "/bin/bash", Login: pr.w != 0}
	if pr.w == 0 {
		admin.Shell, admin.Locked = core.LockedShell, true
	}
	user := state.Account{Name: userName, UID: userUID, GID: userUID, Gecos: "Sarah", Home: core.HomeDir + userName, Shell: "/bin/bash", Login: true}
	p := core.Plan{
		Mode: core.Serve, Now: pr.now, Kind: verify.Protected,
		LoginDeadline: issued + 7*86400, PrivilegedDeadline: issued + 86400,
		Table: core.Sorted(state.Table{
			Accounts: []state.Account{admin, user},
			Groups: []state.Group{
				{Name: adminName, GID: adminUID}, {Name: userName, GID: userUID},
				{Name: core.PeopleGroup, GID: core.PeopleGID, Members: []string{adminName, userName}},
			},
		}),
		Keys: map[string]state.KeysFile{userName: {UID: userUID, Deadline: issued + 7*86400, Keys: []string{userKey}}},
		Sudo: map[string]state.SudoRule{},
		Grants: map[string]core.Grant{
			userName:  {UID: userUID, Login: true},
			adminName: {UID: adminUID, Login: pr.w != 0, Admin: true},
		},
		Contested:    map[uint32]bool{},
		AdminSources: map[string]state.AdminSource{},
	}
	if pr.adminOnly {
		p.Table = core.Sorted(state.Table{
			Accounts: []state.Account{admin},
			Groups: []state.Group{
				{Name: adminName, GID: adminUID},
				{Name: core.PeopleGroup, GID: core.PeopleGID, Members: []string{adminName}},
			},
		})
		delete(p.Keys, userName)
		delete(p.Grants, userName)
	}
	if pr.lapsed {
		for i := range p.Table.Accounts {
			if p.Table.Accounts[i].Name == adminName {
				p.Table.Accounts[i].Login = false
			}
		}
		p.AdminSources[adminName] = state.AdminSource{UID: adminUID, End: pr.end}
		return p
	}
	if pr.w != 0 {
		p.Keys[adminName] = state.KeysFile{UID: adminUID, Deadline: pr.w, Keys: []string{adminKey}}
		p.Sudo[adminName] = state.SudoRule{UID: adminUID, Deadline: pr.w}
		p.AdminSources[adminName] = state.AdminSource{UID: adminUID, End: pr.end}
	}
	return p
}

// apply reconciles a hand-written plan.
func (h *host) apply(p core.Plan) error {
	h.t.Helper()
	r := apply.Reconciler{Sys: h.fake, Store: h.store, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return r.Reconcile(p)
}

func (h *host) mustApply(p core.Plan) {
	h.t.Helper()
	if err := h.apply(p); err != nil {
		h.t.Fatal(err)
	}
}

func TestAdminGranted(t *testing.T) {
	h := newHost(t)
	h.fake.After = invariants(t)
	w := int64(issued + 4*3600)
	h.mustApply(protected{now: issued + 60, w: w, end: w}.plan())

	want := []string{
		"replace " + table.Path,
		"home /home/" + userName, "adminhome " + system.AdminHomesDir + "/" + adminName,
		"replace " + keyfile.Dir + "/" + userName, "replace " + keyfile.Dir + "/" + adminName,
		"sudoers bunkhouse-" + adminName,
	}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops\n%s\nwant\n%s", strings.Join(h.fake.Ops, "\n"), strings.Join(want, "\n"))
	}
	if a := h.table()[adminName]; !a.Login || a.UID != adminUID || a.Home != system.AdminHomesDir+"/"+adminName || a.Shell != "/bin/bash" {
		t.Errorf("the entry %+v", a)
	}
	if k, ok := h.keys(adminName); !ok || k.Deadline != w || k.UID != adminUID || !slices.Equal(k.Keys, []string{adminKey}) {
		t.Errorf("the keys file %+v", k)
	}
	// C3, The window: "<name> ALL=(ALL:ALL) NOTAFTER=<W minus one second>
	// NOPASSWD: ALL". W is 13:35:00Z on 2026-12-17.
	if rule, _ := h.sudo(adminName); rule != adminName+" ALL=(ALL:ALL) NOTAFTER=20261217133459Z NOPASSWD: ALL\n" {
		t.Errorf("the sudo rule %q", rule)
	}
	if _, ok := h.sudo(userName); ok {
		t.Error("a normal account has a sudo rule on a protected host")
	}
	st := h.store.State()
	if st.InPlace.Homes[adminName] != adminUID || st.InPlace.Keys[adminName].Status != state.Done || st.InPlace.Sudo[adminName].Status != state.Done {
		t.Errorf("records %+v", st.InPlace)
	}

	// Again: nothing changes, and the home is not made again.
	h.fake.Ops = nil
	delete(h.fake.Homes, system.AdminHomesDir+"/"+adminName)
	h.mustApply(protected{now: issued + 120, w: w, end: w}.plan())
	if len(h.fake.Ops) != 0 {
		t.Errorf("again: %v", h.fake.Ops)
	}
}

// owe records a teardown as stream A's commit or FactTeardowns would.
func (h *host) owe(t state.Teardown) {
	h.t.Helper()
	if err := h.store.Update(func(st *state.State) error { st.AddOwed(t); return nil }); err != nil {
		h.t.Fatal(err)
	}
}

func TestAdminLocked(t *testing.T) {
	h := newHost(t)
	h.fake.After = invariants(t)
	w := int64(issued + 4*3600)
	h.mustApply(protected{now: issued + 60, w: w, end: w}.plan())
	h.fake.Running[adminUID] = true

	// The ticket is revoked: the entry is locked, and R14 event 3 is owed.
	h.fake.Ops = nil
	h.owe(state.Teardown{Name: adminName, UID: adminUID, Reason: "its last source ended", Since: issued + 120, Event: 3})
	h.mustApply(protected{now: issued + 120}.plan())
	want := []string{
		"unsudoers bunkhouse-" + adminName,
		"remove " + keyfile.Dir + "/" + adminName,
		"replace " + table.Path,
		"end 25001",
	}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops\n%s\nwant\n%s", strings.Join(h.fake.Ops, "\n"), strings.Join(want, "\n"))
	}
	if a := h.table()[adminName]; a.Login || a.Shell != core.LockedShell || a.UID != adminUID {
		t.Errorf("the entry %+v", a)
	}
	if _, ok := h.fake.Homes[system.AdminHomesDir+"/"+adminName]; !ok {
		t.Error("the admin home was removed")
	}
	st := h.store.State()
	if len(st.Owed) != 0 || h.fake.Running[adminUID] {
		t.Errorf("owed %+v, running %v", st.Owed, h.fake.Running)
	}
	if _, ok := st.InPlace.Keys[adminName]; ok {
		t.Errorf("keys record %+v", st.InPlace.Keys)
	}
	if _, ok := st.InPlace.Sudo[adminName]; ok {
		t.Errorf("sudo record %+v", st.InPlace.Sudo)
	}
}

func TestAdminPastW(t *testing.T) {
	h := newHost(t)
	h.fake.After = invariants(t)
	w := int64(issued + 4*3600)
	h.mustApply(protected{now: issued + 60, w: w, end: 0}.plan())
	h.fake.Running[adminUID] = true

	// W passes with no new bundle: a lapse. Keys and sudo go, the entry
	// stays active, and nothing is torn down.
	h.fake.Ops = nil
	h.mustApply(protected{now: w, w: w, end: 0, lapsed: true}.plan())
	want := []string{
		"unsudoers bunkhouse-" + adminName,
		"remove " + keyfile.Dir + "/" + adminName,
		"replace " + table.Path,
	}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops\n%s\nwant\n%s", strings.Join(h.fake.Ops, "\n"), strings.Join(want, "\n"))
	}
	if a := h.table()[adminName]; a.Login || a.Shell != "/bin/bash" {
		t.Errorf("the entry %+v", a)
	}
	if !h.fake.Running[adminUID] {
		t.Error("a lapse ended the account's processes")
	}
}

// TestAdminSudoCheck is C3, condition 3, on a protected host: sudo is asked
// about every account of the table, admin accounts included. An admin
// account's answer must be its drop-in, and "On a protected host a normal
// account must come back as not allowed."
func TestAdminSudoCheck(t *testing.T) {
	h := newHost(t)
	w := int64(issued + 4*3600)
	h.mustApply(protected{now: issued + 60, w: w, end: w}.plan())

	f, err := apply.GatherFacts(h.fake, apply.LookupsFor(nil, nil, state.Bindings{}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Sudo) != 0 {
		t.Errorf("faults %q", f.Sudo)
	}
	// sudo-rs beside classic sudo, as on Ubuntu 26.04, grants nothing for
	// the admin account's rule, which it cannot read: no fault. A rule it
	// lists is one.
	h.fake.OtherSudo = map[string]map[string][]string{"sudo-rs": {}}
	if f, err = apply.GatherFacts(h.fake, apply.LookupsFor(nil, nil, state.Bindings{}), nil); err != nil || len(f.Sudo) != 0 {
		t.Errorf("faults with sudo-rs %q %v", f.Sudo, err)
	}
	// Inside the agent's service sudo-rs cannot run at all: classic sudo
	// answered for the same sudoers files, so that is no fault either.
	h.fake.SudoCannotRun = map[string]bool{"sudo-rs": true}
	if f, err = apply.GatherFacts(h.fake, apply.LookupsFor(nil, nil, state.Bindings{}), nil); err != nil || len(f.Sudo)+len(f.SudoDenied) != 0 {
		t.Errorf("faults with sudo-rs that cannot run %q %q %v", f.Sudo, f.SudoDenied, err)
	}
	// With no program that answers, the accounts are skipped.
	h.fake.SudoFails = map[string]int{userName: 1}
	if f, err = apply.GatherFacts(h.fake, apply.LookupsFor(nil, nil, state.Bindings{}), nil); err != nil || !slices.Equal(f.SudoDenied, []string{userName}) {
		t.Errorf("no sudo answers for %s: %q %q %v", userName, f.Sudo, f.SudoDenied, err)
	}
	h.fake.SudoFails, h.fake.SudoCannotRun = nil, nil
	h.fake.OtherSudo["sudo-rs"][userName] = []string{"(ALL) ALL"}
	if f, err = apply.GatherFacts(h.fake, apply.LookupsFor(nil, nil, state.Bindings{}), nil); err != nil || len(f.Sudo) != 1 || !strings.HasPrefix(f.Sudo[0], userName+": sudo-rs grants") {
		t.Errorf("faults with a sudo-rs rule %q %v", f.Sudo, err)
	}
	h.fake.OtherSudo = nil

	// A rule of the host's own for the normal account, and one more for
	// the admin account: both are faults.
	h.fake.SudoRules = map[string][]string{
		userName:  {"(ALL) NOPASSWD: /usr/bin/apt"},
		adminName: {"(ALL) ALL"},
	}
	f, err = apply.GatherFacts(h.fake, apply.LookupsFor(nil, nil, state.Bindings{}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Sudo) != 2 || !strings.HasPrefix(f.Sudo[0], userName+": ") || !strings.HasPrefix(f.Sudo[1], adminName+": ") {
		t.Errorf("faults %q", f.Sudo)
	}
	if !slices.Equal(f.SudoDenied, []string{userName, adminName}) {
		t.Errorf("denied %q", f.SudoDenied)
	}
}

func TestAdminSources(t *testing.T) {
	h := newHost(t)
	w := int64(issued + 4*3600)
	src := state.AdminSource{UID: adminUID, End: w}

	// Entered before the table makes the account active.
	entered := false
	h.fake.After = func(f *fakesystem.Fake, op string) {
		if op == "replace "+table.Path && !entered {
			entered = true
			if got := h.store.State().InPlace.AdminSources; got[adminName] != src {
				t.Errorf("after the table was written the record is %+v", got)
			}
		}
	}
	h.mustApply(protected{now: issued + 60, w: w, end: w}.plan())
	if got := h.store.State().InPlace.AdminSources; len(got) != 1 || got[adminName] != src {
		t.Errorf("record %+v", got)
	}

	// A second ticket moves the end: the record follows the plan.
	h.fake.After = nil
	w2 := w + 3600
	h.mustApply(protected{now: issued + 120, w: w2, end: w2}.plan())
	if got := h.store.State().InPlace.AdminSources[adminName]; got.End != w2 {
		t.Errorf("record %+v", got)
	}

	// A lapse keeps the account active, and the record.
	h.mustApply(protected{now: w2, w: w2, end: w2, lapsed: true}.plan())
	if got := h.store.State().InPlace.AdminSources[adminName]; got.End != w2 {
		t.Errorf("after a lapse the record is %+v", got)
	}

	// Locked: cleared, after the table that locks it is written.
	h.fake.After = func(f *fakesystem.Fake, op string) {
		if op == "replace "+table.Path {
			if _, ok := h.store.State().InPlace.AdminSources[adminName]; !ok {
				t.Error("the record was cleared before the account was locked")
			}
		}
	}
	h.mustApply(protected{now: w2 + 60}.plan())
	if got := h.store.State().InPlace.AdminSources; len(got) != 0 {
		t.Errorf("after the lock the record is %+v", got)
	}

	// An active admin account with no record in the plan is not granted.
	h.fake.After = nil
	h2 := newHost(t)
	p := protected{now: issued + 60, w: w, end: w}.plan()
	delete(p.AdminSources, adminName)
	if err := h2.apply(p); err == nil {
		t.Error("no error for an admin account with no record of its sources")
	}
	if _, ok := h2.table()[adminName]; ok {
		t.Error("granted with no record of its sources")
	}
	if _, ok := h2.keys(adminName); ok {
		t.Error("keys with no record of its sources")
	}
}

// TestAdminWithdrawAll: a host that withdraws everything clears the record.
func TestAdminWithdrawAll(t *testing.T) {
	h := newHost(t)
	w := int64(issued + 4*3600)
	h.mustApply(protected{now: issued + 60, w: w, end: w}.plan())
	p := protected{now: issued + 120}.plan()
	p.Mode = core.WithdrawAll
	p.Keys, p.Sudo, p.AdminSources = nil, nil, nil
	h.mustApply(p)
	if got := h.store.State().InPlace.AdminSources; len(got) != 0 {
		t.Errorf("record %+v", got)
	}
}

// TestR6Gate: while a teardown of R14 event 6 is owed, no admin
// account becomes active. R6: "If it cannot finish, the host stays without
// admin accounts and reports it."
func TestR6Gate(t *testing.T) {
	h := newHost(t)
	h.fake.After = invariants(t)
	h.mustApply(protected{now: issued + 60}.plan())
	if a := h.table()[adminName]; a.Shell != core.LockedShell {
		t.Fatalf("the entry %+v", a)
	}

	// The host becomes admin-only, and sarah's processes do not end.
	h.fake.Running[userUID] = true
	h.fake.Stubborn[userUID] = true
	h.owe(state.Teardown{Name: userName, UID: userUID, Reason: "the host becomes admin-only", Since: issued + 120, Event: 6})
	w := int64(issued + 4*3600)
	for range 2 {
		h.fake.Ops = nil
		if err := h.apply(protected{now: issued + 120, w: w, end: w, adminOnly: true}.plan()); err == nil {
			t.Error("no error while the teardown cannot finish")
		}
		if a := h.table()[adminName]; a.Shell != core.LockedShell || a.Login {
			t.Errorf("the admin account became active: %+v", a)
		}
		if _, ok := h.keys(adminName); ok {
			t.Error("a keys file")
		}
		if _, ok := h.sudo(adminName); ok {
			t.Error("a sudo rule")
		}
		if _, ok := h.fake.Homes[system.AdminHomesDir+"/"+adminName]; ok {
			t.Error("a home")
		}
		if got := h.store.State().InPlace.AdminSources; len(got) != 0 {
			t.Errorf("a record of sources %+v", got)
		}
		if _, ok := h.table()[userName]; ok {
			t.Error("the normal account is still in the table")
		}
	}

	// The teardown finishes: the admin account becomes active in the same
	// reconcile.
	h.fake.Stubborn[userUID] = false
	h.mustApply(protected{now: issued + 180, w: w, end: w, adminOnly: true}.plan())
	if a := h.table()[adminName]; a.Shell != "/bin/bash" || !a.Login {
		t.Errorf("the entry %+v", a)
	}
	if _, ok := h.sudo(adminName); !ok {
		t.Error("no sudo rule")
	}
	if len(h.store.State().Owed) != 0 {
		t.Errorf("owed %+v", h.store.State().Owed)
	}

	// A teardown of another event blocks only its own account.
	h2 := newHost(t)
	h2.fake.Running[userUID] = true
	h2.fake.Stubborn[userUID] = true
	h2.owe(state.Teardown{Name: userName, UID: userUID, Reason: "it lost a local group", Since: issued + 120, Event: 2})
	h2.apply(protected{now: issued + 120, w: w, end: w}.plan())
	if a := h2.table()[adminName]; a.Shell != "/bin/bash" {
		t.Errorf("an event 2 teardown blocked the admin account: %+v", a)
	}
}

// TestR6SecretLinks: the teardown of a host that became admin-only removes
// each normal account's secret links, after its processes are gone (R6:
// "their sessions, processes, ... and secret links are removed"). Until the
// removal succeeds the teardown stays owed and no admin account is active.
// A teardown of another event leaves the links to the session hook.
func TestR6SecretLinks(t *testing.T) {
	h := newHost(t)
	h.mustApply(protected{now: issued + 60}.plan())
	h.owe(state.Teardown{Name: userName, UID: userUID, Reason: "the host becomes admin-only", Since: issued + 120, Event: core.EventAdminOnly})
	h.fake.Fail = map[string]error{"unlink ": errors.New("the home is on a mount that went away")}
	w := int64(issued + 4*3600)
	h.fake.Ops = nil
	if err := h.apply(protected{now: issued + 120, w: w, end: w, adminOnly: true}.plan()); err == nil || !strings.Contains(err.Error(), "remove the secret links of sarah") {
		t.Errorf("a failed removal: %v", err)
	}
	if len(h.store.State().Owed) != 1 {
		t.Errorf("owed %+v", h.store.State().Owed)
	}
	if a := h.table()[adminName]; a.Shell != core.LockedShell {
		t.Errorf("the admin account became active: %+v", a)
	}

	h.fake.Fail = nil
	h.fake.Ops = nil
	h.mustApply(protected{now: issued + 180, w: w, end: w, adminOnly: true}.plan())
	end, unlink := slices.Index(h.fake.Ops, "end 10042"), slices.Index(h.fake.Ops, "unlink /home/sarah")
	if end < 0 || unlink < end {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if len(h.store.State().Owed) != 0 {
		t.Errorf("owed %+v", h.store.State().Owed)
	}
	if a := h.table()[adminName]; a.Shell != "/bin/bash" {
		t.Errorf("the entry %+v", a)
	}

	h2 := newHost(t)
	h2.owe(state.Teardown{Name: userName, UID: userUID, Reason: "it lost a local group", Since: issued + 120, Event: core.EventSensitive})
	h2.mustApply(protected{now: issued + 120, w: w, end: w}.plan())
	if slices.ContainsFunc(h2.fake.Ops, func(op string) bool { return strings.HasPrefix(op, "unlink ") }) {
		t.Errorf("an event 2 teardown removed links: %q", h2.fake.Ops)
	}
}
