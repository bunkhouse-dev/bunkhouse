package apply_test

import (
	"errors"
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
	"bunkhouse.io/internal/bundle/outer"
)

func TestGatherFacts(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()

	f := h.fake
	f.Files["/etc/gshadow"] = append(f.Files["/etc/gshadow"], "render:!:alice:bob\nghost:!::carol\n"...)
	f.Files["/etc/group"] = append(f.Files["/etc/group"], "render:x:110:\n"...)
	f.OtherPasswd = []string{"svc:*:20000:20000::/srv:/bin/sh", "sarah:*:10042:10042::/home/sarah:/bin/sh", "malformed", "bad:*:notanumber:0::/:/"}
	f.OtherGroup = []string{"ldapgrp:*:40111:"}

	l := apply.LookupsFor(h.cp.Payload, h.cp.Snapshot, h.store.State().Bindings)
	l.Accounts = append(l.Accounts, state.Binding{Name: "svc", ID: 20000}, state.Binding{Name: "bad", ID: 1})
	facts, err := apply.GatherFacts(f, l, nil)
	if err != nil {
		t.Fatal(err)
	}
	var users []string
	for _, u := range facts.Users {
		users = append(users, u.Name)
	}
	// sarah (10042) is the agent's own table answering, so she is not
	// local; svc is another source's.
	if !slices.Equal(users, []string{"root", "lou", "svc"}) {
		t.Errorf("users %v", users)
	}
	groups := map[string]core.LocalGroup{}
	for _, g := range facts.Groups {
		groups[g.Name] = g
	}
	if g := groups["render"]; g.GID != 110 || !slices.Contains(g.Members, "alice") || !slices.Contains(g.Members, "bob") {
		t.Errorf("render %+v", g)
	}
	if g, ok := groups["ghost"]; !ok || !slices.Equal(g.Members, []string{"carol"}) {
		t.Errorf("ghost %+v", g)
	}
	if g, ok := groups["ldapgrp"]; !ok || g.GID != 40111 {
		t.Errorf("a group from another source %+v", g)
	}
	if _, ok := groups["engineering"]; ok {
		t.Error("the agent's own group is local")
	}
	// The only ranges are the blocks the agent wrote, which resolution
	// tells from local ones by the in-place record.
	own := h.store.State().InPlace.SubIDs
	for _, r := range slices.Concat(facts.SubUIDs, facts.SubGIDs) {
		if rec, ok := own[r.Owner]; !ok || uint64(rec.Start) != r.First {
			t.Errorf("a sub-ID range the agent did not write: %+v", r)
		}
	}
	if len(facts.Reports) != 0 {
		t.Errorf("reports %q", facts.Reports)
	}

	// C3, condition 1, is read on every run.
	f.Files["/etc/subuid"] = []byte("lou:10040:10\nbad line\n")
	f.Files["/etc/subgid"] = []byte("lou:100000:65536\n")
	if facts, err = apply.GatherFacts(f, l, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(facts.SubUIDs, []core.IDRange{{Owner: "lou", First: 10040, Last: 10049}}) ||
		!slices.Equal(facts.SubGIDs, []core.IDRange{{Owner: "lou", First: 100000, Last: 165535}}) ||
		!slices.Equal(facts.Reports, []string{"/etc/subuid, line 2: not name:start:count, so it gives no range"}) {
		t.Errorf("sub-IDs %v %v, reports %q", facts.SubUIDs, facts.SubGIDs, facts.Reports)
	}
	if !slices.Equal(facts.Shells, []string{"/bin/sh", "/bin/bash", "/usr/bin/zsh"}) {
		t.Errorf("shells %v", facts.Shells)
	}
}

// failing is a fake whose getent or file reads fail.
type failing struct {
	*fakesystem.Fake
	getent string
	read   string
}

func (f failing) Getent(db, service string, keys ...string) ([]string, error) {
	if f.getent == db+" "+service {
		return nil, errors.New("getent broke")
	}
	return f.Fake.Getent(db, service, keys...)
}

func (f failing) ReadFile(p string) ([]byte, error) {
	if f.read == p {
		return nil, errors.New("read broke")
	}
	return f.Fake.ReadFile(p)
}

func TestGatherFactsFails(t *testing.T) {
	for _, f := range []failing{
		{getent: "passwd files"}, {getent: "group files"}, {getent: "passwd "}, {getent: "group "},
		{read: "/etc/gshadow"}, {read: "/etc/shells"}, {read: table.Path},
	} {
		f.Fake = fakesystem.New()
		if _, err := apply.GatherFacts(f, apply.Lookups{Accounts: []state.Binding{{Name: "x", ID: 10000}}, Groups: []state.Binding{{Name: "g", ID: 40100}}}, nil); err == nil {
			t.Errorf("%+v: no error", f)
		}
	}
	// Missing files are no error, and a broken table holds nothing.
	f := fakesystem.New()
	delete(f.Files, "/etc/gshadow")
	delete(f.Files, "/etc/shells")
	f.Files[table.Path] = []byte("not a table")
	f.OtherPasswd = []string{"sarah:*:10042:10042::/:/"}
	facts, err := apply.GatherFacts(f, apply.Lookups{Accounts: []state.Binding{{Name: "sarah", ID: 10042}}}, nil)
	if err != nil || len(facts.Shells) != 0 || len(facts.Users) != 3 {
		t.Errorf("%+v %v", facts, err)
	}
	if got := apply.LookupsFor(nil, nil, state.Bindings{}); len(got.Groups) != 1 || got.Groups[0].Name != core.PeopleGroup {
		t.Errorf("lookups %+v", got)
	}
}

func TestWithdrawalFailures(t *testing.T) {
	removal := func(p *outer.Payload) {
		p.Serial++
		p.Accounts[2].Status = outer.Removed
		p.Accounts[2].Keys = nil
		p.Tags[0].Login = []string{"priya", "tim"}
		p.Tags[0].Delegated.Sudo = []string{"priya", "tim"}
		for i := range p.Groups {
			p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
		}
	}
	for _, fail := range []string{"unsudoers bunkhouse-sarah", "remove " + keyfile.Dir + "/sarah", "replace " + table.Path} {
		t.Run(fail, func(t *testing.T) {
			h := newHost(t)
			h.commit(h.checkpoint(nil))
			h.mustReconcile()
			h.fake.Running[10042] = true
			h.commit(h.checkpoint(func(p *outer.Payload, _ *verify.Snapshot) { removal(p) }))
			h.fake.Fail = map[string]error{fail: errors.New("disk full")}
			h.fake.Ops = nil
			if err := h.reconcile(); err == nil || !strings.Contains(err.Error(), "disk full") {
				t.Fatalf("got %v", err)
			}
			if slices.Contains(h.fake.Ops, "end 10042") {
				t.Error("sessions were ended before the withdrawal")
			}
			if st := h.store.State(); !st.Owes(10042) {
				t.Error("the teardown is not owed")
			}
			h.fake.Fail = nil
			h.mustReconcile()
			if h.fake.Running[10042] {
				t.Error("not torn down after the failure cleared")
			}
		})
	}
}

func TestGrantFailures(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.fake.Fail = map[string]error{"replace " + table.Path: errors.New("disk full")}
	if err := h.reconcile(); err == nil {
		t.Fatal("no error")
	}
	if len(h.fake.Ops) != 0 {
		t.Errorf("after a failed table, %v", h.fake.Ops)
	}
	h.fake.Fail = map[string]error{"home /home/sarah": errors.New("no /home"), "replace " + keyfile.Dir + "/tim": errors.New("disk full")}
	if err := h.reconcile(); err == nil {
		t.Fatal("no error")
	}
	if _, ok := h.keys("sarah"); !ok {
		t.Error("a home that failed took the login")
	}
	if _, ok := h.keys("tim"); ok {
		t.Error("a failed keys file is there")
	}
	h.fake.Fail = nil
	h.mustReconcile()
	if _, ok := h.fake.Homes["/home/sarah"]; !ok {
		t.Error("the home was not created again")
	}
}

// A home left at the path by an account that had the name under another
// UID is not taken for the account's home: it is not recorded, and the
// failure says what to do, until root gives it to the account.
func TestHomeOfAnotherUID(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.fake.Homes["/home/sarah"] = 1001
	err := h.reconcile()
	if !errors.Is(err, system.ErrNotHome) {
		t.Fatalf("got %v", err)
	}
	if _, ok := h.store.State().InPlace.Homes["sarah"]; ok {
		t.Error("another UID's home was recorded as sarah's")
	}
	if h.fake.Homes["/home/sarah"] != 1001 {
		t.Error("another UID's home was changed")
	}
	if _, ok := h.keys("sarah"); !ok {
		t.Error("the home took the login")
	}
	const uid = 10042 // sarah's
	h.fake.Homes["/home/sarah"] = uid
	h.mustReconcile()
	if h.store.State().InPlace.Homes["sarah"] != uid {
		t.Error("the home given to sarah was not recorded")
	}
}

func TestStrayFiles(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.fake.Files[keyfile.Dir+"/mallory"] = []byte("bunkhouse-keys 1\naccount mallory\nuid 10666\ndeadline 1\nkey ssh-ed25519 AAAA\n")
	h.fake.Files[keyfile.Dir+"/.sarah.tmp"] = []byte("half")
	h.fake.Files["/etc/sudoers.d/bunkhouse-mallory"] = []byte("mallory ALL=(ALL) ALL\n")
	h.fake.Files[keyfile.Dir+"/sarah"] = []byte("broken")
	h.fake.Ops = nil
	h.mustReconcile()
	want := []string{"unsudoers bunkhouse-mallory", "remove " + keyfile.Dir + "/mallory", "remove " + keyfile.Dir + "/sarah", "replace " + keyfile.Dir + "/sarah"}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops %v", h.fake.Ops)
	}
	if _, ok := h.keys("sarah"); !ok {
		t.Error("sarah's keys were not written again")
	}
}

func TestKeyRemoved(t *testing.T) {
	h := newHost(t)
	var both []string
	two := func(p *outer.Payload, _ *verify.Snapshot) {
		both = append(slices.Clone(p.Accounts[1].Keys), p.Accounts[2].Keys...)
		slices.Sort(both)
		p.Accounts[1].Keys = nil
		p.Accounts[2].Keys = both
	}
	h.commit(h.checkpoint(two))
	h.mustReconcile()
	h.fake.Running[10042] = true
	h.fake.Ops = nil
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		two(p, s)
		p.Serial++
		p.Accounts[2].Keys = both[:1]
	}))
	h.mustReconcile()
	if !slices.Equal(h.fake.Ops, []string{"replace " + keyfile.Dir + "/sarah"}) {
		t.Errorf("ops %v", h.fake.Ops)
	}
	if k, _ := h.keys("sarah"); !slices.Equal(k.Keys, both[:1]) {
		t.Errorf("keys %v", k.Keys)
	}
	if !h.fake.Running[10042] {
		t.Error("a key removed from a normal account tore it down")
	}
	if rec := h.store.State().InPlace.Keys["sarah"]; rec.Status != state.Done || len(rec.Keys) != 1 {
		t.Errorf("record %+v", rec)
	}
}

func TestSudoRewritten(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	// A newer bundle with an older issued_at shortens the window.
	older := h.checkpoint(func(p *outer.Payload, _ *verify.Snapshot) { p.Serial++ })
	older.IssuedAt -= 600
	h.commit(older)
	h.fake.Ops = nil
	h.mustReconcile()
	if !slices.Contains(h.fake.Ops, "unsudoers bunkhouse-tim") || !slices.Contains(h.fake.Ops, "sudoers bunkhouse-tim") {
		t.Errorf("ops %v", h.fake.Ops)
	}
	if rule, _ := h.sudo("tim"); !strings.Contains(rule, "NOTAFTER=20261218092459Z") {
		t.Errorf("rule %q", rule)
	}
	// A later one is written over in the grants.
	later := h.checkpoint(func(p *outer.Payload, _ *verify.Snapshot) { p.Serial += 2 })
	later.IssuedAt += 600
	h.commit(later)
	h.fake.Ops = nil
	h.mustReconcile()
	if slices.Contains(h.fake.Ops, "unsudoers bunkhouse-tim") || !slices.Contains(h.fake.Ops, "sudoers bunkhouse-tim") {
		t.Errorf("ops %v", h.fake.Ops)
	}
}

// TestSudoersGroups is C3, R3, the fourth check, and the C2 adversarial
// rows for the host's checks: the facts give the groups the host's sudoers
// names, by name and by GID; a local group that shares its GID with docker;
// and a local group that already lists a managed name.
func TestSudoersGroups(t *testing.T) {
	gather := func(f *fakesystem.Fake) core.Facts {
		t.Helper()
		facts, err := apply.GatherFacts(f, apply.LookupsFor(nil, nil, state.Bindings{}), nil)
		if err != nil {
			t.Fatal(err)
		}
		return facts
	}
	f := fakesystem.New()
	if facts := gather(f); len(facts.SudoersGroups) != 0 || facts.SudoersUnknown {
		t.Errorf("no sudoers: %q %v", facts.SudoersGroups, facts.SudoersUnknown)
	}

	f.Files["/etc/group"] = append(f.Files["/etc/group"], "render:x:999:\nvideo:x:44:sarah\n"...)
	f.Files["/etc/gshadow"] = append(f.Files["/etc/gshadow"], "render:!::\nvideo:!::\nplugdev:!::sarah-admin\n"...)
	f.Files["/etc/sudoers"] = []byte("Defaults env_reset\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
	f.Files["/etc/sudoers.d/gpu"] = []byte("User_Alias GPU = %Render, %#44\nGPU ALL=/usr/bin/nvidia-smi\n")
	f.Files["/etc/sudoers.d/README"] = []byte("#\n# Files in this directory are read by sudo.\n#\n")
	facts := gather(f)
	if !slices.Equal(facts.SudoersGroups, []string{"#44", "render", "sudo"}) || facts.SudoersUnknown {
		t.Errorf("groups %q %v", facts.SudoersGroups, facts.SudoersUnknown)
	}
	gids := map[uint32][]string{}
	members := map[string][]string{}
	for _, g := range facts.Groups {
		gids[g.GID] = append(gids[g.GID], g.Name)
		members[g.Name] = append(members[g.Name], g.Members...)
	}
	if !slices.Equal(gids[999], []string{"docker", "render"}) {
		t.Errorf("GID 999: %q", gids[999])
	}
	if !slices.Contains(members["video"], "sarah") || !slices.Contains(members["plugdev"], "sarah-admin") {
		t.Errorf("members %q", members)
	}

	for _, tt := range []struct {
		name   string
		change func(f *fakesystem.Fake)
	}{
		{"a file that does not parse", func(f *fakesystem.Fake) {
			f.Files["/etc/sudoers.d/broken"] = []byte("%\"render ALL=ALL\n")
		}},
		{"an included file that is missing", func(f *fakesystem.Fake) {
			f.Files["/etc/sudoers"] = append(f.Files["/etc/sudoers"], "@include /etc/sudoers.local\n"...)
		}},
		{"an include that names the host", func(f *fakesystem.Fake) {
			f.Files["/etc/sudoers"] = append(f.Files["/etc/sudoers"], "@include /etc/sudoers.%h\n"...)
		}},
		{"rules from another source", func(f *fakesystem.Fake) {
			f.Files["/etc/nsswitch.conf"] = []byte("passwd: files\nsudoers: files sss\n")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := fakesystem.New()
			f.Files["/etc/sudoers"] = []byte("%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
			tt.change(f)
			if facts := gather(f); !facts.SudoersUnknown {
				t.Errorf("known: %q", facts.SudoersGroups)
			}
		})
	}

	// A file that cannot be read.
	f = fakesystem.New()
	f.Files["/etc/sudoers"] = []byte("%sudo ALL=(ALL:ALL) ALL\n")
	facts, err := apply.GatherFacts(failing{Fake: f, read: "/etc/sudoers"}, apply.LookupsFor(nil, nil, state.Bindings{}), nil)
	if err != nil || !facts.SudoersUnknown {
		t.Errorf("an unreadable /etc/sudoers: %v %v", facts.SudoersUnknown, err)
	}
}
