package core_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/bundle/outer"
)

const issued = 1797500100

var hostKey = verifytest.HostKey("dev-1")

// input is the example on dev-1, a delegated host whose tag dev lets priya,
// sarah and tim log in and gives all three sudo, an hour after the bundle was
// issued.
func input(t *testing.T) core.Input {
	t.Helper()
	return core.Input{
		Checkpoint: &core.Checkpoint{
			Payload:  verifytest.C2Example(t),
			Snapshot: verifytest.C2ExampleSnapshot(hostKey),
			IssuedAt: issued,
			TTL:      state.TTL{Login: verifytest.TTLLogin, Privileged: verifytest.TTLPrivileged},
		},
		HostKey: hostKey,
		Kind:    verify.Delegated,
		Commit:  true,
		Facts: core.Facts{
			Users:  []core.LocalUser{{Name: "root", UID: 0}, {Name: "lou", UID: 1000}},
			Groups: []core.LocalGroup{{Name: "root", GID: 0}, {Name: "docker", GID: 999, Members: []string{"lou"}}},
			Shells: []string{"/bin/sh", "/bin/bash", "/usr/bin/zsh"},
		},
		Wall:  issued + 3600,
		Floor: issued,
	}
}

func tableOf(p core.Plan) *state.Table { return &p.Table }

func names(t state.Table) []string {
	var out []string
	for _, a := range t.Accounts {
		out = append(out, a.Name)
	}
	return out
}

func groupNames(t state.Table) []string {
	var out []string
	for _, g := range t.Groups {
		out = append(out, g.Name)
	}
	return out
}

// checkTable fails unless the table writer accepts the plan's table.
func checkTable(t *testing.T, tbl state.Table) {
	t.Helper()
	var accounts []table.Account
	for _, a := range tbl.Accounts {
		accounts = append(accounts, table.Account{Name: a.Name, UID: a.UID, GID: a.GID, Gecos: a.Gecos, Home: a.Home, Shell: a.Shell, Login: a.Login})
	}
	var groups []table.Group
	for _, g := range tbl.Groups {
		groups = append(groups, table.Group{Name: g.Name, GID: g.GID, Members: g.Members})
	}
	if _, err := table.Write(accounts, groups); err != nil {
		t.Fatalf("the table writer refuses the plan: %v", err)
	}
}

func TestServe(t *testing.T) {
	p := core.Resolve(input(t))
	if p.Mode != core.Serve || p.Kind != verify.Delegated || p.TakeAway {
		t.Fatalf("mode %s kind %s take-away %v: %s", p.Mode, p.Kind, p.TakeAway, p.Reason)
	}
	checkTable(t, p.Table)
	if got := names(p.Table); !slices.Equal(got, []string{"priya", "sarah", "tim"}) {
		t.Errorf("accounts %v", got)
	}
	wantGroups := []string{"bunkhouse-people", "data", "engineering", "ml-readers", "ml-research", "oncall", "priya", "sarah", "tim"}
	if got := groupNames(p.Table); !slices.Equal(got, wantGroups) {
		t.Errorf("groups %v", got)
	}
	sarah, _ := p.Table.Account("sarah")
	if sarah.UID != 10042 || sarah.GID != 10042 || sarah.Home != "/home/sarah" || sarah.Shell != "/usr/bin/zsh" || !sarah.Login || sarah.Gecos != "Sarah Chen" {
		t.Errorf("sarah %+v", sarah)
	}
	if k := p.Keys["sarah"]; k.UID != 10042 || k.Deadline != issued+verifytest.TTLLogin || len(k.Keys) != 1 {
		t.Errorf("sarah's keys %+v", k)
	}
	if s := p.Sudo["tim"]; s.UID != 10001 || s.Deadline != issued+verifytest.TTLPrivileged {
		t.Errorf("tim's sudo %+v", s)
	}
	if len(p.Keys) != 3 || len(p.Sudo) != 3 {
		t.Errorf("keys %v sudo %v", p.Keys, p.Sudo)
	}
	if g := p.Grants["priya"]; !g.Login || !g.Sudo || g.UID != 10007 {
		t.Errorf("priya's grant %+v", g)
	}
	if len(p.Bind.Accounts) != 3 || len(p.Bind.Groups) != 5 {
		t.Errorf("bindings %+v", p.Bind)
	}
	// The tag switches postgres-roles on, and this agent has no add-ons.
	if want := []string{"the add-on postgres-roles is switched on for this host and is not on it: it is skipped"}; !slices.Equal(p.Reports, want) {
		t.Errorf("reports %v", p.Reports)
	}
	// On a delegated host the tag's local groups are followed, with no
	// allowed list, until issued_at + ttl.privileged.
	docker := p.LocalGroups["docker"]
	if len(p.LocalGroups) != 1 || docker.GID != 999 || !slices.Equal(docker.Members, []string{"priya", "sarah", "tim"}) || docker.Deadline != issued+verifytest.TTLPrivileged {
		t.Errorf("local groups %+v", p.LocalGroups)
	}
	if g := p.Grants["sarah"]; !slices.Equal(g.LocalGroups, []string{"docker"}) || g.Admin || g.Keys != nil {
		t.Errorf("sarah's grant %+v", g)
	}
	if !p.Contested[1000] || p.Contested[10042] {
		t.Errorf("contested %v", p.Contested)
	}
	people, _ := p.Table.Group("bunkhouse-people")
	if !slices.Equal(people.Members, []string{"priya", "sarah", "tim"}) {
		t.Errorf("bunkhouse-people %v", people.Members)
	}
	research, _ := p.Table.Group("ml-research")
	if !slices.Equal(research.Members, []string{"priya", "sarah"}) {
		t.Errorf("ml-research %v", research.Members)
	}
}

func TestShellNotListed(t *testing.T) {
	in := input(t)
	in.Facts.Shells = []string{"/bin/bash"}
	sarah, _ := tableOf(core.Resolve(in)).Account("sarah")
	if sarah.Shell != core.DefaultShell {
		t.Errorf("sarah's shell %s", sarah.Shell)
	}
}

func TestNoLoginNothingElse(t *testing.T) {
	in := input(t)
	// tim keeps sudo in the list and loses login: he gets nothing.
	dev := &in.Checkpoint.Payload.Tags[0]
	dev.Login = []string{"priya", "sarah"}
	p := core.Resolve(in)
	if _, ok := p.Table.Account("tim"); ok {
		t.Error("tim is served with no login and no binding")
	}
	if _, ok := p.Sudo["tim"]; ok {
		t.Error("tim has sudo with no login")
	}
	oncall, ok := p.Table.Group("oncall")
	if ok {
		t.Errorf("oncall, whose only member has no login, is served: %+v", oncall)
	}
}

func TestMissingTagEntry(t *testing.T) {
	in := input(t)
	in.Checkpoint.Payload.Tags = in.Checkpoint.Payload.Tags[1:]
	p := core.Resolve(in)
	if p.Mode != core.Serve || len(p.Table.Accounts) != 0 || len(p.Table.Groups) != 0 {
		t.Errorf("a host whose tag has no entry serves %+v", p.Table)
	}
}

func TestLocalTTL(t *testing.T) {
	in := input(t)
	in.LocalTTL = state.TTL{Login: 3000, Privileged: 1000}
	p := core.Resolve(in)
	if !p.Stale || !p.TakeAway || len(p.Keys) != 0 || len(p.Sudo) != 0 {
		t.Errorf("a shorter local ttl: stale %v keys %v sudo %v", p.Stale, p.Keys, p.Sudo)
	}
	if p.LoginDeadline != issued+3000 || p.PrivilegedDeadline != issued+1000 {
		t.Errorf("deadlines %d %d", p.LoginDeadline, p.PrivilegedDeadline)
	}
	in.LocalTTL = state.TTL{Login: 1 << 40, Privileged: 1 << 40}
	if p := core.Resolve(in); p.LoginDeadline != issued+verifytest.TTLLogin {
		t.Error("a longer local ttl was used")
	}
}

func TestPrivilegedLapse(t *testing.T) {
	in := input(t)
	in.Wall = issued + verifytest.TTLPrivileged
	p := core.Resolve(in)
	if p.TakeAway || len(p.Keys) != 3 || len(p.Sudo) != 0 {
		t.Errorf("at issued_at + ttl.privileged: take-away %v keys %d sudo %v", p.TakeAway, len(p.Keys), p.Sudo)
	}
	if !p.Grants["tim"].Sudo {
		t.Error("a lapse changed the grant")
	}
}

func TestStale(t *testing.T) {
	in := input(t)
	in.Wall = issued + verifytest.TTLLogin
	// In place: priya and sarah, with sarah in ml-research only.
	in.InPlace.Table = &state.Table{
		Accounts: []state.Account{{Name: "priya", UID: 10007}, {Name: "sarah", UID: 10042}},
		Groups:   []state.Group{{Name: "ml-research", GID: 40107, Members: []string{"sarah"}}, {Name: "priya", GID: 10007}, {Name: "sarah", GID: 10042}},
	}
	p := core.Resolve(in)
	if !p.Stale || !p.TakeAway || p.ClockFault {
		t.Fatalf("stale %v take-away %v fault %v", p.Stale, p.TakeAway, p.ClockFault)
	}
	checkTable(t, p.Table)
	if len(p.Keys) != 0 || len(p.Sudo) != 0 {
		t.Errorf("keys %v sudo %v", p.Keys, p.Sudo)
	}
	if got := names(p.Table); !slices.Equal(got, []string{"priya", "sarah"}) {
		t.Errorf("accounts %v", got)
	}
	if got := groupNames(p.Table); !slices.Equal(got, []string{"bunkhouse-people", "ml-research", "priya", "sarah"}) {
		t.Errorf("groups %v", got)
	}
	research, _ := p.Table.Group("ml-research")
	if !slices.Equal(research.Members, []string{"sarah"}) {
		t.Errorf("ml-research %v: priya was not in it", research.Members)
	}
	for _, a := range p.Table.Accounts {
		if a.Login {
			t.Errorf("%s has login in a stale checkpoint", a.Name)
		}
	}
	// Nothing in place: nothing at all.
	in.InPlace.Table = nil
	if p := core.Resolve(in); len(p.Table.Accounts) != 0 || len(p.Table.Groups) != 0 {
		t.Errorf("take-away with nothing in place serves %+v", p.Table)
	}
}

func TestClockFault(t *testing.T) {
	in := input(t)
	in.Floor = issued + 3600
	in.Wall = in.Floor - core.ClockFault - 1
	p := core.Resolve(in)
	if !p.ClockFault || !p.TakeAway || p.Stale || p.Now != in.Floor {
		t.Errorf("fault %v take-away %v stale %v now %d", p.ClockFault, p.TakeAway, p.Stale, p.Now)
	}
	if len(p.Keys) != 0 || len(p.Sudo) != 0 {
		t.Errorf("keys %v sudo %v during a clock fault", p.Keys, p.Sudo)
	}
	in.Wall = in.Floor - core.ClockFault
	if p := core.Resolve(in); p.ClockFault {
		t.Error("600 seconds behind is not a fault")
	}
}

func TestClashes(t *testing.T) {
	cases := []struct {
		name   string
		facts  func(f *core.Facts)
		reason string
	}{
		{"a local account with the name", func(f *core.Facts) { f.Users = append(f.Users, core.LocalUser{Name: "Sarah", UID: 1001}) }, "local account has the name"},
		{"a local account with the UID", func(f *core.Facts) { f.Users = append(f.Users, core.LocalUser{Name: "svc", UID: 10042}) }, "local account has the UID"},
		{"a local group with the name", func(f *core.Facts) { f.Groups = append(f.Groups, core.LocalGroup{Name: "sarah", GID: 1001}) }, "private group"},
		{"a local group with the GID", func(f *core.Facts) { f.Groups = append(f.Groups, core.LocalGroup{Name: "svc", GID: 10042}) }, "private group"},
		{"a local group lists the name", func(f *core.Facts) { f.Groups[1].Members = append(f.Groups[1].Members, "sarah") }, "lists the name"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			in := input(t)
			tt.facts(&in.Facts)
			p := core.Resolve(in)
			if _, ok := p.Table.Account("sarah"); ok {
				t.Error("sarah is served")
			}
			if _, ok := p.Keys["sarah"]; ok {
				t.Error("sarah has keys")
			}
			if len(p.Skipped) != 1 || p.Skipped[0].Name != "sarah" || !strings.Contains(p.Skipped[0].Reason, tt.reason) {
				t.Errorf("skipped %+v", p.Skipped)
			}
			research, _ := p.Table.Group("ml-research")
			if slices.Contains(research.Members, "sarah") {
				t.Error("a skipped account is a member")
			}
			if _, ok := p.Grants["sarah"]; ok {
				t.Error("sarah has a grant")
			}
			checkTable(t, p.Table)
		})
	}
}

func TestSkippedBoundIdentity(t *testing.T) {
	// The leftover membership docker:x:999:sarah: sarah is skipped, and
	// her binding keeps a locked entry.
	in := input(t)
	in.Bindings.AddAccount("sarah", 10042)
	in.Facts.Groups[1].Members = append(in.Facts.Groups[1].Members, "sarah")
	p := core.Resolve(in)
	sarah, ok := p.Table.Account("sarah")
	if !ok || !sarah.Locked || sarah.Login || sarah.Shell != core.LockedShell || sarah.UID != 10042 {
		t.Errorf("sarah %+v %v", sarah, ok)
	}
	if g := p.Grants["sarah"]; g.Login {
		t.Error("a skipped identity may log in")
	}
	checkTable(t, p.Table)

	// A local account takes the UID: no entry at all, and the UID is
	// contested.
	in = input(t)
	in.Bindings.AddAccount("sarah", 10042)
	in.Facts.Users = append(in.Facts.Users, core.LocalUser{Name: "svc", UID: 10042})
	p = core.Resolve(in)
	if _, ok := p.Table.Account("sarah"); ok {
		t.Error("an identity whose UID a local account took is served")
	}
	// The report, and the one of the add-on (TestServe).
	if !p.Contested[10042] || len(p.Reports) != 2 {
		t.Errorf("contested %v reports %v", p.Contested, p.Reports)
	}
}

func TestBindingContradiction(t *testing.T) {
	// R9's example: sarah (10042) is bound; a bundle lists sarah with UID
	// 10050.
	in := input(t)
	in.Bindings.AddAccount("sarah", 10042)
	in.Checkpoint.Payload.Accounts[2].UID = 10050
	p := core.Resolve(in)
	sarah, ok := p.Table.Account("sarah")
	if !ok || !sarah.Locked || sarah.UID != 10042 {
		t.Errorf("sarah %+v", sarah)
	}
	if len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0].Reason, "10042") {
		t.Errorf("skipped %+v", p.Skipped)
	}
	if _, ok := p.Keys["sarah"]; ok {
		t.Error("keys for a contradicting entry")
	}

	// A new name for a bound UID.
	in = input(t)
	in.Bindings.AddAccount("sara", 10042)
	p = core.Resolve(in)
	if _, ok := p.Table.Account("sarah"); ok {
		t.Error("sarah served under a UID bound to sara")
	}
	if sara, ok := p.Table.Account("sara"); !ok || !sara.Locked {
		t.Errorf("sara %+v", sara)
	}

	// A group whose GID changed.
	in = input(t)
	in.Bindings.AddGroup("ml-research", 40199)
	p = core.Resolve(in)
	if _, ok := p.Table.Group("ml-research"); ok {
		t.Error("a contradicting group is served")
	}
}

func TestGroupSkips(t *testing.T) {
	in := input(t)
	in.Facts.Groups = append(in.Facts.Groups, core.LocalGroup{Name: "Data", GID: 1200})
	p := core.Resolve(in)
	if _, ok := p.Table.Group("data"); ok {
		t.Error("a group with a local group's name is served")
	}
	priya, _ := p.Table.Account("priya")
	if !priya.Login {
		t.Error("a skipped group took priya's login")
	}

	// A bound group with no member here stays, empty, and a bound
	// account's name cannot be a managed group's.
	in = input(t)
	in.Bindings.AddGroup("oncall", 40110)
	in.Checkpoint.Payload.Groups[4].Members = nil
	in.Bindings.AddAccount("data", 10099)
	p = core.Resolve(in)
	if g, ok := p.Table.Group("oncall"); !ok || len(g.Members) != 0 {
		t.Errorf("oncall %+v %v", g, ok)
	}
	if _, ok := p.Table.Group("data"); !ok {
		t.Fatal("data is not served")
	}
	if g, _ := p.Table.Group("data"); g.GID != 10099 {
		t.Errorf("data's group is the managed one, not the locked account's private group: %+v", g)
	}
	checkTable(t, p.Table)
}

func TestRemoved(t *testing.T) {
	in := input(t)
	in.Checkpoint.Payload.Accounts[2].Status = outer.Removed
	in.Checkpoint.Payload.Accounts[2].Keys = nil
	p := core.Resolve(in)
	if _, ok := p.Table.Account("sarah"); ok {
		t.Error("a removed account the host never bound is served")
	}
	in.Bindings.AddAccount("sarah", 10042)
	p = core.Resolve(in)
	sarah, ok := p.Table.Account("sarah")
	if !ok || !sarah.Locked || sarah.Gecos != "Sarah Chen" {
		t.Errorf("sarah %+v", sarah)
	}
	// A bound account that left the bundle keeps a locked entry under its
	// own name.
	in.Bindings.AddAccount("gone", 10077)
	p = core.Resolve(in)
	gone, ok := p.Table.Account("gone")
	if !ok || !gone.Locked || gone.Gecos != "gone" || gone.Home != "/home/gone" {
		t.Errorf("gone %+v", gone)
	}
	checkTable(t, p.Table)
}

func TestModes(t *testing.T) {
	t.Run("no checkpoint", func(t *testing.T) {
		in := input(t)
		in.Checkpoint = nil
		if p := core.Resolve(in); p.Mode != core.Idle {
			t.Errorf("mode %s", p.Mode)
		}
	})
	t.Run("not listed, never managed", func(t *testing.T) {
		in := input(t)
		in.HostKey = verifytest.HostKey("other")
		in.Kind = ""
		if p := core.Resolve(in); p.Mode != core.Idle || p.Reason == "" {
			t.Errorf("mode %s", p.Mode)
		}
	})
	t.Run("not listed, managed before", func(t *testing.T) {
		in := input(t)
		in.HostKey = verifytest.HostKey("other")
		in.Bindings.AddAccount("sarah", 10042)
		p := core.Resolve(in)
		if p.Mode != core.WithdrawAll || !strings.Contains(p.Reason, "host list") {
			t.Fatalf("mode %s %s", p.Mode, p.Reason)
		}
		if sarah, _ := p.Table.Account("sarah"); !sarah.Locked || len(p.Keys)+len(p.Sudo) != 0 {
			t.Errorf("sarah %+v", sarah)
		}
		checkTable(t, p.Table)
	})
	t.Run("listed under the other kind", func(t *testing.T) {
		in := input(t)
		in.Checkpoint.Snapshot.Hosts[0].Tags = []string{"gpu"}
		p := core.Resolve(in)
		if p.Mode != core.WithdrawAll || p.Kind != verify.Protected {
			t.Errorf("mode %s kind %s", p.Mode, p.Kind)
		}
	})
	t.Run("enrolled as one kind, not listed yet", func(t *testing.T) {
		in := input(t)
		in.HostKey = verifytest.HostKey("other")
		in.Kind, in.EnrolledKind = "", verify.Protected
		if p := core.Resolve(in); p.Mode != core.Idle || p.Reason == "" {
			t.Errorf("mode %s", p.Mode)
		}
	})
	t.Run("enrolled as one kind, first listed as the other", func(t *testing.T) {
		in := input(t)
		in.Kind, in.EnrolledKind = "", verify.Protected
		p := core.Resolve(in)
		if p.Mode != core.WithdrawAll || !strings.Contains(p.Reason, "protected host as delegated") || len(p.Grants)+len(p.Keys)+len(p.Sudo) != 0 {
			t.Errorf("mode %s %q, grants %v", p.Mode, p.Reason, p.Grants)
		}
	})
	t.Run("enrolled as the kind it is listed under", func(t *testing.T) {
		in := input(t)
		in.Kind, in.EnrolledKind = "", verify.Delegated
		if p := core.Resolve(in); p.Mode != core.Serve || p.Kind != verify.Delegated {
			t.Errorf("mode %s %s", p.Mode, p.Reason)
		}
	})
	t.Run("protected", func(t *testing.T) {
		in := input(t)
		in.Kind = ""
		in.Checkpoint.Snapshot.Hosts[0].Tags = []string{"gpu"}
		p := core.Resolve(in)
		if p.Mode != core.Serve || p.Kind != verify.Protected || p.AdminOnly {
			t.Errorf("mode %s %s", p.Mode, p.Reason)
		}
	})
	t.Run("tags of two kinds", func(t *testing.T) {
		in := input(t)
		in.Checkpoint.Snapshot.Hosts[0].Tags = []string{"dev", "gpu"}
		if p := core.Resolve(in); p.Mode != core.Refuse {
			t.Errorf("mode %s", p.Mode)
		}
	})
	t.Run("a tag the snapshot lacks", func(t *testing.T) {
		in := input(t)
		in.Checkpoint.Snapshot.Hosts[0].Tags = []string{"nope"}
		if p := core.Resolve(in); p.Mode != core.Refuse {
			t.Errorf("mode %s", p.Mode)
		}
	})
	t.Run("a tag of no known kind", func(t *testing.T) {
		in := input(t)
		in.Checkpoint.Snapshot.Tags[0].Kind = "other"
		if p := core.Resolve(in); p.Mode != core.Refuse {
			t.Errorf("mode %s", p.Mode)
		}
	})
	t.Run("bunkhouse-people taken", func(t *testing.T) {
		in := input(t)
		in.Facts.Groups = append(in.Facts.Groups, core.LocalGroup{Name: "other", GID: core.PeopleGID})
		if p := core.Resolve(in); p.Mode != core.WithdrawAll || len(p.Table.Accounts)+len(p.Table.Groups)+len(p.Keys)+len(p.Sudo) != 0 {
			t.Errorf("mode %s, table %+v", p.Mode, p.Table)
		}
	})
	for m, want := range map[core.Mode]string{core.Idle: "idle", core.Serve: "serve", core.WithdrawAll: "withdraw all", core.Refuse: "refuse", 9: "Mode(9)"} {
		if m.String() != want {
			t.Errorf("%d is %q", int(m), m.String())
		}
	}
}

func TestTeardowns(t *testing.T) {
	old := core.Resolve(input(t))
	in := input(t)
	in.Bindings = old.Bind
	// sarah is removed, tim loses sudo, priya keeps everything.
	in.Checkpoint.Payload.Accounts[2].Status = outer.Removed
	in.Checkpoint.Payload.Accounts[2].Keys = nil
	in.Checkpoint.Payload.Tags[0].Delegated.Sudo = []string{"priya"}
	got := core.Teardowns(old, core.Resolve(in), 42)
	if len(got) != 2 || got[0].Name != "sarah" || got[0].UID != 10042 || got[1].Name != "tim" || !strings.Contains(got[1].Reason, "sudo") || got[0].Since != 42 {
		t.Errorf("teardowns %+v", got)
	}

	// A lapse is not an event.
	in = input(t)
	in.Bindings = old.Bind
	in.Wall = issued + verifytest.TTLLogin + 1
	if got := core.Teardowns(old, core.Resolve(in), 0); len(got) != 0 {
		t.Errorf("a lapse tore down %+v", got)
	}

	// Leaving the host list tears down every account, once.
	in = input(t)
	in.Bindings = old.Bind
	in.HostKey = verifytest.HostKey("other")
	gone := core.Resolve(in)
	if got := core.Teardowns(old, gone, 0); len(got) != 3 {
		t.Errorf("withdraw all: %+v", got)
	}
	if got := core.Teardowns(gone, gone, 0); len(got) != 0 {
		t.Errorf("withdraw all again: %+v", got)
	}

	// From nothing, nothing.
	in.Checkpoint = nil
	if got := core.Teardowns(core.Resolve(in), old, 0); len(got) != 0 {
		t.Errorf("from no checkpoint: %+v", got)
	}

	// R14, event 2: losing the reader group of a delivered secret is a
	// sensitive capability lost; gaining one, or keeping it, is not.
	reads := func(p core.Plan, account string, secrets ...string) core.Plan {
		p.Grants = maps.Clone(p.Grants)
		g := p.Grants[account]
		g.Readers = secrets
		p.Grants[account] = g
		return p
	}
	before := reads(old, "priya", "aws-research", "hf-token")
	got = core.Teardowns(before, reads(old, "priya", "aws-research"), 7)
	if len(got) != 1 || got[0].Name != "priya" || got[0].Event != core.EventSensitive || !strings.Contains(got[0].Reason, "hf-token") {
		t.Errorf("a reader group lost: %+v", got)
	}
	if got := core.Teardowns(old, before, 7); len(got) != 0 {
		t.Errorf("a reader group gained: %+v", got)
	}
	if got := core.Teardowns(before, before, 7); len(got) != 0 {
		t.Errorf("nothing changed: %+v", got)
	}
}

func TestFactTeardowns(t *testing.T) {
	in := input(t)
	p := core.Resolve(in)
	had := state.InPlace{Table: &p.Table}
	if got := core.FactTeardowns(&had, p); len(got) != 0 {
		t.Errorf("no change: %+v", got)
	}
	in.Facts.Users = append(in.Facts.Users, core.LocalUser{Name: "sarah", UID: 2000})
	got := core.FactTeardowns(&had, core.Resolve(in))
	if len(got) != 1 || got[0].Name != "sarah" || got[0].UID != 10042 {
		t.Errorf("a clash appeared: %+v", got)
	}
	// An entered table counts too, and a locked entry never.
	had = state.InPlace{TableEntered: &state.Table{Accounts: []state.Account{{Name: "sarah", UID: 10042}, {Name: "x", UID: 10099, Locked: true}}}}
	if got := core.FactTeardowns(&had, core.Resolve(in)); len(got) != 1 {
		t.Errorf("entered: %+v", got)
	}
	// Refuse and Idle tear nothing down.
	in.Checkpoint = nil
	if got := core.FactTeardowns(&had, core.Resolve(in)); got != nil {
		t.Errorf("idle: %+v", got)
	}
}

// C3, Add-ons: "A host skips an add-on it does not have, and reports it."
// This agent has none.
func TestAddonsSkipped(t *testing.T) {
	in := input(t)
	for i, tag := range in.Checkpoint.Payload.Tags {
		if tag.Name == "dev" {
			d := outer.Delegated{Addons: []string{"redis-roles"}}
			if tag.Delegated != nil {
				d.Sudo = tag.Delegated.Sudo
			}
			in.Checkpoint.Payload.Tags[i].Delegated = &d
		}
	}
	p := core.Resolve(in)
	if p.Mode != core.Serve || len(p.Reports) != 1 || !strings.Contains(p.Reports[0], "add-on redis-roles") {
		t.Errorf("mode %s reports %q", p.Mode, p.Reports)
	}
}
