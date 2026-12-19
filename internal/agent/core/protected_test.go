package core_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
)

// The times of C3's example under "The window": Sarah's ticket runs from
// 09:30:00Z to 13:30:00Z on 2026-12-17, and the bundle is issued at
// 09:35:00Z, which is issued.
const (
	at0930 = 1797499800
	at1330 = 1797514200
)

var infKey = verifytest.HostKey("inf-1")

// sarahTicket is Sarah's ticket of C3's example, on tag:inference.
var sarahTicket = verify.Ticket{
	ApprovalID: "apr-01jf3k9t7q2m8x4v6b0n5c1d2e", Account: "sarah-admin", UID: 25042, Tag: "inference",
	MinPolicySerial: 18, IssuedAt: at0930, ExpiresAt: at1330,
}

// protected is inf-1, a protected host whose one tag, inference, lets priya
// and sarah log in, puts both in the local group render, which the tag
// allows, and has tim-admin as a standing admin. sarah-admin has Sarah's
// ticket. It is an hour after the bundle was issued.
func protected(t *testing.T) core.Input {
	t.Helper()
	snap := verifytest.ProtectedSnapshot(18, infKey,
		[]verify.AdminAccount{verifytest.AdminAccount("sarah", 10042, 12), verifytest.AdminAccount("tim", 10001, 2)},
		verify.Tag{Name: "inference", StandingAdmins: []string{"tim-admin"}, AllowedLocalGroups: []string{"render"}})
	p := verifytest.C2Example(t)
	p.Tags = []outer.Tag{{Name: "inference", Login: []string{"priya", "sarah"},
		LocalGroups: []outer.LocalGroup{{Group: "render", Members: []string{"priya", "sarah"}}}}}
	return core.Input{
		Checkpoint: &core.Checkpoint{
			Payload:  p,
			Snapshot: snap,
			IssuedAt: issued,
			TTL:      state.TTL{Login: verifytest.TTLLogin, Privileged: verifytest.TTLPrivileged},
			Tickets:  []verify.Ticket{sarahTicket},
		},
		HostKey: infKey,
		Kind:    verify.Protected,
		Commit:  true,
		Facts: core.Facts{
			Users: []core.LocalUser{{Name: "root", UID: 0}, {Name: "lou", UID: 1000}},
			Groups: []core.LocalGroup{{Name: "root", GID: 0}, {Name: "docker", GID: 999, Members: []string{"lou"}},
				{Name: "render", GID: 109}, {Name: "video", GID: 44}},
			Shells: []string{"/bin/sh", "/bin/bash"},
		},
		Wall:  issued + 3600,
		Floor: issued,
	}
}

// adminOnly makes the host's tag admin-only, as step 10 has the payload: no
// login and no local groups.
func adminOnly(in *core.Input) {
	in.Checkpoint.Snapshot.Tags[0].AdminOnly = true
	in.Checkpoint.Snapshot.Tags[0].AllowedLocalGroups = nil
	in.Checkpoint.Payload.Tags[0].Login = nil
	in.Checkpoint.Payload.Tags[0].LocalGroups = nil
}

// active reports whether the plan has name as an active admin account.
func active(p core.Plan, name string) bool {
	g := p.Grants[name]
	a, ok := p.Table.Account(name)
	return g.Admin && g.Login && ok && !a.Locked && a.Shell == core.DefaultShell
}

// locked reports whether the plan has name as a locked admin account.
func locked(p core.Plan, name string) bool {
	g, granted := p.Grants[name]
	a, ok := p.Table.Account(name)
	_, keys := p.Keys[name]
	_, sudo := p.Sudo[name]
	return granted && g.Admin && !g.Login && ok && a.Locked && a.Shell == core.LockedShell && !a.Login && !keys && !sudo
}

func TestProtectedServe(t *testing.T) {
	p := core.Resolve(protected(t))
	if p.Mode != core.Serve || p.Kind != verify.Protected || p.AdminOnly {
		t.Fatalf("mode %s kind %s admin-only %v: %s", p.Mode, p.Kind, p.AdminOnly, p.Reason)
	}
	checkTable(t, p.Table)
	if got := names(p.Table); !slices.Equal(got, []string{"priya", "sarah", "sarah-admin", "tim-admin"}) {
		t.Errorf("accounts %v", got)
	}
	// C2, Identity.
	a, _ := p.Table.Account("sarah-admin")
	want := state.Account{Name: "sarah-admin", UID: 25042, GID: 25042, Gecos: "admin account of sarah",
		Home: "/var/lib/bunkhouse/admin-homes/sarah-admin", Shell: "/bin/bash", Login: true}
	if a != want {
		t.Errorf("sarah-admin %+v", a)
	}
	for _, g := range p.Table.Groups {
		if slices.Contains(g.Members, "sarah-admin") && g.Name != core.PeopleGroup {
			t.Errorf("sarah-admin is in %s", g.Name)
		}
	}
	if g, ok := p.Table.Group("sarah-admin"); !ok || g.GID != 25042 {
		t.Errorf("no private group: %+v", g)
	}
	// C3's example: W is 13:30:00Z, the earlier of 13:30:00Z and 09:35:00Z
	// the next day.
	if s := p.Sudo["sarah-admin"]; s.UID != 25042 || s.Deadline != at1330 {
		t.Errorf("sarah-admin's sudo %+v", s)
	}
	if k := p.Keys["sarah-admin"]; k.Deadline != at1330 || len(k.Keys) != 1 {
		t.Errorf("sarah-admin's keys %+v", k)
	}
	// A standing entry: issued_at + ttl.privileged.
	if s := p.Sudo["tim-admin"]; s.Deadline != issued+verifytest.TTLPrivileged {
		t.Errorf("tim-admin's sudo %+v", s)
	}
	// R3: no sudo rule for a normal account on a protected host.
	if len(p.Sudo) != 2 {
		t.Errorf("sudo %v", p.Sudo)
	}
	if k := p.Keys["sarah"]; k.Deadline != issued+verifytest.TTLLogin {
		t.Errorf("sarah's keys %+v", k)
	}
	want2 := map[string]state.AdminSource{"sarah-admin": {UID: 25042, End: at1330}, "tim-admin": {UID: 25001, End: 0}}
	if !mapsEqual(p.AdminSources, want2) {
		t.Errorf("admin sources %v", p.AdminSources)
	}
	// R3: render, allowed on the tag, until issued_at + ttl.login.
	render := p.LocalGroups["render"]
	if len(p.LocalGroups) != 1 || render.GID != 109 || !slices.Equal(render.Members, []string{"priya", "sarah"}) || render.Deadline != issued+verifytest.TTLLogin {
		t.Errorf("local groups %+v", p.LocalGroups)
	}
	if g := p.Grants["sarah"]; !g.Login || g.Sudo || g.Admin || !slices.Equal(g.LocalGroups, []string{"render"}) {
		t.Errorf("sarah's grant %+v", g)
	}
	if g := p.Grants["sarah-admin"]; !g.Login || !g.Sudo || !g.Admin || len(g.Keys) != 1 || g.LocalGroups != nil {
		t.Errorf("sarah-admin's grant %+v", g)
	}
	for _, name := range []string{"sarah-admin", "tim-admin", "sarah", "priya"} {
		if !slices.ContainsFunc(p.Bind.Accounts, func(b state.Binding) bool { return b.Name == name }) {
			t.Errorf("%s is not bound", name)
		}
	}
}

func mapsEqual(a, b map[string]state.AdminSource) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// C3, The window: at 13:30:00Z Sarah's only source ends. That is a loss by
// policy: the entry is locked and the account torn down.
func TestWindowExample(t *testing.T) {
	in := protected(t)
	before := core.Resolve(in)
	had := state.InPlace{Table: &before.Table, AdminSources: before.AdminSources}

	in.Wall = at1330 - 1
	if p := core.Resolve(in); !active(p, "sarah-admin") {
		t.Fatal("sarah-admin is not active a second before 13:30")
	}
	in.Wall = at1330
	p := core.Resolve(in)
	if !locked(p, "sarah-admin") {
		t.Errorf("sarah-admin at 13:30 %+v", p.Grants["sarah-admin"])
	}
	if _, ok := p.AdminSources["sarah-admin"]; ok {
		t.Error("a locked account still has a record of its sources")
	}
	got := core.FactTeardowns(&had, p)
	if len(got) != 1 || got[0].Name != "sarah-admin" || got[0].UID != 25042 || got[0].Event != core.EventAdminInactive {
		t.Errorf("teardowns %+v", got)
	}
	// The record alone, as after a restart that came before any reconcile
	// wrote the table, tears her down too.
	had = state.InPlace{AdminSources: before.AdminSources}
	if got := core.FactTeardowns(&had, p); len(got) != 1 || got[0].Event != core.EventAdminInactive || !strings.Contains(got[0].Reason, "13:30:00") {
		t.Errorf("from the record: %+v", got)
	}
}

// C3, The window: tim-admin's lapse. No bundle arrives for 24 hours; his
// keys and sudo rule pass their deadline. He is still active, so nothing is
// torn down.
func TestLapseExample(t *testing.T) {
	in := protected(t)
	before := core.Resolve(in)
	had := state.InPlace{Table: &before.Table, AdminSources: before.AdminSources}
	in.Wall = issued + verifytest.TTLPrivileged
	p := core.Resolve(in)
	if !p.Grants["tim-admin"].Login || p.Grants["tim-admin"].Admin != true {
		t.Errorf("tim-admin %+v", p.Grants["tim-admin"])
	}
	if _, ok := p.Keys["tim-admin"]; ok {
		t.Error("tim-admin's keys outlive W")
	}
	if _, ok := p.Sudo["tim-admin"]; ok {
		t.Error("tim-admin's sudo outlives W")
	}
	a, _ := p.Table.Account("tim-admin")
	if a.Locked || a.Login || a.Shell != core.DefaultShell {
		t.Errorf("tim-admin %+v", a)
	}
	for _, td := range core.FactTeardowns(&had, p) {
		if td.Name == "tim-admin" {
			t.Errorf("a lapse tore tim-admin down: %+v", td)
		}
	}
	if got := core.Teardowns(before, p, 0); slices.ContainsFunc(got, func(td state.Teardown) bool { return td.Name == "tim-admin" }) {
		t.Errorf("a lapse is an event: %+v", got)
	}
}

// C2's adversarial fixtures: "an owner shown as removed, then active again,
// with a standing admin entry: on a host that saw the removal, on one that
// did not, after a later snapshot that leaves since as it was, and after a
// reinstatement; a reinstatement that arrives in a bundle where the owner is
// still removed; ... an owner entry with the right name and another UID; an
// owner whose entry is skipped". (A since above the snapshot's own
// policy_serial fails step 8, in signing.)
func TestOwnerRemovedThenActive(t *testing.T) {
	setOwner := func(in *core.Input, status outer.Status, uid int64) {
		i := slices.IndexFunc(in.Checkpoint.Payload.Accounts, func(a outer.Account) bool { return a.Username == "tim" })
		in.Checkpoint.Payload.Accounts[i].Status = status
		in.Checkpoint.Payload.Accounts[i].UID = uid
	}
	t.Run("removed", func(t *testing.T) {
		in := protected(t)
		setOwner(&in, outer.Removed, 10001)
		if p := core.Resolve(in); !locked(p, "tim-admin") {
			t.Errorf("tim-admin %+v", p.Grants["tim-admin"])
		}
		if h := core.NextHolds(nil, in.Checkpoint.Snapshot, in.Checkpoint.Payload); h["tim-admin"] != 18 {
			t.Errorf("holds %v", h)
		}
	})
	t.Run("active again, on a host that saw the removal", func(t *testing.T) {
		in := protected(t)
		in.Holds = map[string]int64{"tim-admin": 18}
		p := core.Resolve(in)
		if !locked(p, "tim-admin") || !slices.ContainsFunc(p.Reports, func(r string) bool { return strings.Contains(r, "held") }) {
			t.Errorf("tim-admin %+v, reports %v", p.Grants["tim-admin"], p.Reports)
		}
	})
	t.Run("active again, on a host that did not see it", func(t *testing.T) {
		if p := core.Resolve(protected(t)); !active(p, "tim-admin") {
			t.Error("tim-admin is not active")
		}
	})
	t.Run("a later snapshot that leaves since as it was", func(t *testing.T) {
		in := protected(t)
		in.Checkpoint.Snapshot.PolicySerial = 19
		in.Holds = core.NextHolds(map[string]int64{"tim-admin": 18}, in.Checkpoint.Snapshot, in.Checkpoint.Payload)
		if p := core.Resolve(in); !locked(p, "tim-admin") {
			t.Error("tim-admin is not held")
		}
	})
	t.Run("after a reinstatement", func(t *testing.T) {
		in := protected(t)
		in.Checkpoint.Snapshot.PolicySerial = 20
		in.Checkpoint.Snapshot.AdminAccounts[1].Since = 20
		in.Holds = core.NextHolds(map[string]int64{"tim-admin": 18}, in.Checkpoint.Snapshot, in.Checkpoint.Payload)
		if p := core.Resolve(in); !active(p, "tim-admin") || in.Holds != nil {
			t.Errorf("tim-admin is not active; holds %v", in.Holds)
		}
	})
	t.Run("a reinstatement while the owner is still removed", func(t *testing.T) {
		in := protected(t)
		in.Checkpoint.Snapshot.PolicySerial = 20
		in.Checkpoint.Snapshot.AdminAccounts[1].Since = 20
		setOwner(&in, outer.Removed, 10001)
		in.Holds = core.NextHolds(map[string]int64{"tim-admin": 18}, in.Checkpoint.Snapshot, in.Checkpoint.Payload)
		// The owner becomes active again in the next bundle, still with
		// snapshot 20: the new hold, 20, stands.
		setOwner(&in, outer.Active, 10001)
		if p := core.Resolve(in); !locked(p, "tim-admin") || in.Holds["tim-admin"] != 20 {
			t.Errorf("tim-admin is not held; holds %v", in.Holds)
		}
	})
	t.Run("an owner entry with another UID", func(t *testing.T) {
		in := protected(t)
		setOwner(&in, outer.Active, 10050)
		if p := core.Resolve(in); !locked(p, "tim-admin") {
			t.Error("tim-admin is active")
		}
	})
	t.Run("an owner whose entry is skipped", func(t *testing.T) {
		// sarah logs in here and a local group lists her: she is skipped,
		// and sarah-admin's owner is not active on this host.
		in := protected(t)
		in.Facts.Groups[1].Members = append(in.Facts.Groups[1].Members, "sarah")
		p := core.Resolve(in)
		if !locked(p, "sarah-admin") || !slices.ContainsFunc(p.Skipped, func(s core.Skip) bool { return s.Name == "sarah" }) {
			t.Errorf("sarah-admin %+v, skipped %+v", p.Grants["sarah-admin"], p.Skipped)
		}
		// On an admin-only host the owner is not served, so not skipped.
		adminOnly(&in)
		if p := core.Resolve(in); !active(p, "sarah-admin") {
			t.Errorf("sarah-admin on an admin-only host %+v", p.Grants["sarah-admin"])
		}
	})
}

// C2's adversarial fixtures: "a ticket for a delegated host, for another
// host, before its start, after a revocation that a later snapshot dropped,
// ... after the account's keys changed, and for a held account". (Before and
// after a new admins record is the daemon's, with real signatures.)
func TestTicketRules(t *testing.T) {
	cases := []struct {
		name   string
		change func(*core.Input)
		want   bool
	}{
		{"honoured", func(*core.Input) {}, true},
		{"on its own host key", func(in *core.Input) {
			in.Checkpoint.Tickets[0].Tag, in.Checkpoint.Tickets[0].HostKey = "", infKey
		}, true},
		{"for another host", func(in *core.Input) {
			in.Checkpoint.Tickets[0].Tag, in.Checkpoint.Tickets[0].HostKey = "", verifytest.HostKey("inf-2")
		}, false},
		{"for another tag", func(in *core.Input) { in.Checkpoint.Tickets[0].Tag = "gpu" }, false},
		{"before its start", func(in *core.Input) { in.Wall = at0930 - 1; in.Floor = at0930 - 1 }, false},
		{"at its start", func(in *core.Input) { in.Wall = at0930; in.Floor = at0930 }, true},
		{"at its end", func(in *core.Input) { in.Wall = at1330 }, false},
		{"revoked in the snapshot", func(in *core.Input) {
			in.Checkpoint.Snapshot.RevokedApprovals = []string{sarahTicket.ApprovalID}
		}, false},
		{"revoked by a snapshot a later one dropped", func(in *core.Input) { in.Revoked = []string{sarahTicket.ApprovalID} }, false},
		{"min_policy_serial above the snapshot's", func(in *core.Input) { in.Checkpoint.Tickets[0].MinPolicySerial = 19 }, false},
		{"another UID", func(in *core.Input) { in.Checkpoint.Tickets[0].UID = 25043 }, false},
		{"an account the snapshot does not have", func(in *core.Input) {
			in.Checkpoint.Snapshot.AdminAccounts = in.Checkpoint.Snapshot.AdminAccounts[1:]
		}, false},
		{"for a held account", func(in *core.Input) { in.Holds = map[string]int64{"sarah-admin": 18} }, false},
		{"after the account's keys changed", func(in *core.Input) {
			in.Checkpoint.Snapshot.AdminAccounts[0].Keys = []string{verifytest.AdminAccount("other", 1, 1).Keys[0]}
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := protected(t)
			c.change(&in)
			p := core.Resolve(in)
			if got := active(p, "sarah-admin"); got != c.want {
				t.Errorf("active %v, want %v: %+v", got, c.want, p.Grants["sarah-admin"])
			}
		})
	}
	// After the keys changed, the ticket covers the new key.
	in := protected(t)
	key := verifytest.AdminAccount("other", 1, 1).Keys[0]
	in.Checkpoint.Snapshot.AdminAccounts[0].Keys = []string{key}
	if k := core.Resolve(in).Keys["sarah-admin"]; !slices.Equal(k.Keys, []string{key}) {
		t.Errorf("keys %+v", k)
	}

	// A delegated host has no admin accounts and honours no ticket (R7).
	d := input(t)
	d.Checkpoint.Tickets = []verify.Ticket{{ApprovalID: sarahTicket.ApprovalID, Account: "tim-admin", UID: 25001, HostKey: hostKey,
		MinPolicySerial: 1, IssuedAt: issued, ExpiresAt: issued + 7200}}
	p := core.Resolve(d)
	if _, ok := p.Grants["tim-admin"]; ok || len(p.AdminSources) != 0 {
		t.Errorf("a delegated host serves tim-admin: %+v", p.Grants["tim-admin"])
	}
}

// "two tickets for one account with a gap between them that the agent slept
// through": one ends at 13:30, the other starts at 14:30, and the agent runs
// again at 15:00. The account is torn down before the newer ticket is
// honoured.
func TestTicketGap(t *testing.T) {
	in := protected(t)
	second := sarahTicket
	second.ApprovalID, second.IssuedAt, second.ExpiresAt = "apr-01jf3k9t7q2m8x4v6b0n5c1d2f", at1330+3600, at1330+7200
	in.Checkpoint.Tickets = append(in.Checkpoint.Tickets, second)
	before := core.Resolve(in)
	if before.AdminSources["sarah-admin"].End != at1330 {
		t.Fatalf("sources %+v", before.AdminSources)
	}
	had := state.InPlace{Table: &before.Table, AdminSources: before.AdminSources}
	in.Wall = at1330 + 5400
	p := core.Resolve(in)
	if !active(p, "sarah-admin") || p.Sudo["sarah-admin"].Deadline != at1330+7200 {
		t.Fatalf("sarah-admin under the second ticket %+v", p.Sudo["sarah-admin"])
	}
	got := core.FactTeardowns(&had, p)
	if len(got) != 1 || got[0].Name != "sarah-admin" || got[0].Event != core.EventAdminInactive {
		t.Errorf("teardowns %+v", got)
	}

	// Tickets that overlap leave no gap: the record runs to the end of
	// the later one, and nothing is torn down.
	in = protected(t)
	second.IssuedAt = at1330 - 600
	in.Checkpoint.Tickets = append(in.Checkpoint.Tickets, second)
	before = core.Resolve(in)
	if before.AdminSources["sarah-admin"].End != at1330+7200 {
		t.Fatalf("sources %+v", before.AdminSources)
	}
	had = state.InPlace{Table: &before.Table, AdminSources: before.AdminSources}
	in.Wall = at1330 + 5400
	if got := core.FactTeardowns(&had, core.Resolve(in)); len(got) != 0 {
		t.Errorf("teardowns %+v", got)
	}
}

// "an outer account named tim-admin, one with UID 25001" (step 5 rejects
// both; resolution does not serve them either), and "sudo on a protected tag
// ...; a login list on an admin-only tag" (step 10 rejects both; resolution
// gives nothing for them either).
func TestOuterCannotAdd(t *testing.T) {
	in := protected(t)
	accts := &in.Checkpoint.Payload.Accounts
	*accts = append(*accts, outer.Account{Username: "tim-admin", UID: 10077, Status: outer.Active, Keys: []string{"ssh-ed25519 AAAA"}},
		outer.Account{Username: "mallory", UID: 25001, Status: outer.Active, Keys: []string{"ssh-ed25519 AAAA"}})
	in.Checkpoint.Payload.Tags[0].Login = []string{"mallory", "priya", "sarah", "tim-admin"}
	in.Checkpoint.Payload.Tags[0].Delegated = &outer.Delegated{Sudo: []string{"priya", "sarah"}}
	p := core.Resolve(in)
	if a, _ := p.Table.Account("tim-admin"); a.UID != 25001 || p.Keys["tim-admin"].Keys[0] == "ssh-ed25519 AAAA" {
		t.Errorf("tim-admin %+v, keys %+v", a, p.Keys["tim-admin"])
	}
	if _, ok := p.Table.Account("mallory"); ok {
		t.Error("mallory is served")
	}
	if len(p.Sudo) != 2 || p.Grants["priya"].Sudo {
		t.Errorf("sudo %v", p.Sudo)
	}

	in = protected(t)
	adminOnly(&in)
	in.Checkpoint.Payload.Tags[0].Login = []string{"priya", "sarah"}
	p = core.Resolve(in)
	if !p.AdminOnly || slices.ContainsFunc(p.Table.Accounts, func(a state.Account) bool { return !strings.HasSuffix(a.Name, "-admin") }) {
		t.Errorf("an admin-only host serves %v", names(p.Table))
	}
}

// R6 and "a host that becomes admin-only while normal accounts have
// sessions": every normal account is torn down with event 6, locked entries
// too; the admin accounts are not, and the host binds no normal account.
func TestBecomesAdminOnly(t *testing.T) {
	in := protected(t)
	in.Bindings.AddAccount("gone", 10099)
	old := core.Resolve(in)
	in.Bindings = old.Bind
	in.Bindings.AddAccount("gone", 10099)
	adminOnly(&in)
	p := core.Resolve(in)
	if !p.AdminOnly || !slices.Equal(names(p.Table), []string{"sarah-admin", "tim-admin"}) {
		t.Fatalf("admin-only %v serves %v", p.AdminOnly, names(p.Table))
	}
	if slices.ContainsFunc(p.Bind.Accounts, func(b state.Binding) bool { return !strings.HasSuffix(b.Name, "-admin") }) {
		t.Errorf("binds %+v", p.Bind.Accounts)
	}
	if len(p.LocalGroups) != 0 || len(p.Keys) != 2 {
		t.Errorf("local groups %v keys %v", p.LocalGroups, p.Keys)
	}
	got := core.Teardowns(old, p, 7)
	var torn []string
	for _, td := range got {
		torn = append(torn, td.Name)
		if td.Event != core.EventAdminOnly {
			t.Errorf("%+v", td)
		}
	}
	if !slices.Equal(torn, []string{"gone", "priya", "sarah"}) {
		t.Errorf("torn down %v", torn)
	}
	// Once admin-only, nothing more.
	if got := core.Teardowns(p, p, 8); len(got) != 0 {
		t.Errorf("again %+v", got)
	}
}

// R14, events 3 and 4, at a commit: suspended, held, last source gone,
// left the snapshot; a key removed (adding one is not an event).
func TestAdminTeardowns(t *testing.T) {
	two := verifytest.AdminAccount("other", 1, 1).Keys[0]
	base := func(t *testing.T) core.Input {
		in := protected(t)
		in.Checkpoint.Snapshot.AdminAccounts[1].Keys = append(in.Checkpoint.Snapshot.AdminAccounts[1].Keys, two)
		return in
	}
	cases := []struct {
		name   string
		change func(*core.Input)
		event  int
	}{
		{"suspended", func(in *core.Input) { in.Checkpoint.Payload.Accounts[3].Status = outer.Removed }, core.EventAdminInactive},
		{"held", func(in *core.Input) { in.Holds = map[string]int64{"tim-admin": 18} }, core.EventAdminInactive},
		{"its standing entry removed", func(in *core.Input) { in.Checkpoint.Snapshot.Tags[0].StandingAdmins = nil }, core.EventAdminInactive},
		{"left the snapshot", func(in *core.Input) { in.Checkpoint.Snapshot.AdminAccounts = in.Checkpoint.Snapshot.AdminAccounts[:1] }, core.EventAdminInactive},
		{"a key removed", func(in *core.Input) {
			in.Checkpoint.Snapshot.AdminAccounts[1].Keys = in.Checkpoint.Snapshot.AdminAccounts[1].Keys[:1]
		}, core.EventAdminKey},
		{"a key added", func(in *core.Input) {
			in.Checkpoint.Snapshot.AdminAccounts[1].Keys = append(in.Checkpoint.Snapshot.AdminAccounts[1].Keys, verifytest.AdminAccount("third", 1, 1).Keys[0])
		}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := base(t)
			old := core.Resolve(in)
			in.Bindings = old.Bind
			c.change(&in)
			got := core.Teardowns(old, core.Resolve(in), 9)
			if c.event == 0 {
				if len(got) != 0 {
					t.Errorf("teardowns %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Name != "tim-admin" || got[0].UID != 25001 || got[0].Event != c.event {
				t.Errorf("teardowns %+v", got)
			}
		})
	}
	// A revoked ticket: sarah-admin's last source.
	in := base(t)
	old := core.Resolve(in)
	in.Checkpoint.Snapshot.RevokedApprovals = []string{sarahTicket.ApprovalID}
	if got := core.Teardowns(old, core.Resolve(in), 9); len(got) != 1 || got[0].Name != "sarah-admin" || got[0].Event != core.EventAdminInactive {
		t.Errorf("revoked: %+v", got)
	}
}

// "a wall clock set ahead and then corrected, with a ticket and a
// revocation in between". C3: "A deadline that looked passed can become
// current again"; "Nothing is forgotten on a clock's word."
func TestClockAheadThenCorrected(t *testing.T) {
	in := protected(t)
	in.Wall = at1330 + 86400*2 // two days ahead
	if p := core.Resolve(in); !locked(p, "sarah-admin") {
		t.Fatal("sarah-admin is active with the clock past her ticket")
	}
	// Corrected: the ticket counts again.
	in.Wall = issued + 3600
	if p := core.Resolve(in); !active(p, "sarah-admin") {
		t.Fatal("the corrected clock did not bring the ticket back")
	}
	// With a revocation committed in between, it does not, even after a
	// later snapshot leaves the revocation out.
	in.Revoked = core.NextRevoked(nil, false, &verify.Snapshot{RevokedApprovals: []string{sarahTicket.ApprovalID}})
	in.Checkpoint.Snapshot.RevokedApprovals = nil
	if p := core.Resolve(in); !locked(p, "sarah-admin") {
		t.Error("a remembered revocation was forgotten")
	}
}

// "a single admin with every quorum at 1 ... a ticket for their own admin
// account, a reinstatement of it, and one of their two keys dropped": with
// the signatures checked at step 9, what the host does is the same as for
// anyone's account.
func TestSingleAdmin(t *testing.T) {
	in := protected(t)
	in.Checkpoint.Snapshot.Tags[0].StandingAdmins = nil
	tim := verify.Ticket{ApprovalID: "apr-01jf3k9t7q2m8x4v6b0n5c1d2g", Account: "tim-admin", UID: 25001, Tag: "inference",
		MinPolicySerial: 18, IssuedAt: issued, ExpiresAt: issued + 7200}
	in.Checkpoint.Tickets = []verify.Ticket{tim}
	if p := core.Resolve(in); !active(p, "tim-admin") || p.Sudo["tim-admin"].Deadline != issued+7200 {
		t.Errorf("tim-admin under his own ticket %+v", p.Sudo["tim-admin"])
	}
}

func TestLocalGroups(t *testing.T) {
	cases := []struct {
		name   string
		change func(*core.Input)
		why    string
	}{
		{"allowed", func(*core.Input) {}, ""},
		{"does not exist", func(in *core.Input) { in.Facts.Groups = in.Facts.Groups[:3] }, "does not exist"},
		{"GID 0", func(in *core.Input) { in.Facts.Groups[3].GID = 0 }, "GID is 0"},
		{"shares its GID with docker", func(in *core.Input) { in.Facts.Groups[3].GID = 999 }, "refused local group docker"},
		{"shares its GID with video", func(in *core.Input) { in.Facts.Groups[3].GID = 44 }, "video has the same GID"},
		{"named by a sudo rule", func(in *core.Input) { in.Facts.SudoersGroups = []string{"render"} }, "sudo rule"},
		{"named by GID in a sudo rule", func(in *core.Input) { in.Facts.SudoersGroups = []string{"#109"} }, "sudo rule"},
		{"sudoers not read", func(in *core.Input) { in.Facts.SudoersUnknown = true }, "could not all be read"},
		{"under two GIDs", func(in *core.Input) {
			in.Facts.Groups = append(in.Facts.Groups, core.LocalGroup{Name: "render", GID: 110})
		}, "more than one GID"},
		{"a refused group the snapshot allows", func(in *core.Input) {
			in.Checkpoint.Snapshot.Tags[0].AllowedLocalGroups = []string{"docker"}
			in.Checkpoint.Payload.Tags[0].LocalGroups[0].Group = "docker"
		}, "refused local group"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := protected(t)
			in.Facts.Groups = []core.LocalGroup{{Name: "root", GID: 0}, {Name: "docker", GID: 999}, {Name: "video", GID: 44}, {Name: "render", GID: 109}}
			c.change(&in)
			p := core.Resolve(in)
			if c.why == "" {
				if len(p.LocalGroups) != 1 {
					t.Errorf("local groups %+v, reports %v", p.LocalGroups, p.Reports)
				}
				return
			}
			if len(p.LocalGroups) != 0 || len(p.Grants["sarah"].LocalGroups) != 0 {
				t.Errorf("local groups %+v", p.LocalGroups)
			}
			if !slices.ContainsFunc(p.Reports, func(r string) bool { return strings.Contains(r, c.why) }) {
				t.Errorf("reports %v, want %q", p.Reports, c.why)
			}
		})
	}
}

// "a local_groups entry on a protected tag for a group the tag does not
// allow, and one that another tag of the same host allows; a snapshot that
// allows docker". A login on any of the host's tags counts (R15).
func TestLocalGroupsPerTag(t *testing.T) {
	in := protected(t)
	snap := in.Checkpoint.Snapshot
	snap.Tags = append(snap.Tags, verify.Tag{Name: "jobs", Kind: verify.Protected, AllowedLocalGroups: []string{"video"}})
	snap.Hosts[0].Tags = []string{"inference", "jobs"}
	// inference lists video, which only jobs allows; jobs lists render,
	// which only inference allows.
	in.Checkpoint.Payload.Tags = []outer.Tag{
		{Name: "inference", Login: []string{"priya", "sarah"}, LocalGroups: []outer.LocalGroup{{Group: "render", Members: []string{"priya"}}, {Group: "video", Members: []string{"priya"}}}},
		{Name: "jobs", LocalGroups: []outer.LocalGroup{{Group: "render", Members: []string{"sarah"}}, {Group: "video", Members: []string{"sarah"}}}},
	}
	p := core.Resolve(in)
	if got := p.LocalGroups["render"].Members; !slices.Equal(got, []string{"priya"}) {
		t.Errorf("render %v", got)
	}
	if got := p.LocalGroups["video"].Members; !slices.Equal(got, []string{"sarah"}) {
		t.Errorf("video %v", got)
	}
	if n := len(slices.DeleteFunc(slices.Clone(p.Reports), func(r string) bool { return !strings.Contains(r, "allowed_local_groups") })); n != 2 {
		t.Errorf("reports %v", p.Reports)
	}
}

// Local group memberships lapse at their deadline, go in a clock fault, are
// not added in take-away mode, and are never an admin account's.
func TestLocalGroupWindows(t *testing.T) {
	in := protected(t)
	in.Wall = issued + verifytest.TTLLogin
	in.InPlace.LocalGroups = map[string]state.LocalGroupRecord{"render": {GID: 109, Members: map[string]state.Status{"sarah": state.Done}}}
	p := core.Resolve(in)
	if len(p.LocalGroups) != 0 || !slices.Equal(p.Grants["sarah"].LocalGroups, []string{"render"}) {
		t.Errorf("stale: %+v, %+v", p.LocalGroups, p.Grants["sarah"])
	}

	in = protected(t)
	in.Wall = in.Floor - core.ClockFault - 1
	if p := core.Resolve(in); len(p.LocalGroups) != 0 {
		t.Errorf("clock fault: %+v", p.LocalGroups)
	}

	// Delegated: the privileged window.
	d := input(t)
	d.Wall = issued + verifytest.TTLPrivileged
	if p := core.Resolve(d); len(p.LocalGroups) != 0 {
		t.Errorf("delegated past the privileged window: %+v", p.LocalGroups)
	}

	// Take-away mode keeps only what was done, under the same GID, for an
	// account it keeps unlocked.
	d = input(t)
	d.Checkpoint.TTL.Login = verifytest.TTLPrivileged * 2
	d.Checkpoint.TTL.Privileged = verifytest.TTLPrivileged * 4
	d.Wall = issued + verifytest.TTLPrivileged*2
	full := core.Resolve(input(t))
	d.InPlace.Table = &full.Table
	d.InPlace.LocalGroups = map[string]state.LocalGroupRecord{"docker": {GID: 999, Members: map[string]state.Status{"priya": state.Done, "sarah": state.Entered}}}
	p = core.Resolve(d)
	if !p.TakeAway || !slices.Equal(p.LocalGroups["docker"].Members, []string{"priya"}) {
		t.Errorf("take-away %v: %+v", p.TakeAway, p.LocalGroups)
	}

	// An admin account listed in a local group gets nothing.
	in = protected(t)
	in.Checkpoint.Payload.Tags[0].LocalGroups[0].Members = []string{"sarah", "sarah-admin"}
	if got := core.Resolve(in).LocalGroups["render"].Members; !slices.Equal(got, []string{"sarah"}) {
		t.Errorf("render %v", got)
	}
}

// R14, event 2: a local group lost by policy; a check that starts failing
// on the host's facts is not a loss by policy.
func TestLocalGroupTeardown(t *testing.T) {
	in := protected(t)
	old := core.Resolve(in)
	in.Bindings = old.Bind
	in.Checkpoint.Payload.Tags[0].LocalGroups[0].Members = []string{"priya"}
	got := core.Teardowns(old, core.Resolve(in), 3)
	if len(got) != 1 || got[0].Name != "sarah" || got[0].Event != core.EventSensitive || !strings.Contains(got[0].Reason, "render") {
		t.Errorf("teardowns %+v", got)
	}
	in = protected(t)
	had := state.InPlace{Table: &old.Table}
	in.Facts.SudoersGroups = []string{"render"}
	if got := core.FactTeardowns(&had, core.Resolve(in)); len(got) != 0 {
		t.Errorf("a failed check tore down %+v", got)
	}
}

// C3, condition 5: a local group that lists a managed name is a clash,
// unless the in-place record holds the membership as the agent's own,
// entered, done or being withdrawn, under the same GID.
func TestLocalGroupMembershipClash(t *testing.T) {
	in := protected(t)
	in.Facts.Groups[2].Members = []string{"sarah", "sarah-admin"}
	p := core.Resolve(in)
	for _, name := range []string{"sarah", "sarah-admin"} {
		if !slices.ContainsFunc(p.Skipped, func(s core.Skip) bool { return s.Name == name }) {
			t.Errorf("%s is not skipped: %+v", name, p.Skipped)
		}
	}
	for _, status := range []state.Status{state.Entered, state.Done, state.Withdrawing} {
		in.InPlace.LocalGroups = map[string]state.LocalGroupRecord{"render": {GID: 109, Members: map[string]state.Status{"sarah": status}}}
		p = core.Resolve(in)
		if slices.ContainsFunc(p.Skipped, func(s core.Skip) bool { return s.Name == "sarah" }) {
			t.Errorf("%s: the agent's own membership is a clash", status)
		}
		if !slices.ContainsFunc(p.Skipped, func(s core.Skip) bool { return s.Name == "sarah-admin" }) {
			t.Errorf("%s: sarah-admin is not skipped", status)
		}
	}
	// Recorded under another GID: not the agent's.
	in.InPlace.LocalGroups = map[string]state.LocalGroupRecord{"render": {GID: 110, Members: map[string]state.Status{"sarah": state.Done}}}
	if p = core.Resolve(in); !slices.ContainsFunc(p.Skipped, func(s core.Skip) bool { return s.Name == "sarah" }) {
		t.Error("a membership recorded under another GID is the agent's")
	}
}

// Admin accounts are bound and checked like any account: a clash with a
// local account or a contradicted binding skips one, and a reconcile serves
// only what a commit has bound.
func TestAdminSkips(t *testing.T) {
	in := protected(t)
	in.Facts.Users = append(in.Facts.Users, core.LocalUser{Name: "tim-admin", UID: 2001})
	p := core.Resolve(in)
	if _, ok := p.Table.Account("tim-admin"); ok || !slices.ContainsFunc(p.Skipped, func(s core.Skip) bool { return s.Name == "tim-admin" }) {
		t.Errorf("tim-admin %+v", p.Skipped)
	}

	in = protected(t)
	in.Bindings.AddAccount("tim-admin", 25009)
	p = core.Resolve(in)
	if a, _ := p.Table.Account("tim-admin"); a.UID != 25009 || !a.Locked || a.Home != "/var/lib/bunkhouse/admin-homes/tim-admin" || a.Gecos != "admin account of tim" {
		t.Errorf("the bound tim-admin %+v", a)
	}
	checkTable(t, p.Table)

	in = protected(t)
	in.Commit = false
	if p := core.Resolve(in); len(p.Table.Accounts) != 0 {
		t.Errorf("a reconcile serves unbound %v", names(p.Table))
	}
}
