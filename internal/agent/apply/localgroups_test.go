package apply_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/authkeys/table"
)

const renderGID = 107

// withRender gives sarah the local group render, GID 107, until deadline.
func withRender(p core.Plan, deadline int64) core.Plan {
	p.LocalGroups = map[string]core.LocalGroupGrant{"render": {GID: renderGID, Members: []string{userName}, Deadline: deadline}}
	g := p.Grants[userName]
	g.LocalGroups = []string{"render"}
	p.Grants[userName] = g
	return p
}

// addRender puts the local group render in the host's files, listing
// members.
func addRender(f *fakesystem.Fake, members string) {
	f.Files["/etc/group"] = append(f.Files["/etc/group"], fmt.Sprintf("render:x:%d:%s\n", renderGID, members)...)
	f.Files["/etc/gshadow"] = append(f.Files["/etc/gshadow"], "render:!::"+members+"\n"...)
}

// groupLine returns the line of group in file.
func groupLine(f *fakesystem.Fake, file, group string) string {
	for line := range strings.SplitSeq(string(f.Files[file]), "\n") {
		if strings.HasPrefix(line, group+":") {
			return line
		}
	}
	return ""
}

func TestLocalGroupGranted(t *testing.T) {
	h := newHost(t)
	h.fake.After = groupInvariants(t, h)
	addRender(h.fake, "")
	login := int64(issued + 7*86400)
	h.mustApply(withRender(protected{now: issued + 60}.plan(), login))

	// After the table, so that the member resolves.
	if i, j := slices.Index(h.fake.Ops, "replace "+table.Path), slices.Index(h.fake.Ops, "gpasswd -a sarah render"); i < 0 || j < i {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if l := groupLine(h.fake, "/etc/group", "render"); l != "render:x:107:sarah" {
		t.Errorf("/etc/group: %q", l)
	}
	if l := groupLine(h.fake, "/etc/gshadow", "render"); l != "render:!::sarah" {
		t.Errorf("/etc/gshadow: %q", l)
	}
	if rec := h.store.State().InPlace.LocalGroups["render"]; rec.GID != renderGID || !maps.Equal(rec.Members, map[string]state.Status{userName: state.Done}) {
		t.Errorf("record %+v", rec)
	}

	// Again: nothing changes.
	h.fake.Ops = nil
	h.mustApply(withRender(protected{now: issued + 120}.plan(), login))
	if len(h.fake.Ops) != 0 {
		t.Errorf("again: %q", h.fake.Ops)
	}

	// A loss by policy: removed before the table changes, and the record
	// cleared. The teardown is the resolution's to record (R14, event 2).
	h.fake.Running[userUID] = true
	h.mustApply(protected{now: issued + 180}.plan())
	if l := groupLine(h.fake, "/etc/group", "render"); l != "render:x:107:" {
		t.Errorf("/etc/group: %q", l)
	}
	if l := groupLine(h.fake, "/etc/gshadow", "render"); l != "render:!::" {
		t.Errorf("/etc/gshadow: %q", l)
	}
	if got := h.store.State().InPlace.LocalGroups; len(got) != 0 {
		t.Errorf("record %+v", got)
	}
	if groupLine(h.fake, "/etc/group", "docker") != "docker:x:999:lou" {
		t.Error("another group changed")
	}
}

func TestLocalGroupLapse(t *testing.T) {
	login := int64(issued + 7*86400)
	for _, tt := range []struct {
		name string
		plan func(p core.Plan) core.Plan
	}{
		{"past its deadline", func(p core.Plan) core.Plan {
			p = withRender(p, login)
			p.Now, p.Stale, p.TakeAway = login, true, true
			return p
		}},
		{"a clock fault", func(p core.Plan) core.Plan {
			p = withRender(p, login)
			p.ClockFault, p.TakeAway = true, true
			p.Keys = map[string]state.KeysFile{}
			return p
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t)
			h.fake.After = groupInvariants(t, h)
			addRender(h.fake, "")
			h.mustApply(withRender(protected{now: issued + 60}.plan(), login))
			h.fake.Running[userUID] = true

			h.fake.Ops = nil
			h.mustApply(tt.plan(protected{now: issued + 120}.plan()))
			if !slices.Contains(h.fake.Ops, "gpasswd -d sarah render") {
				t.Errorf("ops %q", h.fake.Ops)
			}
			if l := groupLine(h.fake, "/etc/group", "render"); l != "render:x:107:" {
				t.Errorf("/etc/group: %q", l)
			}
			// A lapse: no session is ended.
			if !h.fake.Running[userUID] || slices.ContainsFunc(h.fake.Ops, func(op string) bool { return strings.HasPrefix(op, "end ") }) {
				t.Errorf("a lapse ended sessions: %q", h.fake.Ops)
			}
			if len(h.store.State().InPlace.LocalGroups) != 0 {
				t.Errorf("record %+v", h.store.State().InPlace.LocalGroups)
			}
		})
	}
}

func TestLocalGroupTakeAway(t *testing.T) {
	login := int64(issued + 7*86400)
	h := newHost(t)
	addRender(h.fake, "")
	h.fake.Files["/etc/group"] = append(h.fake.Files["/etc/group"], "video:x:44:\n"...)
	h.mustApply(withRender(protected{now: issued + 60}.plan(), login))

	// Take-away mode keeps what is in place and adds no membership.
	p := withRender(protected{now: issued + 120}.plan(), login)
	p.LocalGroups["video"] = core.LocalGroupGrant{GID: 44, Members: []string{userName}, Deadline: login}
	p.TakeAway = true
	h.fake.Ops = nil
	h.mustApply(p)
	if len(h.fake.Ops) != 0 {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if groupLine(h.fake, "/etc/group", "video") != "video:x:44:" || groupLine(h.fake, "/etc/group", "render") != "render:x:107:sarah" {
		t.Errorf("/etc/group:\n%s", h.fake.Files["/etc/group"])
	}
}

// TestLocalGroupNotOurs: only memberships the agent wrote are removed, and
// one it finds and did not write is never taken as its own.
func TestLocalGroupNotOurs(t *testing.T) {
	login := int64(issued + 7*86400)
	h := newHost(t)
	addRender(h.fake, userName)
	if err := h.apply(withRender(protected{now: issued + 60}.plan(), login)); err == nil {
		t.Error("no error for a membership the agent did not write")
	}
	if len(h.store.State().InPlace.LocalGroups) != 0 {
		t.Errorf("record %+v", h.store.State().InPlace.LocalGroups)
	}
	h.mustApply(protected{now: issued + 120}.plan())
	if l := groupLine(h.fake, "/etc/group", "render"); l != "render:x:107:sarah" {
		t.Errorf("a membership the agent did not write was removed: %q", l)
	}

	// Named only as an administrator in /etc/gshadow, or in another case:
	// still not the agent's.
	for _, shadow := range []string{"render:!:sarah:", "render:!::Sarah"} {
		h := newHost(t)
		addRender(h.fake, "")
		h.fake.Files["/etc/gshadow"] = []byte(strings.Replace(string(h.fake.Files["/etc/gshadow"]), "render:!::", shadow, 1))
		h.apply(withRender(protected{now: issued + 60}.plan(), login))
		if slices.Contains(h.fake.Ops, "gpasswd -a sarah render") {
			t.Errorf("%s: added", shadow)
		}
	}
}

// TestLocalGroupHostChecks: a group that does not exist is never created, a
// group whose GID is no longer the one the facts gave gets nobody, and an
// admin account never gets a local group.
func TestLocalGroupHostChecks(t *testing.T) {
	login := int64(issued + 7*86400)
	for _, tt := range []struct {
		name  string
		setup func(h *host)
		plan  func(p core.Plan) core.Plan
	}{
		{"missing", func(h *host) {}, func(p core.Plan) core.Plan { return p }},
		{"another GID", func(h *host) {
			h.fake.Files["/etc/group"] = append(h.fake.Files["/etc/group"], "render:x:999:\n"...)
		}, func(p core.Plan) core.Plan { return p }},
		{"two lines", func(h *host) {
			addRender(h.fake, "")
			h.fake.Files["/etc/group"] = append(h.fake.Files["/etc/group"], "render:x:999:\n"...)
		}, func(p core.Plan) core.Plan { return p }},
		{"an admin account", func(h *host) { addRender(h.fake, "") }, func(p core.Plan) core.Plan {
			p.LocalGroups["render"] = core.LocalGroupGrant{GID: renderGID, Members: []string{adminName}, Deadline: login}
			return p
		}},
		{"a blocked account", func(h *host) {
			addRender(h.fake, "")
			h.fake.Running[userUID], h.fake.Stubborn[userUID] = true, true
			h.owe(state.Teardown{Name: userName, UID: userUID, Reason: "test", Since: issued, Event: 2})
		}, func(p core.Plan) core.Plan { return p }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t)
			tt.setup(h)
			before := string(h.fake.Files["/etc/group"])
			h.apply(tt.plan(withRender(protected{now: issued + 60, w: issued + 3600, end: issued + 3600}.plan(), login)))
			if got := string(h.fake.Files["/etc/group"]); got != before {
				t.Errorf("/etc/group\n%s\nwas\n%s", got, before)
			}
			if len(h.store.State().InPlace.LocalGroups) != 0 {
				t.Errorf("record %+v", h.store.State().InPlace.LocalGroups)
			}
		})
	}
}

// groupInvariants checks, after every change, that the group files list
// sarah in render only while the table on disk serves her unlocked, and that
// every admin account the table has active has its sources recorded.
func groupInvariants(t *testing.T, h *host) func(f *fakesystem.Fake, op string) {
	inv := invariants(t)
	return func(f *fakesystem.Fake, op string) {
		inv(f, op)
		accounts := map[string]table.Account{}
		if b, ok := f.Files[table.Path]; ok {
			tbl, err := table.Parse(b)
			if err != nil {
				return
			}
			list, _ := tbl.Accounts()
			for _, a := range list {
				accounts[a.Name] = a
			}
		}
		for _, file := range []string{"/etc/group", "/etc/gshadow"} {
			line := groupLine(f, file, "render")
			for _, m := range strings.Split(line[strings.LastIndex(line, ":")+1:], ",") {
				if a, ok := accounts[m]; m != "" && (!ok || a.Shell == core.LockedShell) {
					t.Errorf("after %s %s lists %s and the table has %+v", op, file, m, a)
				}
			}
		}
		st := h.store.State()
		for name, a := range accounts {
			if strings.HasSuffix(name, "-admin") && a.Shell != core.LockedShell {
				if src, ok := st.InPlace.AdminSources[name]; !ok || src.UID != a.UID {
					t.Errorf("after %s %s is active and its sources are not recorded", op, name)
				}
			}
		}
	}
}

// TestCrashLocalGroupsAndAdminSources crashes the agent in place of each
// change, and just after each, of a reconcile that grants and then of one
// that withdraws an admin account and a local group membership, restarts
// it, and checks that the restart finishes or undoes what was begun.
func TestCrashLocalGroupsAndAdminSources(t *testing.T) {
	login := int64(issued + 7*86400)
	w := int64(issued + 4*3600)
	granted := withRender(protected{now: issued + 60, w: w, end: w}.plan(), login)
	withdrawn := protected{now: issued + 120}.plan()
	scenarios := []struct {
		name  string
		setup func(h *host)
		plan  core.Plan
	}{
		{"the grants", func(h *host) {}, granted},
		{"the withdrawals", func(h *host) {
			h.mustApply(granted)
			h.fake.Running[adminUID] = true
			h.owe(state.Teardown{Name: adminName, UID: adminUID, Reason: "its last source ended", Since: issued + 120, Event: 3})
		}, withdrawn},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			base := newHost(t)
			addRender(base.fake, "")
			sc.setup(base)
			before := base.save()

			clean := restore(t, before)
			clean.fake.After = groupInvariants(t, clean)
			clean.mustApply(sc.plan)
			clean.mustApply(sc.plan)
			steps := clean.fake.Changes()
			want := clean.fake.Files
			wantState := clean.store.State().InPlace
			if steps == 0 {
				t.Fatal("the scenario changes nothing")
			}

			for k := 1; k <= steps; k++ {
				for _, after := range []bool{false, true} {
					t.Run(fmt.Sprint("crash at ", k, " after ", after), func(t *testing.T) {
						h := restore(t, before)
						inv := groupInvariants(t, h)
						if after {
							h.fake.After = func(f *fakesystem.Fake, op string) {
								inv(f, op)
								if f.Changes() == k {
									panic(fakesystem.Crash{Op: op})
								}
							}
						} else {
							h.fake.After = inv
							h.fake.CrashAt = k
						}
						func() {
							defer func() {
								if r := recover(); r != nil {
									if _, ok := r.(fakesystem.Crash); !ok {
										panic(r)
									}
								}
							}()
							h.apply(sc.plan)
						}()
						h.fake.CrashAt = 0
						h.fake.After = inv
						h.reopen()
						h.mustApply(sc.plan)
						h.mustApply(sc.plan)
						if !maps.EqualFunc(h.fake.Files, want, func(a, b []byte) bool { return string(a) == string(b) }) {
							t.Errorf("after the restart the files differ:\n%s\nwant\n%s", h.fake.Files["/etc/group"], want["/etc/group"])
						}
						got := h.store.State().InPlace
						if !maps.EqualFunc(got.LocalGroups, wantState.LocalGroups, func(a, b state.LocalGroupRecord) bool {
							return a.GID == b.GID && maps.Equal(a.Members, b.Members)
						}) || !maps.Equal(got.AdminSources, wantState.AdminSources) {
							t.Errorf("records %+v %+v, want %+v %+v", got.LocalGroups, got.AdminSources, wantState.LocalGroups, wantState.AdminSources)
						}
						if owed := h.store.State().Owed; len(owed) != 0 {
							t.Errorf("owed after the restart %+v", owed)
						}
					})
				}
			}
		})
	}
}
