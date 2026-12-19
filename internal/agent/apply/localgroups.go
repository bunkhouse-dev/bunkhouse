package apply

import (
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/state"
)

// The host's own group files, where local group memberships are written.
// C4: local groups are not in the table.
const (
	GroupFile   = "/etc/group"
	GShadowFile = "/etc/gshadow"
)

// localGroup is what the host's group files say about one local group.
type localGroup struct {
	exists  bool     // GroupFile has it
	gids    []string // the GID field of each of its lines in GroupFile
	members []string // the members of every line, in both files
	admins  []string // the administrators of its lines in GShadowFile
}

// readLocalGroup reads the lines of group in GroupFile and GShadowFile. A
// missing GShadowFile lists nothing.
func readLocalGroup(r *run, group string) (localGroup, error) {
	var g localGroup
	for _, file := range []string{GroupFile, GShadowFile} {
		b, err := r.Sys.ReadFile(file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return localGroup{}, err
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			if field(line, 0) != group {
				continue
			}
			if file == GroupFile {
				g.exists = true
				g.gids = append(g.gids, field(line, 2))
			} else {
				g.admins = append(g.admins, splitMembers(field(line, 2))...)
			}
			g.members = append(g.members, splitMembers(field(line, 3))...)
		}
	}
	return g, nil
}

// hasGID reports whether every line of the group in GroupFile has gid.
func (g localGroup) hasGID(gid uint32) bool {
	want := strconv.FormatUint(uint64(gid), 10)
	return g.exists && !slices.ContainsFunc(g.gids, func(s string) bool { return s != want })
}

// lists reports whether either file lists name as a member, as gpasswd
// compares it: the thing a withdrawal removes.
func (g localGroup) lists(name string) bool {
	return slices.Contains(g.members, name)
}

// names reports whether either file names name as a member or an
// administrator, case ignored: C3, condition 5, and "Wherever a name is
// still compared, case is ignored."
func (g localGroup) names(name string) bool {
	same := func(s string) bool { return strings.EqualFold(s, name) }
	return slices.ContainsFunc(g.members, same) || slices.ContainsFunc(g.admins, same)
}

// keepsMembership reports whether the plan still grants name in group under
// gid. A membership past its deadline by now, and every membership during
// a clock fault, is not granted: C3, "What ends each thing", a lapse, and
// "Clock fault", which withdraws "every membership of a local group". An
// admin account never gets a local group (R3).
func (r *run) keepsMembership(group string, gid uint32, name string) bool {
	g, ok := r.plan.LocalGroups[group]
	grant := r.plan.Grants[name]
	return ok && g.GID == gid && slices.Contains(g.Members, name) && r.plan.Now < g.Deadline &&
		!r.plan.ClockFault && grant.Login && !grant.Admin
}

// setMember records the status of name's membership of group.
func (r *run) setMember(group string, gid uint32, name string, status state.Status) error {
	return r.update(func(st *state.State) {
		if st.InPlace.LocalGroups == nil {
			st.InPlace.LocalGroups = map[string]state.LocalGroupRecord{}
		}
		rec, ok := st.InPlace.LocalGroups[group]
		if !ok {
			rec = state.LocalGroupRecord{GID: gid, Members: map[string]state.Status{}}
		}
		rec.Members = maps.Clone(rec.Members)
		if rec.Members == nil {
			rec.Members = map[string]state.Status{}
		}
		rec.Members[name] = status
		st.InPlace.LocalGroups[group] = rec
	})
}

// clearMember clears the record of name's membership of group, and the
// group's record with its last member.
func (r *run) clearMember(group, name string) error {
	return r.update(func(st *state.State) {
		rec, ok := st.InPlace.LocalGroups[group]
		if !ok {
			return
		}
		rec.Members = maps.Clone(rec.Members)
		delete(rec.Members, name)
		if len(rec.Members) == 0 {
			delete(st.InPlace.LocalGroups, group)
			return
		}
		st.InPlace.LocalGroups[group] = rec
	})
}

// withdrawLocalGroups removes every membership the agent wrote that the plan
// no longer grants, and every one a withdrawal left unfinished. Only the
// memberships the in-place record holds are ever removed: C3, condition 5,
// "other than the memberships the agent wrote". Each is a withdrawal in C3's
// order: the item says withdrawing, the member is removed from the group
// files, the item is cleared. No teardown follows from it here: a loss by
// policy is a teardown event the resolution records (R14, event 2), and a
// lapse is none. One that fails holds back its account's teardown
// ("Withdraw before ending sessions").
func (r *run) withdrawLocalGroups() {
	st := r.Store.State()
	for _, group := range slices.Sorted(maps.Keys(st.InPlace.LocalGroups)) {
		rec := st.InPlace.LocalGroups[group]
		for _, name := range slices.Sorted(maps.Keys(rec.Members)) {
			if rec.Members[name] != state.Withdrawing && r.keepsMembership(group, rec.GID, name) {
				continue
			}
			what := name + " in the local group " + group
			if err := r.setMember(group, rec.GID, name, state.Withdrawing); err != nil {
				r.fail("record the withdrawal of "+what, err)
				r.failed[name] = true
				continue
			}
			g, err := readLocalGroup(r, group)
			if err == nil && g.lists(name) {
				err = r.Sys.RemoveGroupMember(group, name)
			}
			if err != nil {
				r.fail("remove "+what, err)
				r.failed[name] = true
				continue
			}
			if err := r.clearMember(group, name); err != nil {
				r.fail("clear the record of "+what, err)
			}
		}
	}
}

// grantLocalGroups writes the memberships of the plan: C3, R3. Take-away
// mode adds none ("no group membership, managed or local, that it had not
// written"), and none is added past its deadline or during a clock fault.
// A member is added only once the table on disk serves it active under the
// UID of its grant, because the name must resolve. The group must still be
// in the host's files under the GID the facts gave it; a group that does not
// exist is never created. A group that already names the member, other than
// by a membership the agent wrote, is left alone: that membership is not the
// agent's, and the agent never takes it as its own.
func (r *run) grantLocalGroups(blocked map[string]bool) {
	if r.plan.TakeAway || r.plan.ClockFault {
		return
	}
	for _, group := range slices.Sorted(maps.Keys(r.plan.LocalGroups)) {
		want := r.plan.LocalGroups[group]
		if r.plan.Now >= want.Deadline {
			continue
		}
		if rec, ok := r.Store.State().InPlace.LocalGroups[group]; ok && rec.GID != want.GID {
			r.fail("grant the local group "+group, errors.New("memberships written under GID "+strconv.FormatUint(uint64(rec.GID), 10)+" are not all withdrawn"))
			continue
		}
		for _, name := range want.Members {
			grant := r.plan.Grants[name]
			if blocked[name] || r.failed[name] || !grant.Login || grant.Admin {
				continue
			}
			if a, ok := r.disk.Account(name); !ok || a.Locked || a.UID != grant.UID {
				continue
			}
			r.grantMember(group, want.GID, name)
		}
	}
}

// grantMember writes one membership in C3's order: the item is entered, the
// member is added to the group files, the item is marked done. An item that
// is entered, and whose member the files already list, is the agent's own
// write that a crash interrupted: C3, "After a crash, an item that is
// entered and not marked done counts as the agent's own".
func (r *run) grantMember(group string, gid uint32, name string) {
	what := name + " in the local group " + group
	status := r.Store.State().InPlace.LocalGroups[group].Members[name]
	g, err := readLocalGroup(r, group)
	if err != nil {
		r.fail("read the local group "+group, err)
		return
	}
	if !g.hasGID(gid) {
		r.Log.Warn("the local group is not in the host's files under the GID the facts gave it; nobody is added to it", "group", group, "gid", gid)
		return
	}
	switch {
	case status == state.Done && g.lists(name):
		return
	case status == "" && g.names(name):
		r.fail("grant "+what, errors.New("the group files already name the account, and not by a membership the agent wrote"))
		return
	case status == state.Entered && g.lists(name):
	default:
		if err := r.setMember(group, gid, name, state.Entered); err != nil {
			r.fail("enter "+what, err)
			return
		}
		if err := r.Sys.AddGroupMember(group, name); err != nil {
			r.fail("add "+what, err)
			return
		}
	}
	if err := r.setMember(group, gid, name, state.Done); err != nil {
		r.fail("mark "+what+" done", err)
	}
}
