package apply

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
)

// SudoersPrefix starts the name of every sudo drop-in the agent writes. The
// rest of the name is the account's.
const SudoersPrefix = "bunkhouse-"

// Reconciler carries a plan out: steps 3 to 6 of C3, "Order within a
// reconcile", with each action touching its record in the order C3 fixes and
// the table and keys files written in the order C4 fixes.
type Reconciler struct {
	Sys   system.System
	Store *state.Store
	Log   *slog.Logger
}

// run is one reconcile in progress.
type run struct {
	*Reconciler
	plan core.Plan
	errs []error

	// failed holds the accounts whose withdrawal failed: their teardown
	// waits ("Withdraw before ending sessions").
	failed map[string]bool

	// tableFailed is set when the table could not be withdrawn, and then
	// no teardown and no grant goes ahead.
	tableFailed bool

	// disk is the table on disk, as the last write left it.
	disk *state.Table

	// nfsProblems are what this reconcile found wrong with NFS.
	nfsProblems []string

	// nfs is the plan's NFS with its addresses worked out.
	nfs nfsWant

	// held are the admin dotfiles this reconcile did not write, with why,
	// and the shared homes it held back, for bunkhouse status.
	held []state.Refusal
}

func (r *run) fail(what string, err error) {
	r.errs = append(r.errs, fmt.Errorf("%s: %w", what, err))
	r.Log.Error("reconcile", "what", what, "error", err)
}

func (r *run) update(f func(*state.State)) error {
	return r.Store.Update(func(st *state.State) error { f(st); return nil })
}

// Reconcile brings the host in line with the plan. Steps 1 and 2, now and
// the resolution, are the caller's; the plan carries both. It returns every
// failure joined; a failure stops only what depends on it.
func (rc *Reconciler) Reconcile(p core.Plan) error {
	r := &run{Reconciler: rc, plan: p, failed: map[string]bool{}}
	r.report()

	// Step 3: "Record as owed every teardown event that time or the host's
	// facts have created since the last completed reconcile".
	st := rc.Store.State()
	if found := core.FactTeardowns(&st.InPlace, p); len(found) > 0 {
		if err := r.update(func(st *state.State) {
			for _, t := range found {
				st.AddOwed(t)
			}
		}); err != nil {
			r.fail("record owed teardowns", err)
			return errors.Join(r.errs...)
		}
	}

	switch p.Mode {
	case core.Serve, core.WithdrawAll:
	default:
		// Idle and Refuse: nothing is served and nothing is written.
		// Teardowns and restarts already owed are still carried out.
		r.restartOwed()
		r.teardowns()
		return r.finish()
	}

	want := p
	want.Sudo = maps.Clone(p.Sudo)
	if len(want.Sudo) > 0 || len(st.InPlace.Sudo) > 0 {
		classic, err := rc.Sys.SudoIsClassic()
		if err != nil {
			r.fail("find the active sudo", err)
		}
		if !classic {
			// C3: "On any other implementation the agent writes none
			// and removes the ones it wrote."
			want.Sudo = nil
			if err == nil && len(p.Sudo) > 0 {
				rc.Log.Warn("the active sudo is not classic sudo, so no sudo rule is written")
			}
		}
	}

	// Step 4: every withdrawal, then every owed teardown.
	r.withdrawSudo(want.Sudo)
	r.withdrawKeys(want.Keys)
	r.withdrawLocalGroups()
	r.withdrawServices()
	r.resolveNFSAddresses()
	r.withdrawNFS()
	r.withdrawSubIDs()
	r.withdrawSecrets()
	r.withdrawAdminDotfiles()
	r.withdrawTable(want.Table)
	r.clearAdminSources()
	r.teardowns()

	// Step 5: the grants, as far as take-away mode allows (the plan is
	// already restricted) and only for accounts that owe no teardown.
	if p.Mode == core.Serve && !r.tableFailed {
		blocked := r.blocked()
		r.grantTable(want.Table, blocked)
		r.grantHomes(blocked)
		r.grantLocalGroups(blocked)
		r.grantSubIDs(blocked)
		r.grantFolders()
		r.grantNFS()
		r.grantSecrets(blocked)
		r.grantServices()
		r.installAdminDotfiles(blocked)
		r.writeViews()
		r.grantKeys(want.Keys, blocked)
		r.grantSudo(want.Sudo, blocked)
	}
	r.recordNFS()
	// The per-person limits grant nothing, so they wait for no teardown
	// and no table.
	if p.Mode == core.Serve {
		r.keepLimits()
	}
	r.tidyServices()
	return r.finish()
}

// report logs what the plan says that a person should know.
func (r *run) report() {
	p := r.plan
	r.Log.Info("reconcile", "mode", p.Mode.String(), "now", p.Now, "take_away", p.TakeAway, "stale", p.Stale, "clock_fault", p.ClockFault)
	if p.Reason != "" {
		r.Log.Warn("reconcile", "mode", p.Mode.String(), "reason", p.Reason)
	}
	if p.ClockFault {
		r.Log.Warn("clock fault: the wall clock is more than 600 seconds behind the time floor; every key and sudo rule is withdrawn until it is corrected")
	}
	for _, s := range p.Skipped {
		kind := "account"
		if s.Group {
			kind = "group"
		}
		r.Log.Warn("skipped under R9", kind, s.Name, "id", s.ID, "reason", s.Reason)
	}
	for _, m := range p.Reports {
		r.Log.Warn(m)
	}
}

// finish is step 6: "Record that the reconcile completed", when it did. It
// also records what the reconcile refused or held back, in place of what
// the last one did, for bunkhouse status.
func (r *run) finish() error {
	refused := r.refusals()
	completed := len(r.errs) == 0
	if !completed && slices.Equal(r.Store.State().Refused, refused) {
		return errors.Join(r.errs...)
	}
	if err := r.update(func(st *state.State) {
		st.Refused = refused
		if !completed {
			return
		}
		st.LastReconcile = r.plan.Now
		// The agent is the one writer of the records, and it commits
		// only between reconciles, so the checkpoint is the one this
		// reconcile resolved.
		st.ReconciledPayload = ""
		if st.Checkpoint != nil {
			st.ReconciledPayload = st.Checkpoint.PayloadHash
		}
	}); err != nil {
		r.fail("record the reconcile", err)
	}
	return errors.Join(r.errs...)
}

// blocked returns the accounts whose grants wait, by name. An account that
// owes a teardown, by name or by UID: "No newer source is honoured before an
// owed teardown of the account is done", and a normal account "may log in
// again afterwards" (R14). Every admin account while a teardown of R14 event
// 6 is owed: R6, "No admin account becomes active there until that teardown
// has finished. If it cannot finish, the host stays without admin accounts
// and reports it." And an active admin account that the plan gives no
// record of its sources, which the host must hold before the account is
// active (C3, "What the host remembers").
func (r *run) blocked() map[string]bool {
	b := map[string]bool{}
	st := r.Store.State()
	adminOnly := false
	for _, t := range st.Owed {
		b[t.Name] = true
		for name, g := range r.plan.Grants {
			if g.UID == t.UID {
				b[name] = true
			}
		}
		if t.Event == 6 {
			adminOnly = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(r.plan.Grants)) {
		g := r.plan.Grants[name]
		if !g.Admin {
			continue
		}
		if adminOnly {
			if !b[name] {
				r.Log.Warn("R6: no admin account becomes active while the normal accounts of a newly admin-only host are not torn down", "account", name)
			}
			b[name] = true
			continue
		}
		if a, ok := r.plan.Table.Account(name); ok && !a.Locked {
			if src, ok := r.plan.AdminSources[name]; !ok || src.UID != a.UID {
				r.fail("grant "+name, errors.New("the plan has no record of the sources of the admin account"))
				b[name] = true
			}
		}
	}
	return b
}

// enterAdminSources records, for each admin account that t has active and
// that no teardown blocks, when its sources end, before t is written. C3,
// "What the host remembers": the in-place record holds "when each active
// admin account's sources end", which the commit (item 4) and step 3 of a
// reconcile read to tear down an account whose sources ended. It is entered
// before the account is active on disk, so that no crash leaves an active
// account without it.
func (r *run) enterAdminSources(t state.Table, blocked map[string]bool) error {
	st := r.Store.State()
	enter := map[string]state.AdminSource{}
	for _, a := range t.Accounts {
		if a.Locked || blocked[a.Name] || !r.plan.Grants[a.Name].Admin {
			continue
		}
		src, ok := r.plan.AdminSources[a.Name]
		if !ok || src.UID != a.UID {
			continue
		}
		if had, ok := st.InPlace.AdminSources[a.Name]; !ok || had != src {
			enter[a.Name] = src
		}
	}
	if len(enter) == 0 {
		return nil
	}
	return r.update(func(st *state.State) {
		if st.InPlace.AdminSources == nil {
			st.InPlace.AdminSources = map[string]state.AdminSource{}
		}
		maps.Copy(st.InPlace.AdminSources, enter)
	})
}

// clearAdminSources clears the record of the sources of every admin account
// that the table on disk no longer has active under the recorded UID: "when
// it is locked or withdrawn", after the withdrawal.
func (r *run) clearAdminSources() {
	if r.tableFailed {
		return
	}
	st := r.Store.State()
	var gone []string
	for name, src := range st.InPlace.AdminSources {
		if a, ok := r.disk.Account(name); !ok || a.Locked || a.UID != src.UID {
			gone = append(gone, name)
		}
	}
	if len(gone) == 0 {
		return
	}
	if err := r.update(func(st *state.State) {
		for _, name := range gone {
			delete(st.InPlace.AdminSources, name)
		}
	}); err != nil {
		r.fail("clear the record of admin sources", err)
	}
}

// sudoContent is the drop-in for one account. C3, The window: "the sudo
// rule is <name> ALL=(ALL:ALL) NOTAFTER=<W minus one second> NOPASSWD: ALL".
// Deadlines: "sudo's NOTAFTER includes the second it names, so a sudo rule
// is written with the deadline minus one second."
func sudoContent(name string, deadline int64) ([]byte, error) {
	at := time.Unix(deadline-1, 0).UTC()
	stamp := at.Format("20060102150405Z")
	// visudo accepts impossible dates, so the stamp is checked here: it
	// must read back as the same instant, in the years sudo knows.
	back, err := time.Parse("20060102150405Z", stamp)
	if err != nil || !back.Equal(at) || at.Year() < 1970 || at.Year() > 9999 {
		return nil, fmt.Errorf("apply: no NOTAFTER for the deadline %d", deadline)
	}
	return []byte(name + " ALL=(ALL:ALL) NOTAFTER=" + stamp + " NOPASSWD: ALL\n"), nil
}

// sudoNames returns the accounts with a record or a drop-in on disk.
func (r *run) sudoNames(st state.State) []string {
	names := map[string]bool{}
	for name := range st.InPlace.Sudo {
		names[name] = true
	}
	files, err := r.Sys.ListDir(system.SudoersDir)
	if err != nil {
		r.fail("list "+system.SudoersDir, err)
	}
	for _, f := range files {
		if name, ok := strings.CutPrefix(f, SudoersPrefix); ok && name != "" {
			names[name] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// withdrawSudo removes every drop-in the plan does not grant, and every one
// whose grant changed to another UID or an earlier deadline, which the
// grants write again. A drop-in on disk with no record is removed too: the
// agent cannot say what it grants.
func (r *run) withdrawSudo(want map[string]state.SudoRule) {
	st := r.Store.State()
	for _, name := range r.sudoNames(st) {
		rec, hasRec := st.InPlace.Sudo[name]
		d, ok := want[name]
		if ok && hasRec && rec.UID == d.UID && rec.Deadline <= d.Deadline && rec.Status != state.Withdrawing {
			continue
		}
		if ok && hasRec && rec.Status == state.Entered {
			// Not written yet: the grant writes it.
			continue
		}
		// "A withdrawal: the item stops saying 'in place', the thing is
		// removed, the item is cleared."
		if err := r.update(func(st *state.State) {
			if st.InPlace.Sudo == nil {
				st.InPlace.Sudo = map[string]state.SudoRule{}
			}
			rec.Status = state.Withdrawing
			st.InPlace.Sudo[name] = rec
		}); err != nil {
			r.fail("record the withdrawal of sudo for "+name, err)
			r.failed[name] = true
			continue
		}
		if err := r.Sys.RemoveSudoers(SudoersPrefix + name); err != nil {
			r.fail("remove the sudo rule of "+name, err)
			r.failed[name] = true
			continue
		}
		if err := r.update(func(st *state.State) { delete(st.InPlace.Sudo, name) }); err != nil {
			r.fail("clear the sudo record of "+name, err)
		}
	}
}

// grantSudo writes the drop-ins of the plan for accounts the table serves.
func (r *run) grantSudo(want map[string]state.SudoRule, blocked map[string]bool) {
	st := r.Store.State()
	for _, name := range slices.Sorted(maps.Keys(want)) {
		d := want[name]
		if blocked[name] {
			continue
		}
		if a, ok := r.disk.Account(name); !ok || a.UID != d.UID || a.Locked {
			continue
		}
		if rec, ok := st.InPlace.Sudo[name]; ok && rec.Status == state.Done && rec.UID == d.UID && rec.Deadline == d.Deadline {
			if _, err := r.Sys.ReadFile(system.SudoersDir + "/" + SudoersPrefix + name); err == nil {
				continue
			}
		}
		content, err := sudoContent(name, d.Deadline)
		if err != nil {
			r.fail("sudo rule of "+name, err)
			continue
		}
		// "A grant: the item is entered in the in-place record, the thing
		// is written, the item is marked done."
		if err := r.update(func(st *state.State) {
			if st.InPlace.Sudo == nil {
				st.InPlace.Sudo = map[string]state.SudoRule{}
			}
			st.InPlace.Sudo[name] = state.SudoRule{UID: d.UID, Deadline: d.Deadline, Status: state.Entered}
		}); err != nil {
			r.fail("enter the sudo rule of "+name, err)
			continue
		}
		if err := r.Sys.InstallSudoers(SudoersPrefix+name, content); err != nil {
			r.fail("install the sudo rule of "+name, err)
			continue
		}
		if err := r.update(func(st *state.State) {
			st.InPlace.Sudo[name] = state.SudoRule{UID: d.UID, Deadline: d.Deadline, Status: state.Done}
		}); err != nil {
			r.fail("mark the sudo rule of "+name+" done", err)
		}
	}
}

// keysNames returns the accounts with a record or a keys file on disk.
func (r *run) keysNames(st state.State) []string {
	names := map[string]bool{}
	for name := range st.InPlace.Keys {
		names[name] = true
	}
	files, err := r.Sys.ListDir(keyfile.Dir)
	if err != nil {
		r.fail("list "+keyfile.Dir, err)
	}
	for _, f := range files {
		if !strings.HasPrefix(f, ".") {
			names[f] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// readKeys returns the keys file on disk, whether there is one, and whether
// it parsed.
func (r *run) readKeys(name string) (keyfile.File, bool, bool) {
	b, err := r.Sys.ReadFile(keyfile.Dir + "/" + name)
	if err != nil {
		return keyfile.File{}, false, false
	}
	f, err := keyfile.Parse(b)
	return f, true, err == nil && f.Account == name
}

// withdrawKeys takes away every key the plan does not grant: C4, "To take
// one away: the keys file first, then the table." A file whose keys are all
// still granted, under the same UID and a deadline no later, stays; one that
// holds keys or a deadline beyond the plan is replaced by what is left of
// it, or removed when nothing is.
func (r *run) withdrawKeys(want map[string]state.KeysFile) {
	st := r.Store.State()
	for _, name := range r.keysNames(st) {
		disk, present, parsed := r.readKeys(name)
		rec, hasRec := st.InPlace.Keys[name]
		d, ok := want[name]
		var left keyfile.File
		if ok && parsed && disk.UID == d.UID {
			left = keyfile.File{Account: name, UID: d.UID, Deadline: min(disk.Deadline, d.Deadline)}
			for _, k := range disk.Keys {
				if slices.Contains(d.Keys, k) {
					left.Keys = append(left.Keys, k)
				}
			}
		}
		if present && parsed && len(left.Keys) == len(disk.Keys) && left.Deadline == disk.Deadline {
			continue
		}
		if !present && (!hasRec || ok && rec.Status != state.Withdrawing) {
			continue
		}
		withdrawing := state.KeysFile{UID: left.UID, Deadline: left.Deadline, Keys: left.Keys, Status: state.Withdrawing}
		if err := r.update(func(st *state.State) {
			if st.InPlace.Keys == nil {
				st.InPlace.Keys = map[string]state.KeysFile{}
			}
			st.InPlace.Keys[name] = withdrawing
		}); err != nil {
			r.fail("record the withdrawal of the keys of "+name, err)
			r.failed[name] = true
			continue
		}
		if len(left.Keys) == 0 {
			if err := r.Sys.RemoveFile(keyfile.Dir, name); err != nil {
				r.fail("remove the keys file of "+name, err)
				r.failed[name] = true
				continue
			}
			if err := r.update(func(st *state.State) { delete(st.InPlace.Keys, name) }); err != nil {
				r.fail("clear the keys record of "+name, err)
			}
			continue
		}
		content, err := keyfile.Write(left)
		if err == nil {
			err = r.Sys.ReplaceFile(keyfile.Dir, name, content)
		}
		if err != nil {
			r.fail("replace the keys file of "+name, err)
			r.failed[name] = true
			continue
		}
		if err := r.update(func(st *state.State) {
			withdrawing.Status = state.Done
			st.InPlace.Keys[name] = withdrawing
		}); err != nil {
			r.fail("record the keys of "+name, err)
		}
	}
}

// grantKeys writes the keys files of the plan, for accounts whose entry in
// the table on disk already has login 1: C4, "To give a login: the table
// first, with the account's login as 1, then the keys file."
func (r *run) grantKeys(want map[string]state.KeysFile, blocked map[string]bool) {
	st := r.Store.State()
	for _, name := range slices.Sorted(maps.Keys(want)) {
		d := want[name]
		if blocked[name] {
			continue
		}
		if a, ok := r.disk.Account(name); !ok || !a.Login || a.UID != d.UID {
			continue
		}
		f := keyfile.File{Account: name, UID: d.UID, Deadline: d.Deadline, Keys: d.Keys}
		content, err := keyfile.Write(f)
		if err != nil {
			r.fail("keys file of "+name, err)
			continue
		}
		done := state.KeysFile{UID: d.UID, Deadline: d.Deadline, Keys: d.Keys, Status: state.Done}
		disk, _ := r.Sys.ReadFile(keyfile.Dir + "/" + name)
		if bytes.Equal(disk, content) {
			if rec, ok := st.InPlace.Keys[name]; !ok || rec.Status != state.Done || !slices.Equal(rec.Keys, d.Keys) || rec.Deadline != d.Deadline {
				if err := r.update(func(st *state.State) {
					if st.InPlace.Keys == nil {
						st.InPlace.Keys = map[string]state.KeysFile{}
					}
					st.InPlace.Keys[name] = done
				}); err != nil {
					r.fail("record the keys of "+name, err)
				}
			}
			continue
		}
		entered := done
		entered.Status = state.Entered
		if err := r.update(func(st *state.State) {
			if st.InPlace.Keys == nil {
				st.InPlace.Keys = map[string]state.KeysFile{}
			}
			st.InPlace.Keys[name] = entered
		}); err != nil {
			r.fail("enter the keys of "+name, err)
			continue
		}
		if err := r.Sys.ReplaceFile(keyfile.Dir, name, content); err != nil {
			r.fail("write the keys file of "+name, err)
			continue
		}
		if err := r.update(func(st *state.State) { st.InPlace.Keys[name] = done }); err != nil {
			r.fail("mark the keys of "+name+" done", err)
		}
	}
}

// tableBytes writes a table in C4's form.
func tableBytes(t state.Table) ([]byte, error) {
	var accounts []table.Account
	for _, a := range t.Accounts {
		accounts = append(accounts, table.Account{Name: a.Name, UID: a.UID, GID: a.GID, Gecos: a.Gecos, Home: a.Home, Shell: a.Shell, Login: a.Login})
	}
	var groups []table.Group
	for _, g := range t.Groups {
		groups = append(groups, table.Group{Name: g.Name, GID: g.GID, Members: g.Members})
	}
	return table.Write(accounts, groups)
}

// sameTable reports whether two tables have the same content.
func sameTable(a, b *state.Table) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, errA := tableBytes(*a)
	y, errB := tableBytes(*b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

// withdrawn returns the table that has, of what is on disk, only what the
// plan still serves: an account the plan has under the same UID, never
// with more than it had (no login it did not have, no shell where it was
// locked); a managed group the plan has under the same GID, with the members
// both list; private groups and bunkhouse-people following the accounts.
func withdrawn(cur, want state.Table) state.Table {
	var t state.Table
	kept := map[string]state.Account{}
	for _, a := range cur.Accounts {
		d, ok := want.Account(a.Name)
		if !ok || d.UID != a.UID {
			continue
		}
		e := d
		e.Login = a.Login && d.Login
		if a.Locked {
			e.Shell, e.Locked = core.LockedShell, true
		}
		t.Accounts = append(t.Accounts, e)
		kept[e.Name] = e
	}
	var people []string
	for _, a := range t.Accounts {
		people = append(people, a.Name)
		t.Groups = append(t.Groups, state.Group{Name: a.Name, GID: a.UID})
	}
	if len(people) > 0 {
		t.Groups = append(t.Groups, state.Group{Name: core.PeopleGroup, GID: core.PeopleGID, Members: people})
	}
	for _, g := range cur.Groups {
		if g.Name == core.PeopleGroup || g.GID < core.PeopleGID {
			continue
		}
		d, ok := want.Group(g.Name)
		if !ok || d.GID != g.GID {
			continue
		}
		if _, clash := kept[g.Name]; clash {
			continue
		}
		var members []string
		for _, m := range g.Members {
			if a, ok := kept[m]; ok && !a.Locked && slices.Contains(d.Members, m) {
				members = append(members, m)
			}
		}
		t.Groups = append(t.Groups, state.Group{Name: g.Name, GID: g.GID, Members: members})
	}
	return core.Sorted(t)
}

// writeTable records and writes a table: for a withdrawal, the record says
// the smaller table before it is written; for a grant, the table is entered,
// written, and marked done.
func (r *run) writeTable(t state.Table, grant bool) error {
	content, err := tableBytes(t)
	if err != nil {
		return err
	}
	if err := r.update(func(st *state.State) {
		if grant {
			st.InPlace.TableEntered = &t
		} else {
			st.InPlace.Table = &t
			st.InPlace.TableEntered = nil
		}
	}); err != nil {
		return err
	}
	if err := r.Sys.ReplaceFile(table.Dir, table.Name, content); err != nil {
		return err
	}
	r.disk = &t
	if grant {
		return r.update(func(st *state.State) {
			st.InPlace.Table = &t
			st.InPlace.TableEntered = nil
		})
	}
	return nil
}

// withdrawTable writes the table without what the plan takes away.
func (r *run) withdrawTable(want state.Table) {
	cur, err := readTable(r.Sys)
	if err != nil {
		r.fail("read the table", err)
		r.tableFailed = true
		return
	}
	r.disk = cur
	if cur == nil {
		return
	}
	w := withdrawn(*cur, want)
	if sameTable(&w, cur) {
		return
	}
	if err := r.writeTable(w, false); err != nil {
		r.fail("withdraw from the table", err)
		r.tableFailed = true
	}
}

// granted returns the plan's table, with each blocked account as the
// withdrawn table has it and its memberships no wider than there.
func granted(want, had state.Table, blocked map[string]bool) state.Table {
	var t state.Table
	kept := map[string]bool{}
	for _, a := range want.Accounts {
		if blocked[a.Name] {
			old, ok := had.Account(a.Name)
			if !ok {
				continue
			}
			a = old
		}
		t.Accounts = append(t.Accounts, a)
		kept[a.Name] = true
	}
	for _, g := range want.Groups {
		switch {
		case g.Name == core.PeopleGroup:
			g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(m string) bool { return !kept[m] })
			if len(g.Members) == 0 {
				continue
			}
		case g.GID < core.PeopleGID:
			if !kept[g.Name] {
				continue
			}
		default:
			old, _ := had.Group(g.Name)
			g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(m string) bool {
				return blocked[m] && !slices.Contains(old.Members, m)
			})
		}
		t.Groups = append(t.Groups, g)
	}
	return core.Sorted(t)
}

// grantTable writes the plan's table if the disk does not have it.
func (r *run) grantTable(want state.Table, blocked map[string]bool) {
	var had state.Table
	if r.disk != nil {
		had = *r.disk
	}
	g := granted(want, had, blocked)
	if r.disk == nil && len(g.Accounts) == 0 && len(g.Groups) == 0 {
		// A host that never had a table and serves nothing gets none.
		return
	}
	if err := r.enterAdminSources(g, blocked); err != nil {
		r.fail("enter the record of admin sources", err)
		return
	}
	if sameTable(&g, r.disk) {
		st := r.Store.State()
		if !sameTable(st.InPlace.Table, &g) || st.InPlace.TableEntered != nil {
			if err := r.update(func(st *state.State) {
				st.InPlace.Table = &g
				st.InPlace.TableEntered = nil
			}); err != nil {
				r.fail("record the table", err)
			}
		}
		return
	}
	if err := r.writeTable(g, true); err != nil {
		r.fail("write the table", err)
	}
}

// grantHomes creates the home of each account that may log in and has
// none, once. C1: "Home: /home/<username>"; R15: an account gets a home on a
// host "only if it is in login of one of the host's tags". An admin account
// gets its home in system.AdminHomesDir, empty: C2, Admin accounts, "created
// empty by the agent the first time the account is active on that host". A
// home is never removed.
func (r *run) grantHomes(blocked map[string]bool) {
	if r.disk == nil {
		return
	}
	st := r.Store.State()
	for _, a := range r.disk.Accounts {
		g := r.plan.Grants[a.Name]
		if a.Locked || !g.Login || g.UID != a.UID || blocked[a.Name] {
			continue
		}
		if _, done := st.InPlace.Homes[a.Name]; done {
			continue
		}
		if at := r.plan.NFS.HomesAt; at != "" && strings.HasPrefix(a.Home, at+"/") {
			// C3, "Shared homes": the server makes it; a client never does.
			continue
		}
		create := r.Sys.CreateHome
		if g.Admin {
			create = r.Sys.CreateAdminHome
		}
		if _, err := create(a.Home, a.UID, a.GID); err != nil {
			r.fail("create the home of "+a.Name, err)
			continue
		}
		if err := r.update(func(st *state.State) {
			if st.InPlace.Homes == nil {
				st.InPlace.Homes = map[string]uint32{}
			}
			st.InPlace.Homes[a.Name] = a.UID
		}); err != nil {
			r.fail("record the home of "+a.Name, err)
		}
	}
}

// teardowns carries out every owed teardown whose account has nothing left
// to withdraw: "A teardown: the account's sessions and processes are ended,
// and then the owed entry is cleared." One that cannot finish stays owed and
// is repeated at the next reconcile. An account that the plan does not keep
// active under the UID loses its scheduled work first, so that no cron or at
// job starts a process after its sessions end: C3, "What ends each thing":
// "cron, at, timers and linger of a locked account" end at teardown. One
// that stays active, such as an account that lost only sudo, keeps it. A
// teardown because the host became admin-only also removes the account's
// secret links (R6).
func (r *run) teardowns() {
	st := r.Store.State()
	for _, t := range st.Owed {
		switch {
		case r.plan.Contested[t.UID]:
			// C3, A local account that collides: "does not end
			// processes by a contested UID; reports a fault that stays
			// until an operator clears it."
			r.Log.Error("fault: a local account has the UID of a managed account; no process is ended by it", "account", t.Name, "uid", t.UID)
			if err := r.update(func(st *state.State) { st.DropOwed(t.UID) }); err != nil {
				r.fail("clear the teardown of "+t.Name, err)
			}
			continue
		case r.tableFailed || r.failed[t.Name]:
			r.Log.Warn("teardown waits for a withdrawal", "account", t.Name, "uid", t.UID)
			continue
		}
		if g := r.plan.Grants[t.Name]; !g.Login || g.UID != t.UID {
			if err := r.Sys.EndScheduled(t.UID, t.Name); err != nil {
				r.fail("end the scheduled work of "+t.Name, err)
				continue
			}
		}
		left, err := r.Sys.EndSessions(t.UID)
		if err != nil {
			r.fail("end the sessions of "+t.Name, err)
			continue
		}
		if left {
			r.fail("end the sessions of "+t.Name, errors.New("processes are left; the teardown stays owed"))
			continue
		}
		// R6: when the host becomes admin-only, the normal account's
		// "secret links are removed" too. The session hook made them as
		// the account in its home, so they are removed as the account.
		if t.Event == core.EventAdminOnly {
			if err := r.Sys.RemoveLinks(core.HomeDir+t.Name, t.UID, t.UID); err != nil {
				r.fail("remove the secret links of "+t.Name, err)
				continue
			}
		}
		r.Log.Info("torn down", "account", t.Name, "uid", t.UID, "reason", t.Reason)
		if err := r.update(func(st *state.State) { st.DropOwed(t.UID) }); err != nil {
			r.fail("clear the teardown of "+t.Name, err)
		}
	}
}
