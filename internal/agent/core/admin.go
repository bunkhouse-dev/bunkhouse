package core

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/names"
)

// adminAccounts serves the admin accounts of the snapshot on a protected
// host. C3, Active or locked: "On a protected host every admin account in
// the snapshot has an entry, and each entry is active or locked." C2,
// Identity, fixes the entry: the name and UID, a private group with the same
// name and number, bunkhouse-people and nothing else, the home under
// AdminHomeDir, /bin/bash, and "admin account of <owner>".
//
// Admin accounts are bound and checked for clashes like any account: R9,
// "This covers admin account names as well". A contradicted or clashing one
// is skipped.
func (r *resolver) adminAccounts() {
	p, cp := r.p, r.in.Checkpoint
	standing := map[string]bool{}
	for _, t := range r.signed {
		for _, name := range t.StandingAdmins {
			standing[name] = true
		}
	}
	for _, a := range cp.Snapshot.AdminAccounts {
		uid := uint32(a.UID)
		_, bound := r.accounts.byName[a.Name]
		if why := r.accounts.contradicts(a.Name, a.UID); why != "" {
			r.skip(a.Name, a.UID, why)
			continue
		}
		if why := r.x.accountClash(a.Name, uid); why != "" {
			r.skip(a.Name, a.UID, why)
			continue
		}
		if !bound && !r.in.Commit {
			p.Reports = append(p.Reports, fmt.Sprintf("%s (%d): no commit has bound it, so it is served from the next commit", a.Name, a.UID))
			continue
		}
		p.Bind.AddAccount(a.Name, a.UID)
		owner, _ := Owner(a)
		entry := state.Account{Name: a.Name, UID: uid, GID: uid, Gecos: AdminGecos + owner, Home: AdminHomeDir + a.Name,
			Shell: LockedShell, Locked: true}

		tickets, held := r.sources(a)
		switch {
		case held:
			p.Reports = append(p.Reports, fmt.Sprintf("%s is held on this host: its hold is %d and its since %d", a.Name, r.in.Holds[a.Name], a.Since))
			fallthrough
		case !r.ownerActive(a), !standing[a.Name] && len(tickets) == 0,
			// C3, condition 8: Tailscale's SSH server logs in to any
			// account its own rules allow, with no key, so no admin
			// account is active while it may be on (Resolve reports it).
			r.in.Facts.TailscaleSSH != "":
			p.Grants[a.Name] = Grant{UID: uid, Admin: true}
			r.add(entry)
			continue
		}

		// The window. C3: "For a standing entry: issued_at +
		// ttl.privileged ... For a ticket: the earlier of the ticket's
		// expires_at and the bundle's issued_at + ttl.privileged ... With
		// several sources: the latest of these."
		var w int64
		if standing[a.Name] {
			w = p.PrivilegedDeadline
		}
		for _, t := range tickets {
			w = max(w, min(t.ExpiresAt, p.PrivilegedDeadline))
		}
		if p.AdminSources == nil {
			p.AdminSources = map[string]state.AdminSource{}
		}
		p.AdminSources[a.Name] = state.AdminSource{UID: uid, End: r.sourcesEnd(a, standing[a.Name], tickets)}

		entry.Shell, entry.Locked = DefaultShell, false
		p.Grants[a.Name] = Grant{UID: uid, Login: true, Sudo: true, Admin: true, Keys: slices.Sorted(slices.Values(a.Keys))}
		// The keys file and the sudo rule carry W, and are left out once
		// W has passed or in take-away mode: a lapse, not a teardown. The
		// table's login is 1 only while the keys file is written.
		if !p.TakeAway && p.Now < w {
			if len(a.Keys) > 0 {
				p.Keys[a.Name] = state.KeysFile{UID: uid, Deadline: w, Keys: slices.Clone(a.Keys)}
				entry.Login = true
			}
			p.Sudo[a.Name] = state.SudoRule{UID: uid, Deadline: w}
		}
		r.add(entry)
	}
}

// ownerActive reports whether a's owner is active on this host. C2,
// Ownership: read from the bundle (OwnerActive), and "On a host that serves
// normal accounts, an owner whose entry is skipped under R9 is not active on
// that host for as long as the skip lasts."
func (r *resolver) ownerActive(a verify.AdminAccount) bool {
	if !OwnerActive(r.in.Checkpoint.Payload, a) {
		return false
	}
	owner, _ := Owner(a)
	return r.p.AdminOnly || !r.skipped[owner]
}

// sources returns the tickets that are honoured now for a, and whether a is
// held. C2, Approval ticket: "A host honours a well-formed ticket while all
// of these hold" (rules 1 and 2 were step 9's):
//
//  3. "issued_at ≤ now < expires_at."
//  4. "approval_id is not revoked: it is not in the snapshot's
//     revoked_approvals and not among the revocations the host remembers."
//  5. "The snapshot the host holds has policy_serial of at least
//     min_policy_serial."
//  6. "The host is a protected host, and target names one of its signed tags
//     or its own host_key."
//  7. "account is in the snapshot's admin_accounts with the same uid."
//  8. "The account is not held on this host."
func (r *resolver) sources(a verify.AdminAccount) ([]verify.Ticket, bool) {
	if Held(r.in.Holds, a) {
		return nil, true
	}
	now := r.p.Now
	var out []verify.Ticket
	for _, t := range r.valid(a) {
		if t.IssuedAt <= now && now < t.ExpiresAt {
			out = append(out, t)
		}
	}
	return out, false
}

// valid returns the tickets for a that pass rules 4 to 7, whatever the time.
func (r *resolver) valid(a verify.AdminAccount) []verify.Ticket {
	cp := r.in.Checkpoint
	var out []verify.Ticket
	for _, t := range cp.Tickets {
		switch {
		case t.Account != a.Name || t.UID != a.UID:
		case slices.Contains(cp.Snapshot.RevokedApprovals, t.ApprovalID), slices.Contains(r.in.Revoked, t.ApprovalID):
		case cp.Snapshot.PolicySerial < t.MinPolicySerial:
		case r.kind != verify.Protected:
		case t.Tag != "" && slices.Contains(r.host.Tags, t.Tag), t.HostKey != "" && t.HostKey == r.in.HostKey:
			out = append(out, t)
		}
	}
	return out
}

// sourcesEnd returns when the sources of an active admin account end, for
// the record of C3, At the commit, item 4: 0 when a standing entry is among
// them (PLAN reading 6: a standing entry has no time end, and its loss is a
// teardown at the commit), else the end of the run of tickets that starts
// with those honoured now: the latest expires_at among them, carried on by
// any ticket of the checkpoint that starts before that and passes the other
// rules. R14, event 3: the account is torn down "If its sources ended at any
// moment since the last completed reconcile"; tickets that overlap do not
// end it.
func (r *resolver) sourcesEnd(a verify.AdminAccount, standing bool, honoured []verify.Ticket) int64 {
	if standing {
		return 0
	}
	var end int64
	for _, t := range honoured {
		end = max(end, t.ExpiresAt)
	}
	later := r.valid(a)
	for more := true; more; {
		more = false
		for _, t := range later {
			if t.IssuedAt <= end && t.ExpiresAt > end {
				end, more = t.ExpiresAt, true
			}
		}
	}
	return end
}

// localGroups works out the local group memberships the policy grants on
// this host, whatever the windows, and records them in the grants. C3, R3:
// on a protected host a normal account gets a local group "only through the
// allowed list" (normalAccounts has applied it), and "The group must also
// pass the host's own checks before anyone is added to it". "If one check
// fails, nobody is added to that group on this host and it is reported." "An
// admin account never gets a local group." R15: only an account that may log
// in gets one.
//
// On a delegated host the tag's local_groups are followed (R7) with the
// first check only: a local group that does not exist is never created. The
// other three are R3's, which is about protected hosts.
func (r *resolver) localGroups() map[string]LocalGroupGrant {
	p := r.p
	deadline := p.PrivilegedDeadline
	if r.kind == verify.Protected {
		deadline = p.LoginDeadline
	}
	out := map[string]LocalGroupGrant{}
	for _, name := range slices.Sorted(maps.Keys(r.local)) {
		var members []string
		for _, m := range slices.Sorted(maps.Keys(r.local[name])) {
			if g := p.Grants[m]; g.Login && !g.Admin {
				members = append(members, m)
			}
		}
		if len(members) == 0 {
			continue
		}
		gid, why := r.checkLocalGroup(name)
		if why != "" {
			p.Reports = append(p.Reports, fmt.Sprintf("nobody is added to the local group %s on this host: %s", name, why))
			continue
		}
		for _, m := range members {
			g := p.Grants[m]
			g.LocalGroups = append(g.LocalGroups, name)
			p.Grants[m] = g
		}
		out[name] = LocalGroupGrant{GID: gid, Members: members, Deadline: deadline}
	}
	return out
}

// checkLocalGroup returns the GID of the local group name, or why nobody is
// added to it. C3, R3:
//
//  1. "it exists in the host's local files";
//  2. "its GID is not 0";
//  3. "no other local group name has the same GID, and the GID is not that
//     of a refused local group";
//  4. "no sudo rule on the host names it".
//
// A group that the host lists under more than one GID fails the first
// check: which one it is cannot be told. The second to fourth are made on
// protected hosts only.
func (r *resolver) checkLocalGroup(name string) (uint32, string) {
	f := r.in.Facts
	var gids []uint32
	for _, g := range f.Groups {
		if strings.EqualFold(g.Name, name) && !slices.Contains(gids, g.GID) {
			gids = append(gids, g.GID)
		}
	}
	switch {
	case len(gids) == 0:
		return 0, "it does not exist on this host"
	case len(gids) > 1:
		return 0, "the host has it under more than one GID"
	}
	gid := gids[0]
	if r.kind != verify.Protected {
		return gid, ""
	}
	if gid == 0 {
		return 0, "its GID is 0"
	}
	if names.RefusedLocalGroup(strings.ToLower(name)) {
		return 0, "it is a refused local group"
	}
	for _, g := range f.Groups {
		if g.GID != gid || strings.EqualFold(g.Name, name) {
			continue
		}
		if names.RefusedLocalGroup(strings.ToLower(g.Name)) {
			return 0, fmt.Sprintf("its GID %d is that of the refused local group %s", gid, g.Name)
		}
		return 0, fmt.Sprintf("the local group %s has the same GID, %d", g.Name, gid)
	}
	if f.SudoersUnknown {
		return 0, "the host's sudo rules could not all be read, so whether one names it is not known"
	}
	lower := strings.ToLower(name)
	if slices.Contains(f.SudoersGroups, lower) || slices.Contains(f.SudoersGroups, "#"+strconv.FormatUint(uint64(gid), 10)) {
		return 0, "a sudo rule on the host names it"
	}
	return gid, ""
}

// localGroupWindows puts in the plan the local group memberships the host
// should have now: inside their deadline, with no clock fault, and in
// take-away mode only those the in-place record has as done under the same
// GID. C3: "Membership of a local group ... On a lapse ... the agent removes
// it from the group file"; a clock fault withdraws "every membership of a
// local group"; take-away mode adds "no group membership, managed or local,
// that it had not written". A member must be an account the table serves
// unlocked.
func (r *resolver) localGroupWindows(granted map[string]LocalGroupGrant) {
	p := r.p
	if p.ClockFault {
		return
	}
	for name, lg := range granted {
		if p.Now >= lg.Deadline {
			continue
		}
		rec, recorded := r.in.InPlace.LocalGroups[name]
		lg.Members = keep(lg.Members, func(m string) bool {
			a, ok := p.Table.Account(m)
			if !ok || a.Locked {
				return false
			}
			return !p.TakeAway || recorded && rec.GID == lg.GID && rec.Members[m] == state.Done
		})
		if len(lg.Members) == 0 {
			continue
		}
		if p.LocalGroups == nil {
			p.LocalGroups = map[string]LocalGroupGrant{}
		}
		p.LocalGroups[name] = lg
	}
}
