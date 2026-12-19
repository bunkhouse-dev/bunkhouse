package check

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/usernames"
	"bunkhouse.io/internal/signing"
)

// Names is check 2: "Every name matches its rule, is not reserved, and is
// unique across usernames, group names and admin account names. For every
// username, <username>-admin is not reserved, not a refused local group, and
// does not start with a reserved prefix."
//
// The names are those of people and service accounts, groups, admins and
// bundle keys in admins.yaml, tags, hosts and local groups. People and
// service accounts share one namespace: C1, "Names", gives one rule for a
// username, "person or service account". A username or group name that
// ends in -admin is check 5, which names that rule. A username of a key file
// is a reference to an account and is check 5.
func Names(p *load.Policy) []load.Finding {
	var r report
	// owner maps each name in the shared space to where it is first given.
	owner := map[string]string{}
	claim := func(name, what string, at load.Pos) {
		if first, taken := owner[name]; taken {
			r.block(2, at, "the name %s is also %s: usernames, group names and admin account names are unique together", load.Quote(name), first)
			return
		}
		owner[name] = fmt.Sprintf("%s (%s)", what, at)
	}
	for _, a := range p.Accounts() {
		name := a.Username
		switch {
		case names.UsernamePattern(name) != nil:
			r.block(2, a.Pos, "the username %s does not match ^[a-z][a-z0-9_-]{0,25}$", load.Quote(name))
		case reserved(name):
			r.block(2, a.Pos, "the username %s is reserved: it is a system user or group, or starts with systemd- or bunkhouse-", load.Quote(name))
		default:
			if why := derivedNameTaken(name); why != "" {
				also := ""
				if a.Service {
					also = ". The rule covers a service account too, although it never gets an admin account"
				}
				r.block(2, a.Pos, "the username %s is refused because %s, its admin account name, %s%s", load.Quote(name), load.Quote(name+adminSuffix), why, also)
			}
		}
		claim(name, "a username", a.Pos)
	}
	for _, g := range p.Groups {
		switch {
		case names.GroupPattern(g.Name) != nil:
			r.block(2, g.Pos, "the group name %s does not match ^[a-z][a-z0-9_-]{0,31}$", load.Quote(g.Name))
		case reserved(g.Name):
			r.block(2, g.Pos, "the group name %s is reserved: it is a system user or group, or starts with systemd- or bunkhouse-", load.Quote(g.Name))
		}
		claim(g.Name, "a group name", g.Pos)
	}
	for _, u := range p.AdminKeyFiles {
		claim(u+adminSuffix, "an admin account name", load.Pos{File: "people/admin-keys/" + u + ".pub"})
	}
	if a := p.Admins; a != nil {
		for _, admin := range a.Admins {
			if names.AdminName(admin.Name) != nil {
				r.block(2, admin.Pos, "the admin name %s does not match the username pattern ^[a-z][a-z0-9_-]{0,25}$", load.Quote(admin.Name))
			}
		}
		for _, k := range a.BundleKeys {
			if names.BundleKey(k.Name) != nil {
				r.block(2, k.Pos, "the bundle key name %s does not match ^[a-z][a-z0-9-]{0,31}$", load.Quote(k.Name))
			}
		}
	}
	for _, t := range p.Tags {
		if names.TagHostSecret(t.Name) != nil {
			r.block(2, t.Pos, "the tag name %s, from the file's name, does not match ^[a-z][a-z0-9-]{0,62}$", load.Quote(t.Name))
		}
		for _, g := range t.AllowedLocalGroups {
			localGroupName(&r, g.V, g.Pos)
		}
		for _, lg := range t.LocalGroups {
			localGroupName(&r, lg.Name, lg.Pos)
		}
	}
	for _, h := range p.Hosts {
		if names.TagHostSecret(h.Name) != nil {
			r.block(2, h.Pos, "the host name %s does not match ^[a-z][a-z0-9-]{0,62}$", load.Quote(h.Name))
		}
	}
	return r.Findings
}

func localGroupName(r *report, name string, at load.Pos) {
	if names.LocalGroup(name) != nil {
		r.block(2, at, "the local group name %s does not match ^[a-z_][a-z0-9_-]{0,31}$", load.Quote(name))
	}
}

// The ID ranges of C1, "Names and IDs".
const (
	minUID        = 10000
	maxUID        = 24999
	minAdminID    = 25000
	maxAdminID    = 39999
	minGID        = 40100
	maxGID        = 59999
	firstSubID    = 1879048192
	lastSubID     = 2147352575
	subIDBlock    = 65536
	lastSubIDBase = lastSubID + 1 - subIDBlock
)

// IDs is check 3, without the comparison with the base: "Every ID is unique,
// in its range, and matches retired-ids. ... No two people share an idp_id,
// and no two groups do. With sync.yaml, every person has an idp_id. Without
// it, no person has one".
//
// People and service accounts take their UIDs "from the same sequence"
// (C1, "people/service-accounts.yaml"), so a UID or a sub-ID block is
// unique across both. "Matches retired-ids" is read as: each account's uid
// and sub-ID block, and each group's gid, has its line with the same name
// and number, and an account with no block, which only a service account
// can be, has no subid line either. Since
// allocation "is monotonic" and lines are only appended, the uid, subid and
// gid lines each go up in the order of the file, so that is checked on the
// one state too. A name is bound once: it is on at most one uid line and at
// most one gid line, and since a person's private group has the person's
// name, not on both. A subid line follows the uid line of its name. An ID in
// 25000-39999 is check 5.
//
// With sync.yaml every person has an email too: C1 says email "is required
// for a person from the identity provider". Without sync.yaml there are no
// mirrored groups: people/idp-groups.yaml "must be absent or empty".
func IDs(p *load.Policy) []load.Finding {
	var r report
	lines := retiredLines(&r, p.RetiredIDs)
	uids, subids := map[int64]string{}, map[int64]string{}
	for _, a := range p.Accounts() {
		name := load.Quote(a.Username)
		if uid := a.UID; uid.Line != 0 {
			if !adminRange(uid.V) && (uid.V < minUID || uid.V > maxUID) {
				r.block(3, uid.Pos, "the uid %d of %s is outside 10000-24999, the range of people and service accounts", uid.V, name)
			}
			if other, dup := uids[uid.V]; dup {
				r.block(3, uid.Pos, "the uid %d of %s is also the uid of %s", uid.V, name, other)
			}
			uids[uid.V] = name
			lines.match(&r, "uid", a.Username, uid)
		}
		if sub := a.SubIDStart; sub.Line != 0 {
			if sub.V < firstSubID || sub.V > lastSubIDBase || (sub.V-firstSubID)%subIDBlock != 0 {
				r.block(3, sub.Pos, "subid_start %d of %s is not the start of a sub-ID block: a block starts at 1879048192 + 65536 x k, and the last at %d", sub.V, name, int64(lastSubIDBase))
			}
			if other, dup := subids[sub.V]; dup {
				r.block(3, sub.Pos, "subid_start %d of %s is also the block of %s", sub.V, name, other)
			}
			subids[sub.V] = name
			lines.match(&r, "subid", a.Username, sub)
		} else if l, ok := lines["subid"][a.Username]; ok && a.Service {
			r.block(3, a.Pos, "%s has no subid_start, and line %d of retired-ids binds the sub-ID block %d to it: a block belongs to one UID forever, so the entry keeps subid_start: %d", name, l.Line, l.ID, l.ID)
		}
	}
	idps := map[string]string{}
	for _, person := range p.People {
		at, name := person.Pos, load.Quote(person.Username)
		if id := person.IDPID; id.Line != 0 {
			if other, dup := idps[id.V]; dup {
				r.block(3, id.Pos, "the idp_id of %s is also the idp_id of %s: no two people share one", name, other)
			}
			idps[id.V] = name
		}
		switch {
		case p.SyncYAML && person.IDPID.Line == 0:
			r.block(3, at, "%s has no idp_id, and sync.yaml exists: with sync.yaml every person has an idp_id", name)
		case p.SyncYAML && person.Email.Line == 0:
			r.block(3, at, "%s has no email, and sync.yaml exists: a person from the identity provider has an email", name)
		case !p.SyncYAML && person.IDPID.Line != 0:
			r.block(3, person.IDPID.Pos, "%s has an idp_id, and there is no sync.yaml: without sync.yaml no person has one, and people are added by hand", name)
		}
	}
	gids := map[int64]string{}
	groupIDPs := map[string]string{}
	for _, g := range p.Groups {
		gid, name := g.GID, load.Quote(g.Name)
		if g.Mirrored {
			if !p.SyncYAML {
				r.block(3, g.Pos, "the mirrored group %s is in people/idp-groups.yaml, and there is no sync.yaml: without sync.yaml there are no mirrored groups, and groups are written in groups.yaml", name)
			}
			if id := g.IDPID; id.Line != 0 {
				if other, dup := groupIDPs[id.V]; dup {
					r.block(3, id.Pos, "the idp_id of the group %s is also the idp_id of the group %s: no two groups share one", name, other)
				}
				groupIDPs[id.V] = name
			}
		}
		if gid.Line == 0 {
			continue
		}
		if !adminRange(gid.V) && (gid.V < minGID || gid.V > maxGID) {
			r.block(3, gid.Pos, "the gid %d of %s is outside 40100-59999, the range of groups", gid.V, name)
		}
		if other, dup := gids[gid.V]; dup {
			r.block(3, gid.Pos, "the gid %d of %s is also the gid of %s", gid.V, name, other)
		}
		gids[gid.V] = name
		lines.match(&r, "gid", g.Name, gid)
	}
	return r.Findings
}

func adminRange(id int64) bool { return minAdminID <= id && id <= maxAdminID }

// retired is the uid, subid and gid lines of retired-ids by name.
type retired map[string]map[string]load.RetiredLine // kind, then name

// retiredLines checks the uid, subid and gid lines of retired-ids among
// themselves and returns them by kind and name.
func retiredLines(r *report, all []load.RetiredLine) retired {
	byKind := retired{"uid": {}, "subid": {}, "gid": {}}
	last := map[string]int64{}
	for _, l := range all {
		names, isID := byKind[l.Kind]
		if !isID {
			continue
		}
		switch l.Kind {
		case "uid":
			if !adminRange(l.ID) && (l.ID < minUID || l.ID > maxUID) {
				r.block(3, l.Pos, "the uid %d is outside 10000-24999", l.ID)
			}
		case "gid":
			if !adminRange(l.ID) && (l.ID < minGID || l.ID > maxGID) {
				r.block(3, l.Pos, "the gid %d is outside 40100-59999", l.ID)
			}
		case "subid":
			if l.ID < firstSubID || l.ID > lastSubIDBase || (l.ID-firstSubID)%subIDBlock != 0 {
				r.block(3, l.Pos, "%d is not the start of a sub-ID block", l.ID)
			}
			if _, ok := byKind["uid"][l.Name]; !ok {
				r.block(3, l.Pos, "the subid line for %s comes before any uid line for that name: a block belongs to a UID", load.Quote(l.Name))
			}
		}
		if prev, ok := last[l.Kind]; ok && l.ID <= prev {
			r.block(3, l.Pos, "this %s line gives %d, and an earlier line gave %d: allocation is monotonic, so each new line goes up", l.Kind, l.ID, prev)
		}
		last[l.Kind] = max(last[l.Kind], l.ID)
		if first, dup := names[l.Name]; dup {
			r.block(3, l.Pos, "%s already has a %s line, at line %d: a binding is permanent and nothing gets a second line", load.Quote(l.Name), l.Kind, first.Line)
			continue
		}
		other := map[string]string{"uid": "gid", "gid": "uid"}[l.Kind]
		if first, clash := byKind[other][l.Name]; other != "" && clash {
			r.block(3, l.Pos, "%s already has a %s line, at line %d: a person's private group has the person's name, so a name is a user or a group, never both", load.Quote(l.Name), other, first.Line)
		}
		names[l.Name] = l
	}
	return byKind
}

// match checks that an ID has its line in retired-ids.
func (byKind retired) match(r *report, kind, name string, id load.Value[int64]) {
	l, ok := byKind[kind][name]
	switch {
	case !ok:
		r.block(3, id.Pos, "%s has no %s line in retired-ids: every allocated ID is recorded there", load.Quote(name), kind)
	case l.ID != id.V:
		r.block(3, id.Pos, "%s is %d here and %d in retired-ids, at line %d: a binding never changes", kind, id.V, l.ID, l.Line)
	}
}

// References is check 5: "Every reference resolves. No group cycles. No
// person, service account or managed group has a name ending in -admin, and
// no unsigned file gives an ID in 25000-39999."
//
// The references are the members of groups, a tag's login, sudo,
// local_groups, standing_admins and the groups of its shared_folders, and
// the usernames that key the entries of people/extras.yaml and name the
// files in people/keys/. A user: names a person or a service account, and a
// group: a group of groups.yaml or people/idp-groups.yaml. Two places take
// people alone: a standing admin is a person ("never a service account"),
// and the members of a group of people/idp-groups.yaml are "user:
// references to people in people/people.yaml". The tags of hosts are check
// 6.
//
// It also carries out the rules of "people/admin-keys/" that tie the files
// to people: "<username> must be a person in people/people.yaml, not a
// service account", and "A key may appear in only one file in this
// directory". The same key in people/keys/ or admins.yaml is allowed.
func References(p *load.Policy) []load.Finding {
	var r report
	ix := newIndex(p)
	user := func(ref load.Ref, what string) {
		if _, ok := ix.accounts[ref.Name]; ok {
			return
		}
		r.block(5, ref.Pos, "%s names %s, and there is no such person or service account", what, load.Quote(ref.String()))
	}
	group := func(ref load.Ref, what string) {
		if _, ok := ix.groups[ref.Name]; ok {
			return
		}
		r.block(5, ref.Pos, "%s names %s, and there is no such group in groups.yaml or people/idp-groups.yaml", what, load.Quote(ref.String()))
	}
	resolve := func(refs []load.Ref, what string) {
		for _, ref := range refs {
			if ref.Prefix == "user" {
				user(ref, what)
			} else {
				group(ref, what)
			}
		}
	}
	for _, g := range p.Groups {
		if !g.Mirrored {
			resolve(g.Members, "the group "+load.Quote(g.Name))
			continue
		}
		for _, ref := range g.Members {
			if ix.people[ref.Name] == nil {
				r.block(5, ref.Pos, "the mirrored group %s names %s, and there is no such person: the members of a group of people/idp-groups.yaml are people of people/people.yaml%s", load.Quote(g.Name), load.Quote(ref.String()), serviceNote(ix.accounts[ref.Name]))
			}
		}
	}
	for _, t := range p.Tags {
		resolve(t.Login, "login")
		resolve(t.Sudo, "sudo")
		for _, lg := range t.LocalGroups {
			resolve(lg.Members, "local_groups."+lg.Name)
		}
		for _, sf := range t.SharedFolders {
			for _, ref := range []*load.Ref{&sf.Group, sf.ReadOnlyFor} {
				if ref != nil && ref.Name != "" {
					group(*ref, "shared_folders")
				}
			}
		}
		for _, ref := range t.StandingAdmins {
			if _, ok := ix.people[ref.Name]; !ok {
				r.block(5, ref.Pos, "standing_admins names %s, and there is no such person: a standing admin is a person in people/people.yaml%s", load.Quote(ref.String()), serviceNote(ix.accounts[ref.Name]))
			}
		}
	}
	for _, x := range p.Extras {
		user(load.Ref{Pos: x.Pos, Prefix: "user", Name: x.Username}, "people/extras.yaml")
	}
	for _, k := range p.Keys {
		user(load.Ref{Pos: k.Pos, Prefix: "user", Name: k.Username}, "the file's name")
	}
	for _, k := range p.Recipients {
		user(load.Ref{Pos: k.Pos, Prefix: "user", Name: k.Username}, "the file's name")
	}
	adminKeyFiles(&r, p, ix)
	groupCycles(&r, p, ix)

	for _, a := range p.Accounts() {
		if strings.HasSuffix(a.Username, adminSuffix) {
			r.block(5, a.Pos, "the username %s ends in -admin, which is kept for admin accounts", load.Quote(a.Username))
		}
		if a.UID.Line != 0 && adminRange(a.UID.V) {
			r.block(5, a.UID.Pos, "the uid %d is in 25000-39999, the range of admin accounts, which no unsigned file gives", a.UID.V)
		}
	}
	for _, g := range p.Groups {
		if strings.HasSuffix(g.Name, adminSuffix) {
			r.block(5, g.Pos, "the group name %s ends in -admin, which is kept for admin accounts", load.Quote(g.Name))
		}
		if g.GID.Line != 0 && adminRange(g.GID.V) {
			r.block(5, g.GID.Pos, "the gid %d is in 25000-39999, the range of admin accounts, which no unsigned file gives", g.GID.V)
		}
	}
	for _, l := range p.RetiredIDs {
		if (l.Kind == "uid" || l.Kind == "gid") && adminRange(l.ID) {
			r.block(5, l.Pos, "the %s %d is in 25000-39999, the range of admin accounts, which no unsigned file gives", l.Kind, l.ID)
		}
	}
	return r.Findings
}

// adminKeyFiles is the part of check 5 on people/admin-keys/: each file's
// username is a person of people/people.yaml, and each key is in one file of
// the directory only. A file that did not load still registers its account,
// so its name is checked; its keys have their own findings.
func adminKeyFiles(r *report, p *load.Policy, ix index) {
	for _, u := range p.AdminKeyFiles {
		if ix.people[u] == nil {
			r.block(5, load.Pos{File: "people/admin-keys/" + u + ".pub"}, "the file registers the admin account %s, and there is no person %s in people/people.yaml: an admin account belongs to a person, never to a service account%s", load.Quote(u+adminSuffix), load.Quote(u), serviceNote(ix.accounts[u]))
		}
	}
	first := map[string]load.Pos{}
	for _, kf := range p.AdminKeys {
		for _, k := range kf.Keys {
			key := k.String()
			if at, dup := first[key]; dup && at.File != kf.File {
				r.block(5, k.Pos, "this key is also in %s: a key may appear in only one file of people/admin-keys/", at)
				continue
			}
			first[key] = k.Pos
		}
	}
}

// groupCycles reports each cycle of groups.yaml once, at the group where the
// walk first comes back to. C1, "groups.yaml": "Cycles are an error."
func groupCycles(r *report, p *load.Policy, ix index) {
	const (
		unseen = iota
		open
		done
	)
	state := map[string]int{}
	var path []string
	var visit func(name string)
	visit = func(name string) {
		state[name] = open
		path = append(path, name)
		for _, m := range ix.groups[name].Members {
			if m.Prefix != "group" || ix.groups[m.Name] == nil {
				continue
			}
			switch state[m.Name] {
			case open:
				cycle := append(slices.Clone(path[slices.Index(path, m.Name):]), m.Name)
				r.block(5, m.Pos, "the groups form a cycle, %s: cycles are an error", strings.Join(cycle, " -> "))
			case unseen:
				visit(m.Name)
			}
		}
		path = path[:len(path)-1]
		state[name] = done
	}
	for _, g := range p.Groups {
		if state[g.Name] == unseen {
			visit(g.Name)
		}
	}
}

// Tags is check 6, without the comparison with the base: "keys match the
// kind, every host's tags exist and are of one kind, every standing_admins
// entry is a person with a file in people/admin-keys/, no
// allowed_local_groups entry is a refused local group, every group in a
// protected tag's local_groups is in that tag's allowed_local_groups, every
// addons entry is an add-on name, ... and every user_limits follows its
// rules." An add-on that Bunkhouse does not ship is follow-up 8. The shapes
// of shared_folders and user_limits are load's; the bounds of a limit are
// here.
//
// It also carries out three rules of "machines/<tag>.yaml" that the list
// does not number: "With admin_only: true, login, allowed_local_groups,
// local_groups and shared_folders must be absent or empty", "With
// admin_only: true, user_limits is absent", and "A local
// group name in local_groups may not be the name of a managed group". A
// username, a person's or a service account's, is the name of its private
// group, so a local group may not have a username either.
func Tags(p *load.Policy) []load.Finding {
	var r report
	ix := newIndex(p)
	wrongKind := map[string][]string{
		"protected": {"sudo"},
		"delegated": {"admin_only", "standing_admins", "allowed_local_groups"},
	}
	for _, t := range p.Tags {
		for _, key := range wrongKind[t.Kind] {
			if at, ok := t.Keys[key]; ok {
				r.block(6, at, "%s is on a %s tag: it is allowed only on the other kind, and a key on the wrong kind of tag is an error", key, t.Kind)
			}
		}
		if t.AdminOnly {
			for _, k := range []struct {
				key string
				n   int
			}{{"login", len(t.Login)}, {"allowed_local_groups", len(t.AllowedLocalGroups)}, {"local_groups", len(t.LocalGroups)}, {"shared_folders", len(t.SharedFolders)}} {
				if key := k.key; k.n > 0 {
					r.block(6, t.Keys[key], "%s is not empty, and the tag is admin_only: with admin_only: true, login, allowed_local_groups, local_groups and shared_folders are absent or empty", key)
				}
			}
			if t.UserLimits != nil {
				r.block(6, t.Keys["user_limits"], "user_limits is on an admin_only tag, whose machines serve no everyday account to limit: with admin_only: true, user_limits is absent")
			}
		}
		if u := t.UserLimits; u != nil {
			for _, l := range []struct {
				v     load.Value[int64]
				check func(int64) error
				key   string
			}{{u.Memory, names.UserMemory, "memory"}, {u.CPUs, names.UserCPU, "cpus"}, {u.Tasks, names.UserTasks, "tasks"}} {
				if l.v.Line == 0 {
					continue
				}
				if err := l.check(l.v.V); err != nil {
					r.block(6, l.v.Pos, "user_limits: %s is %v", l.key, err)
				}
			}
		}
		for _, ref := range t.StandingAdmins {
			if ix.people[ref.Name] != nil && !ix.adminKeys[ref.Name] {
				r.block(6, ref.Pos, "the standing admin %s has no file people/admin-keys/%s.pub: a standing admin is a person with an admin account", load.Quote(ref.Name), ref.Name)
			}
		}
		allowed := map[string]bool{}
		for _, g := range t.AllowedLocalGroups {
			allowed[g.V] = true
			if names.RefusedLocalGroup(g.V) {
				r.block(6, g.Pos, "%s is a refused local group: it gives root, or close to it, and may not be allowed on a protected tag", load.Quote(g.V))
			}
		}
		for _, lg := range t.LocalGroups {
			if t.Kind == "protected" && !allowed[lg.Name] {
				r.block(6, lg.Pos, "the local group %s is not in this tag's allowed_local_groups: on a protected tag every local group is one that admins signed as allowed", load.Quote(lg.Name))
			}
			if _, account := ix.accounts[lg.Name]; ix.groups[lg.Name] != nil || account {
				r.block(6, lg.Pos, "the local group %s has the name of a managed group: a local group name in local_groups is not the name of a managed group", load.Quote(lg.Name))
			}
		}
		for _, a := range t.Addons {
			if err := names.Addon(a.V); err != nil {
				r.block(6, a.Pos, "the add-on %s is not an add-on name: %v", load.Quote(a.V), err)
			} else if !slices.Contains(addons, a.V) {
				// Follow-up 8.
				r.followUp(8, a.Pos, "the add-on %s is not one that Bunkhouse ships (%s): a machine runs it only if it is installed there, and a machine without it skips it and reports it", load.Quote(a.V), strings.Join(addons, ", "))
			}
		}
	}
	for _, h := range p.Hosts {
		kinds := map[string]bool{}
		for _, ref := range h.Tags {
			t := ix.tags[ref.Name]
			if t == nil {
				r.block(6, ref.Pos, "the host %s has %s, and there is no file machines/%s.yaml%s: add the tag with %s, or by writing the file", load.Quote(h.Name), load.Quote(ref.String()), ref.Name, didYouMean(ref.Name, tagNames(p)), tagAddHint(ref.Name))
				continue
			}
			if t.Kind != "" {
				kinds[t.Kind] = true
			}
		}
		if len(kinds) > 1 {
			r.block(6, h.TagsPos, "the host %s has protected and delegated tags: a machine's tags are all of one kind", load.Quote(h.Name))
		}
	}
	return r.Findings
}

// UsernameFunction is check 7: "When sync.yaml exists, usernames.go exists,
// parses, imports only the three allowed packages, uses from them only the
// 15 functions that usernames.go lists by name, declares Username with its
// signature, and uses nothing outside the subset that the interpreter
// runs." Package usernames makes the reading; each problem it finds is a
// finding at its line.
func UsernameFunction(p *load.Policy) []load.Finding {
	var r report
	switch {
	case p.SyncYAML && !p.UsernamesGo:
		r.block(7, load.Pos{File: usernames.File}, "usernames.go is missing, and sync.yaml exists: the sync job needs it")
	case p.SyncYAML:
		_, err := usernames.Compile(p.UsernamesSource)
		var problems usernames.Problems
		if errors.As(err, &problems) {
			for _, pr := range problems {
				r.block(7, load.Pos{File: usernames.File, Line: pr.Line, Column: pr.Col}, "%s", pr.Msg)
			}
		}
	}
	return r.Findings
}

// Limits is check 15, "Everything in the table under Limits", for the rows
// about the files load reads: admins, keys per admin, bundle keys, keys and
// recipients in people/keys/, tags per host and allowed_local_groups per tag.
// load.Load makes two rows as it reads: 1 to 8 keys in a file of
// people/admin-keys/, and one ticket at most 4 KiB as signed bytes (a larger
// payload does not parse, check 14). TicketLimit makes the row that needs
// the clock.
func Limits(p *load.Policy) []load.Finding {
	var r report
	limit := func(at load.Pos, n, lo, hi int, what string) {
		if n < lo || n > hi {
			if lo == 0 {
				r.block(15, at, "%s: %d, and the limit is at most %d", what, n, hi)
			} else {
				r.block(15, at, "%s: %d, and the limit is %d to %d", what, n, lo, hi)
			}
		}
	}
	if a := p.Admins; a != nil {
		if a.AdminsPos.Line != 0 {
			limit(a.AdminsPos, len(a.Admins), 1, 32, "admins in admins.yaml")
		}
		for _, admin := range a.Admins {
			limit(admin.Pos, len(admin.Keys), 1, 4, "keys of the admin "+load.Quote(admin.Name))
		}
		if a.BundleKeysPos.Line != 0 {
			limit(a.BundleKeysPos, len(a.BundleKeys), 1, 8, "bundle keys")
		}
	}
	for _, k := range p.Keys {
		limit(k.Pos, len(k.Keys), 0, 16, "keys in "+k.File)
	}
	for _, k := range p.Recipients {
		limit(k.Pos, len(k.Recipients), 0, 8, "recipients in "+k.File)
	}
	for _, h := range p.Hosts {
		if h.TagsPos.Line != 0 {
			limit(h.TagsPos, len(h.Tags), 1, 16, "tags of the host "+load.Quote(h.Name))
		}
	}
	for _, t := range p.Tags {
		if at, ok := t.Keys["allowed_local_groups"]; ok {
			limit(at, len(t.AllowedLocalGroups), 0, 16, "allowed_local_groups")
		}
	}
	return r.Findings
}

// RetiredHostsAndTags is check 16, without the comparison with the base:
// "Every host_key and every age_recipient in machines/enrolled.yaml has a
// line in retired-ids with the same host name, and every tag file has a line
// with the same kind." From "retired-ids": "nothing ever gets a second line",
// so a host key, a recipient or a tag name is on one line at most.
func RetiredHostsAndTags(p *load.Policy) []load.Finding {
	var r report
	lines := map[string]map[string]load.RetiredLine{"host_key": {}, "age_recipient": {}, "tag": {}}
	for _, l := range p.RetiredIDs {
		byValue, ok := lines[l.Kind]
		if !ok {
			continue
		}
		if first, dup := byValue[l.Value]; dup {
			r.block(16, l.Pos, "this %s is already on line %d: nothing gets a second line", l.Kind, first.Line)
			continue
		}
		byValue[l.Value] = l
	}
	bound := func(kind string, v load.Value[string], host string) {
		if v.Line == 0 {
			return
		}
		l, ok := lines[kind][v.V]
		switch {
		case !ok:
			r.block(16, v.Pos, "this %s has no line in retired-ids: bunkhouse sign appends one the first time it signs it", kind)
		case l.Name != host:
			r.block(16, v.Pos, "this %s belongs to the host %s, on line %d of retired-ids: it is never listed for another host", kind, load.Quote(l.Name), l.Line)
		}
	}
	for _, h := range p.Hosts {
		bound("host_key", h.HostKey, h.Name)
		bound("age_recipient", h.AgeRecipient, h.Name)
	}
	for _, t := range p.Tags {
		if t.Kind == "" {
			continue
		}
		l, ok := lines["tag"][t.Name]
		switch {
		case !ok:
			r.block(16, t.Pos, "the tag %s has no line in retired-ids: bunkhouse sign appends one the first time it signs it", load.Quote(t.Name))
		case l.Name != t.Kind:
			r.block(16, t.Pos, "the tag %s is %s, and retired-ids gives it as %s, at line %d: a tag name never comes back with the other kind", load.Quote(t.Name), t.Kind, l.Name, l.Line)
		}
	}
	return r.Findings
}

// maxLiveTickets is the most tickets approvals/ holds that have not expired.
// C1, "Limits": "Tickets in approvals/ that have not expired: at most 256".
const maxLiveTickets = 256

// TicketLimit is the row of check 15 that needs the clock: at most 256
// tickets in approvals/ that have not expired. C1: "Whether a ticket has
// expired depends on the clock of the machine that runs the check." A ticket
// has expired once now is at or past its expires_at, as a host reads it (C2,
// rule 3: "issued_at <= now < expires_at"). A revoked ticket that has not
// expired counts, as the row says. A file that did not parse has its own
// finding and is not counted.
func TicketLimit(p *load.Policy, now time.Time) []load.Finding {
	var r report
	live := 0
	for _, tf := range p.Tickets {
		if tf.Ticket != nil && !expired(tf.Ticket, now) {
			live++
		}
	}
	if live > maxLiveTickets {
		r.block(15, load.Pos{File: signed.TicketDir}, "approvals/ holds %d tickets that have not expired, and the limit is at most %d", live, maxLiveTickets)
	}
	return r.Findings
}

// expired reports whether a ticket has expired at now: C2, rule 3, honours
// it only while now < expires_at.
func expired(t *signing.Ticket, now time.Time) bool { return now.Unix() >= t.ExpiresAt }

// serviceNote is "; X is a service account" for an account that is one,
// and "" otherwise, for a message about a rule that only a person meets.
func serviceNote(a load.Account) string {
	if !a.Service {
		return ""
	}
	return fmt.Sprintf("; %s is a service account, in people/service-accounts.yaml", load.Quote(a.Username))
}
