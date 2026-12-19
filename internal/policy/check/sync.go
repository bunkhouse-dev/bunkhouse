package check

import (
	"bytes"
	"slices"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// The files a change by the sync job may touch.
const (
	peopleFile    = "people/people.yaml"
	idpGroupsFile = "people/idp-groups.yaml"
	retiredFile   = "retired-ids"
)

// SyncChange is check 13: "In a change that the sync job makes: only the
// changes that the previous section allows." From "What the sync job may
// change":
//
//   - people/people.yaml: "Add a person with the next UID and block and
//     status: "active". Change name or email. Change status from active to
//     removed, adding removed_at. Change it back, dropping removed_at."
//   - people/idp-groups.yaml: "Add a group with the next GID. Change
//     members, idp_email or status."
//   - retired-ids: "Append the lines for what was added."
//   - "Never allowed: changing a username, a group's name, uid,
//     subid_start, gid or idp_id; deleting an entry; touching any other
//     file."
//
// "The next UID", block and GID, and that retired-ids only grows, are
// checks 3 and 4 (AgainstBase), which a change by the sync job must pass as
// well. How a change is known to come from the sync job is outside C1: the
// sync job runs this on each change it makes, before it writes it.
func SyncChange(baseSrc, nowSrc source.Source) []load.Finding {
	var r report
	base, baseFindings := load.Load(baseSrc)
	now, _ := load.Load(nowSrc)
	if load.Blocked(baseFindings) {
		r.block(13, load.Pos{File: peopleFile}, "the base does not pass bunkhouse check, so the change cannot be compared with it")
		return r.Findings
	}

	// "touching any other file"
	files := slices.Concat(base.Files, now.Files)
	slices.Sort(files)
	for _, name := range slices.Compact(files) {
		if name == peopleFile || name == idpGroupsFile || name == retiredFile {
			continue
		}
		was, errWas := baseSrc.ReadFile(name, load.MaxFileSize)
		is, errIs := nowSrc.ReadFile(name, load.MaxFileSize)
		if (errWas == nil) != (errIs == nil) || !bytes.Equal(was, is) {
			r.block(13, load.Pos{File: name}, "the sync job changed %s: it may change only people/people.yaml, people/idp-groups.yaml and retired-ids", name)
		}
	}

	// people/people.yaml
	people := map[string]load.Person{}
	byIDP := map[string]string{}
	for _, p := range base.People {
		people[p.Username] = p
		if p.IDPID.Line != 0 {
			byIDP[p.IDPID.V] = p.Username
		}
	}
	added := map[string]bool{}
	for _, p := range now.People {
		name := load.Quote(p.Username)
		was, ok := people[p.Username]
		if !ok {
			if other, ok := byIDP[p.IDPID.V]; ok && p.IDPID.Line != 0 {
				r.block(13, p.Pos, "the person %s has the idp_id of %s at the base: the sync job never changes a username", name, load.Quote(other))
			}
			if !p.Active() {
				r.block(13, p.Pos, "the sync job added %s with status %s: a person is added active", name, load.Quote(p.Status))
			}
			added["uid "+p.Username], added["subid "+p.Username] = true, true
			continue
		}
		if was.IDPID.V != p.IDPID.V {
			r.block(13, p.IDPID.Pos, "the idp_id of %s changed: the sync job never changes an idp_id", name)
		}
		if !was.Active() && !p.Active() && !was.RemovedAt.Equal(p.RemovedAt) {
			r.block(13, p.Pos, "removed_at of %s changed while the person stayed removed", name)
		}
	}

	// people/idp-groups.yaml
	groups := map[string]load.Group{}
	groupByIDP := map[string]string{}
	for _, g := range base.Groups {
		if g.Mirrored {
			groups[g.Name] = g
			groupByIDP[g.IDPID.V] = g.Name
		}
	}
	for _, g := range now.Groups {
		if !g.Mirrored {
			continue
		}
		name := load.Quote(g.Name)
		was, ok := groups[g.Name]
		if !ok {
			if other, ok := groupByIDP[g.IDPID.V]; ok {
				r.block(13, g.Pos, "the group %s has the idp_id of %s at the base: the sync job never changes a group's name", name, load.Quote(other))
			}
			if !g.Active() {
				r.block(13, g.Pos, "the sync job added the group %s with status %s: a group is added active", name, load.Quote(g.Status))
			}
			added["gid "+g.Name] = true
			continue
		}
		if was.IDPID.V != g.IDPID.V {
			r.block(13, g.IDPID.Pos, "the idp_id of the group %s changed: the sync job never changes an idp_id", name)
		}
	}
	for _, g := range base.Groups {
		if g.Mirrored && !slices.ContainsFunc(now.Groups, func(n load.Group) bool { return n.Mirrored && n.Name == g.Name }) {
			r.block(13, load.Pos{File: idpGroupsFile}, "the sync job deleted the group %s: an entry is never deleted", load.Quote(g.Name))
		}
	}

	// retired-ids: "Append the lines for what was added."
	for _, l := range now.RetiredIDs[min(len(base.RetiredIDs), len(now.RetiredIDs)):] {
		if !added[l.Kind+" "+l.Name] {
			r.block(13, l.Pos, "the sync job appended a %s line for %s, which it did not add", l.Kind, load.Quote(l.Name))
		}
	}
	return r.Findings
}
