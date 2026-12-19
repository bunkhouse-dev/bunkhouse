package check

import (
	"bytes"

	"bunkhouse.io/internal/policy/load"
)

// serviceAccountsFile is the file of service accounts.
const serviceAccountsFile = "people/service-accounts.yaml"

// AgainstBase makes the comparisons with the base that keep a name or an ID
// from being bound twice: the base halves of checks 3, 11 and 16, and check
// 4.
// base is the state the change is compared with (C1, "What bunkhouse check
// enforces": the accepted policy for a proposed change, the published state
// at a build), and baseFindings what loading it found. p is the change.
//
//   - Check 3: "retired-ids at the base is a prefix of retired-ids now, and
//     new ID lines only go up." The lines are compared field by field.
//   - Check 4: "Every binding at the base is unchanged. No person, service
//     account, IdP group or secret entry that is present at the base is
//     missing." The bindings compared are the uid and subid_start of a
//     person or a service account and a group's gid, and the entries are
//     people, service accounts, mirrored groups and secrets. A service
//     account that had no sub-ID block at the base does not get one: C1,
//     "A service account gets one only when asked for at allocation".
//   - Check 11, against the base: "no secret's generation went down".
//   - Check 14, the parts that need no chain: "A ticket file that is new in
//     the change does not have an ID that is on a line of approvals/revoked
//     at the base. A ticket file that is present at the base has the same
//     bytes now". A file is the same ticket file when it has the same name,
//     so the same approval_id. Whether a file that is gone was allowed to go
//     needs the chain, and is made by internal/build/release.
//   - Check 16: "a host_key or an age_recipient that has a line at the
//     base, and that machines/enrolled.yaml at the base does not list, is
//     not listed now."
//
// A base that does not load cleanly cannot be compared with, and that is a
// blocking finding: the comparisons were not made, so the change does not
// pass.
func AgainstBase(base *load.Policy, baseFindings []load.Finding, p *load.Policy) []load.Finding {
	var r report
	if load.Blocked(baseFindings) {
		r.block(3, load.Pos{File: "retired-ids"}, "the base does not pass bunkhouse check, so the comparisons with it (checks 3, 4, 11, 14 and 16) cannot be made")
		return r.Findings
	}

	// Check 3: the base's lines are a prefix, and each new ID line goes
	// above every ID line of its kind at the base.
	for i, l := range base.RetiredIDs {
		if i >= len(p.RetiredIDs) {
			r.block(3, load.Pos{File: "retired-ids"}, "retired-ids has %d lines, and %d at the base: it is only ever appended to, so the base's lines stay", len(p.RetiredIDs), len(base.RetiredIDs))
			break
		}
		now := p.RetiredIDs[i]
		if now.Kind != l.Kind || now.Value != l.Value || now.Name != l.Name || !now.Date.Equal(l.Date) {
			r.block(3, now.Pos, "this line differs from line %d at the base: retired-ids at the base is a prefix of retired-ids now", l.Line)
			break
		}
	}
	highest := map[string]int64{}
	for _, l := range base.RetiredIDs {
		if l.Kind == "uid" || l.Kind == "subid" || l.Kind == "gid" {
			highest[l.Kind] = max(highest[l.Kind], l.ID)
		}
	}
	for _, l := range p.RetiredIDs[min(len(base.RetiredIDs), len(p.RetiredIDs)):] {
		if top, ok := highest[l.Kind]; ok && l.ID <= top {
			r.block(3, l.Pos, "this new %s line gives %d, and the base already has %d: new ID lines only go up", l.Kind, l.ID, top)
		}
	}

	// Check 4: bindings at the base are unchanged, and no person goes.
	people := map[string]*load.Person{}
	for i := range p.People {
		people[p.People[i].Username] = &p.People[i]
	}
	for _, was := range base.People {
		now, ok := people[was.Username]
		if !ok {
			r.block(4, load.Pos{File: "people/people.yaml"}, "the person %s is at the base and missing here: an entry is never deleted", load.Quote(was.Username))
			continue
		}
		if was.UID.Line != 0 && now.UID.V != was.UID.V {
			r.block(4, now.UID.Pos, "the uid of %s is %d here and %d at the base: a binding never changes", load.Quote(was.Username), now.UID.V, was.UID.V)
		}
		if was.SubIDStart.Line != 0 && now.SubIDStart.V != was.SubIDStart.V {
			at := now.SubIDStart.Pos
			if now.SubIDStart.Line == 0 {
				at = now.Pos
			}
			r.block(4, at, "subid_start of %s is %d here and %d at the base: a block belongs to one UID forever", load.Quote(was.Username), now.SubIDStart.V, was.SubIDStart.V)
		}
	}
	services := map[string]*load.ServiceAccount{}
	for i := range p.ServiceAccounts {
		services[p.ServiceAccounts[i].Username] = &p.ServiceAccounts[i]
	}
	for _, was := range base.ServiceAccounts {
		now, ok := services[was.Username]
		if !ok {
			r.block(4, load.Pos{File: serviceAccountsFile}, "the service account %s is at the base and missing here: an entry is never deleted. To retire it, set its status: removed (`bunkhouse service-account remove %s`)", load.Quote(was.Username), was.Username)
			continue
		}
		if was.UID.Line != 0 && now.UID.V != was.UID.V {
			r.block(4, now.UID.Pos, "the uid of %s is %d here and %d at the base: a binding never changes", load.Quote(was.Username), now.UID.V, was.UID.V)
		}
		switch {
		case was.SubIDStart.Line != 0 && now.SubIDStart.Line == 0:
			r.block(4, now.Pos, "subid_start of %s is %d at the base and missing here: a block belongs to one UID forever", load.Quote(was.Username), was.SubIDStart.V)
		case was.SubIDStart.Line != 0 && now.SubIDStart.V != was.SubIDStart.V:
			r.block(4, now.SubIDStart.Pos, "subid_start of %s is %d here and %d at the base: a block belongs to one UID forever", load.Quote(was.Username), now.SubIDStart.V, was.SubIDStart.V)
		case was.SubIDStart.Line == 0 && now.SubIDStart.Line != 0:
			r.block(4, now.SubIDStart.Pos, "the service account %s has no sub-ID block at the base and has one here: a service account gets one only when asked for at allocation", load.Quote(was.Username))
		}
	}
	groups := map[string]*load.Group{}
	for i := range p.Groups {
		groups[p.Groups[i].Name] = &p.Groups[i]
	}
	for _, was := range base.Groups {
		// groups.yaml may lose an entry that nothing refers to; its name
		// and GID stay retired in retired-ids. A mirrored group never goes.
		now, ok := groups[was.Name]
		if !ok && was.Mirrored {
			r.block(4, load.Pos{File: "people/idp-groups.yaml"}, "the mirrored group %s is at the base and missing here: an entry is never deleted", load.Quote(was.Name))
		}
		if ok && was.GID.Line != 0 && now.GID.V != was.GID.V {
			r.block(4, now.GID.Pos, "the gid of %s is %d here and %d at the base: a binding never changes", load.Quote(was.Name), now.GID.V, was.GID.V)
		}
	}

	// Checks 4 and 11: no secret entry goes, and no generation goes down.
	// A change whose secrets/access.yaml did not load has its own finding.
	if base.SecretAccess != nil && (p.SecretAccess != nil || !p.Has(accessFile)) {
		entries := map[string]load.SecretEntry{}
		if p.SecretAccess != nil {
			for _, e := range p.SecretAccess.Secrets {
				entries[e.Name] = e
			}
		}
		for _, was := range base.SecretAccess.Secrets {
			now, ok := entries[was.Name]
			switch {
			case !ok:
				r.block(4, load.Pos{File: accessFile}, "the secret %s is at the base and missing here: an entry is never deleted, so that its name is never used for another secret. Put the entry back; to retire the secret, mark it status: \"removed\" (`bunkhouse secret remove %s`)", load.Quote(was.Name), was.Name)
			case was.Removed && !now.Removed:
				// C1, status: "removed": "Removal is permanent."
				r.block(4, now.Pos, "the secret %s is removed at the base and not here: removal is permanent. Put back status: \"removed\"; for the secret again, add one under a new name", load.Quote(was.Name))
			case was.Removed && now.Generation.V != was.Generation.V:
				r.block(11, now.Generation.Pos, "the secret %s is removed at the base, with generation %d, and has %d here: a removed secret's entry does not change. Set it back to %d", load.Quote(was.Name), was.Generation.V, now.Generation.V, was.Generation.V)
			case now.Generation.V < was.Generation.V:
				r.block(11, now.Generation.Pos, "the secret %s has generation %d here and %d at the base: generation never goes down, or an older value could be delivered again. Set it to %d or more (`bunkhouse secret rotate %s` raises it)", load.Quote(was.Name), now.Generation.V, was.Generation.V, was.Generation.V, was.Name)
			}
		}
	}

	// Check 14: a ticket file is never edited, and a new one does not
	// reuse an approval_id the base revoked.
	revokedAt := map[string]load.Value[string]{}
	for _, l := range base.Revoked {
		revokedAt[l.V] = l
	}
	tickets := map[string]load.TicketFile{}
	for _, tf := range base.Tickets {
		tickets[tf.ID] = tf
	}
	for _, tf := range p.Tickets {
		if was, ok := tickets[tf.ID]; ok {
			if !bytes.Equal(was.Data, tf.Data) {
				r.block(14, tf.Pos, "the ticket file differs from the one at the base: a file in approvals/ is never edited, only deleted when it may go")
			}
			continue
		}
		if l, ok := revokedAt[tf.ID]; ok {
			r.block(14, tf.Pos, "the ticket file is new, and its approval_id is on line %d of approvals/revoked at the base: an approval_id never repeats", l.Line)
		}
	}

	// Check 16: what the base retired stays retired.
	listed := map[string]bool{}
	for _, h := range base.Hosts {
		listed["host_key "+h.HostKey.V] = true
		listed["age_recipient "+h.AgeRecipient.V] = true
	}
	retired := map[string]bool{}
	for _, l := range base.RetiredIDs {
		if (l.Kind == "host_key" || l.Kind == "age_recipient") && !listed[l.Kind+" "+l.Value] {
			retired[l.Kind+" "+l.Value] = true
		}
	}
	for _, h := range p.Hosts {
		for _, v := range []struct {
			kind string
			load.Value[string]
		}{{"host_key", h.HostKey}, {"age_recipient", h.AgeRecipient}} {
			if v.Line != 0 && retired[v.kind+" "+v.V] {
				r.block(16, v.Pos, "this %s was taken out of machines/enrolled.yaml before the base and is retired: it is never listed again", v.kind)
			}
		}
	}
	return r.Findings
}
