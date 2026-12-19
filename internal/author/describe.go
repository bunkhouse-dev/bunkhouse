package author

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/textdiff"
)

// change is what is about to be signed and what it is compared with.
type change struct {
	// baseRecord is the head at the base, and nil at genesis. newRecord is
	// the record being added, or nil when admins.yaml did not change.
	baseRecord, newRecord *signing.AdminsRecord

	// baseSnapshot is the base's snapshot, and nil at genesis. snapshot is
	// the snapshot about to be signed.
	baseSnapshot, snapshot *signing.Snapshot

	// outstanding are the findings of follow-up 2 on the proposed change:
	// what is still outstanding for removed people.
	outstanding []load.Finding

	// tickets are the live tickets the change affects, in plain words
	// (affectedTickets).
	tickets []string

	// emptiedRevoked is set when sign empties approvals/revoked because it
	// writes a new admins record.
	emptiedRevoked bool

	// adminFiles and baseAdminFiles are the files of people/admin-dotfiles/
	// by username, in the change and at the base, for the content diff of
	// every admin dotfile that changed. A file that is in neither is shown
	// by its hash.
	adminFiles, baseAdminFiles map[string][]load.FileEntry

	// members returns the active members of a group of the change, sorted,
	// and nil when it does not know them.
	members func(group string) []string
}

// describe writes, in plain words, the difference in authority between the
// base's snapshot and what is about to be signed. C1, "What bunkhouse sign
// and bunkhouse approve do": "Before it asks for a touch, the tool shows the
// difference in authority between the base's snapshot and what is about to
// be signed, never the difference from an earlier attempt on the same
// proposed change. A restored account, standing entry, key or admin is
// always in that list. With it come the three quorums, every allowed local
// group, what is still outstanding for removed people ("Suspended and
// revoked"), the live tickets that the change affects, and the content diff
// of every admin dotfile that changed."
//
// Everything that comes back after it was gone is in the list, because the
// list is worked out against the base and nothing else.
func describe(w io.Writer, c change) {
	p := &printer{w: w}
	if c.baseSnapshot == nil {
		p.line("What you are about to sign: the first admins record and the first snapshot of %s.", c.snapshot.OrgID)
	} else {
		p.line("What you are about to sign, against the accepted policy (admins record version %d, snapshot %d):",
			c.baseRecord.Version, c.baseSnapshot.PolicySerial)
	}

	// The admins.
	record := c.baseRecord
	if c.newRecord != nil {
		record = c.newRecord
		p.section("Admins (admins.yaml), signed as admins record version %d", c.newRecord.Version)
		describeAdmins(p, c.baseRecord, c.newRecord)
	} else {
		p.section("Admins (admins.yaml): unchanged, still admins record version %d", c.baseRecord.Version)
	}

	// The snapshot.
	base := c.baseSnapshot
	if base == nil {
		base = &signing.Snapshot{}
	}
	if c.baseSnapshot == nil {
		p.section("Snapshot %d, the first", c.snapshot.PolicySerial)
	} else {
		p.section("Snapshot %d, replacing %d (%s)", c.snapshot.PolicySerial, c.baseSnapshot.PolicySerial, c.baseSnapshot.Hash)
	}
	before := p.count
	describeHosts(p, base.Hosts, c.snapshot.Hosts)
	describeTags(p, base.Tags, c.snapshot.Tags)
	describeAccounts(p, base.AdminAccounts, c.snapshot.AdminAccounts)
	describeSecrets(p, c, base)
	describeRevoked(p, base.RevokedApprovals, c.snapshot.RevokedApprovals)
	if c.emptiedRevoked {
		p.item("approvals/revoked is emptied: a revocation lasts as long as the admins record its ticket names, and the new record ends every ticket signed under the one before it")
	}
	if p.count == before {
		switch {
		case c.baseSnapshot == nil:
			p.item("Every list is empty: no hosts, tags, admin accounts, secrets or revoked tickets.")
		case c.newRecord == nil:
			p.item("Nothing changes in authority: this is a bump. It gives the accepted policy a snapshot that an abandoned signed change is not built on.")
		default:
			p.item("Nothing changes in what the snapshot grants; it is signed again under the new admins record.")
		}
	}

	// What always comes with it.
	describeQuorums(p, record)
	p.section("Every allowed local group")
	allowed := false
	for _, t := range c.snapshot.Tags {
		if len(t.AllowedLocalGroups) > 0 {
			allowed = true
			p.item("on tag %s: %s", t.Name, strings.Join(t.AllowedLocalGroups, ", "))
		}
	}
	if allowed {
		p.item("Signing a group here accepts everything that group can do on every machine with the tag, now and later.")
	} else {
		p.item("none")
	}
	describeOutstanding(p, c.outstanding)
	p.section("Live tickets this change affects")
	for _, t := range c.tickets {
		p.item("%s", t)
	}
	switch {
	case len(c.tickets) > 0:
		p.item("A ticket follows the account and the tag (L14). To keep one from following this change, revoke it in the same change: bunkhouse approve --revoke <approval_id>.")
	case c.newRecord != nil && c.baseSnapshot != nil:
		p.item("none in approvals/; a new admins record ends every ticket signed under the one before it")
	default:
		p.item("none")
	}
	describeAdminDotfiles(p, c, base)
}

// describeQuorums writes the three quorums of record.
func describeQuorums(p *printer, record *signing.AdminsRecord) {
	p.section("Quorums")
	p.item("admins %d: distinct admins who must sign a change to admins.yaml", record.Quorum.Admins)
	p.item("privileged %d: distinct admins who must sign a snapshot", record.Quorum.Privileged)
	p.item("approval %d: distinct admins who must sign a ticket", record.Quorum.Approval)
}

// describeOutstanding writes what is still outstanding for removed people:
// the findings of follow-up 2.
func describeOutstanding(p *printer, outstanding []load.Finding) {
	p.section("Still outstanding for removed people")
	if len(outstanding) == 0 {
		p.item("none")
	}
	for _, f := range outstanding {
		p.item("%s", f.Message)
	}
}

// describeAdmins writes the difference between two admins records.
func describeAdmins(p *printer, old, cur *signing.AdminsRecord) {
	if old == nil {
		old = &signing.AdminsRecord{}
		p.item("org_id %s, epoch %d", cur.OrgID, cur.Epoch)
	}
	if cur.Epoch != old.Epoch && old.Epoch != 0 {
		p.item("epoch %d -> %d: hosts take this as the recovery from a poisoned serial", old.Epoch, cur.Epoch)
	}
	plain := false
	for _, a := range cur.Admins {
		was := adminNamed(old, a.Name)
		if was == nil {
			p.item("+ %s becomes an admin and can sign policy, with %s", a.Name, keyList(a.Keys))
			for _, k := range a.Keys {
				plain = plain || !k.SecurityKey()
			}
		} else {
			for _, k := range a.Keys {
				if !slices.ContainsFunc(was.Keys, sameKey(k)) {
					p.item("+ %s gains the signing key %s", a.Name, keyName(k))
					plain = plain || !k.SecurityKey()
				}
			}
			for _, k := range was.Keys {
				if !slices.ContainsFunc(a.Keys, sameKey(k)) {
					p.item("- %s loses the signing key %s", a.Name, keyName(k))
				}
			}
		}
	}
	for _, a := range old.Admins {
		if adminNamed(cur, a.Name) == nil {
			p.item("- %s is no longer an admin and loses all signing authority", a.Name)
		}
	}
	if old.Quorum != cur.Quorum && old.Admins != nil {
		p.item("quorums change from admins %d, privileged %d, approval %d", old.Quorum.Admins, old.Quorum.Privileged, old.Quorum.Approval)
	}
	if len(old.Admins) == 1 && len(cur.Admins) == 2 && cur.Quorum.Admins == 1 {
		// sign asked, and both admins need not sign: say what stays.
		p.item("changing the admins still takes one admin's signature: quorum.admins stays 1")
	}
	if old.TTL != cur.TTL {
		p.item("hosts trust a bundle for %s for logins and %s for admin accounts and sudo", duration(cur.TTL.Login), duration(cur.TTL.Privileged))
	}
	if old.RequireSecurityKeys != cur.RequireSecurityKeys || old.Admins == nil && cur.RequireSecurityKeys {
		if cur.RequireSecurityKeys {
			p.item("every signing key must be a security key")
		} else {
			p.item("signing keys need no longer be security keys")
		}
	}
	for _, k := range cur.BundleKeys {
		if !slices.ContainsFunc(old.BundleKeys, func(o signing.BundleKey) bool { return o.ID == k.ID }) {
			p.item("+ bundle key %s (ed25519 %s) can sign bundles until %s", k.ID, signing.EncodeBase64(k.Key), timestamp(k.NotAfter))
		}
	}
	for _, k := range old.BundleKeys {
		if !slices.ContainsFunc(cur.BundleKeys, func(o signing.BundleKey) bool { return o.ID == k.ID }) {
			p.item("- bundle key %s is retired and can never be listed again", k.ID)
		}
	}
	if plain {
		p.item("A key kept in a file or an agent signs for whatever can use it. A key that asks you each time it is used is safer (L13).")
	}
}

func describeHosts(p *printer, old, cur []signing.SnapshotHost) {
	for _, h := range cur {
		i := slices.IndexFunc(old, func(o signing.SnapshotHost) bool { return o.Name == h.Name })
		if i < 0 {
			p.item("+ host %s is in the signed host list, with tags %s, host key %s and age recipient %s", h.Name, strings.Join(h.Tags, ", "), hostKey(h.HostKey), h.AgeRecipient)
			continue
		}
		o := old[i]
		if !slices.Equal(o.Tags, h.Tags) {
			p.item("~ host %s: tags %s -> %s", h.Name, strings.Join(o.Tags, ", "), strings.Join(h.Tags, ", "))
		}
		if !o.HostKey.Equal(h.HostKey) {
			p.item("~ host %s gets another host key: %s -> %s; whoever holds the new key is that host", h.Name, hostKey(o.HostKey), hostKey(h.HostKey))
		}
		if o.AgeRecipient != h.AgeRecipient {
			p.item("~ host %s gets another age recipient: %s -> %s; secrets for it go to the new one", h.Name, o.AgeRecipient, h.AgeRecipient)
		}
		if o.EnrolledAt != h.EnrolledAt {
			p.item("~ host %s: enrolled_at %s -> %s", h.Name, timestamp(o.EnrolledAt), timestamp(h.EnrolledAt))
		}
	}
	for _, o := range old {
		if !slices.ContainsFunc(cur, func(h signing.SnapshotHost) bool { return h.Name == o.Name }) {
			p.item("- host %s leaves the signed host list and manages nothing from then on", o.Name)
		}
	}
}

// hostKey writes a host key as machines/enrolled.yaml does: "ed25519:" and
// its base64.
func hostKey(k []byte) string { return "ed25519:" + signing.EncodeBase64(k) }

func describeTags(p *printer, old, cur []signing.SnapshotTag) {
	for _, t := range cur {
		i := slices.IndexFunc(old, func(o signing.SnapshotTag) bool { return o.Name == t.Name })
		if i < 0 {
			p.item("+ tag %s (%s)%s", t.Name, t.Kind, tagDetail(t))
			continue
		}
		o := old[i]
		if o.Kind != t.Kind {
			p.item("~ tag %s: kind %s -> %s", t.Name, o.Kind, t.Kind)
		}
		if o.AdminOnly != t.AdminOnly {
			p.item("~ tag %s: admin_only %t -> %t", t.Name, o.AdminOnly, t.AdminOnly)
		}
		listChange(p, "tag "+t.Name+": standing admin", o.StandingAdmins, t.StandingAdmins, "root at all times on its machines")
		listChange(p, "tag "+t.Name+": allowed local group", o.AllowedLocalGroups, t.AllowedLocalGroups, "")
		listChange(p, "tag "+t.Name+": add-on", o.Addons, t.Addons, "")
		listChange(p, "tag "+t.Name+": shared folder", folderLines(o.SharedFolders), folderLines(t.SharedFolders), "")
		listChange(p, "tag "+t.Name+": NFS export", exportLines(o.NFSExports), exportLines(t.NFSExports), "its machine serves it to these networks")
		listChange(p, "tag "+t.Name+": NFS mount", mountLines(o.NFSMounts), mountLines(t.NFSMounts), "")
	}
	for _, o := range old {
		if !slices.ContainsFunc(cur, func(t signing.SnapshotTag) bool { return t.Name == o.Name }) {
			p.item("- tag %s (%s) is removed, with everything it granted", o.Name, o.Kind)
		}
	}
}

func tagDetail(t signing.SnapshotTag) string {
	if t.Kind != signing.Protected {
		return ""
	}
	var parts []string
	if t.AdminOnly {
		parts = append(parts, "admin only")
	}
	if len(t.StandingAdmins) > 0 {
		parts = append(parts, "standing admins "+strings.Join(t.StandingAdmins, ", "))
	}
	if len(t.AllowedLocalGroups) > 0 {
		parts = append(parts, "allowed local groups "+strings.Join(t.AllowedLocalGroups, ", "))
	}
	if len(t.Addons) > 0 {
		parts = append(parts, "add-ons "+strings.Join(t.Addons, ", "))
	}
	if len(t.SharedFolders) > 0 {
		parts = append(parts, "shared folders "+strings.Join(folderLines(t.SharedFolders), ", "))
	}
	if len(t.NFSExports) > 0 {
		parts = append(parts, "NFS exports "+strings.Join(exportLines(t.NFSExports), ", "))
	}
	if len(t.NFSMounts) > 0 {
		parts = append(parts, "NFS mounts "+strings.Join(mountLines(t.NFSMounts), ", "))
	}
	if len(parts) == 0 {
		return ""
	}
	return ": " + strings.Join(parts, "; ")
}

// exportLines writes each NFS export as one line: its name, its path, the
// networks it is open to and the address clients use.
func exportLines(list []signing.NFSExport) []string {
	var out []string
	for _, e := range list {
		to := strings.Join(e.Network, " ")
		if to == "" {
			to = "the tailnet addresses of its mounts"
		}
		line := fmt.Sprintf("%s (%s, open to %s", e.Name, e.Path, to)
		if e.Address != "" {
			line += "; clients use " + e.Address
		}
		if e.Homes {
			line += "; holds homes"
		}
		out = append(out, line+")")
	}
	return out
}

// mountLines writes each NFS mount as one line: where, and what.
func mountLines(list []signing.NFSMount) []string {
	var out []string
	for _, m := range list {
		out = append(out, fmt.Sprintf("%s (the export %s of tag %s)", m.Path, m.Export, m.From))
	}
	return out
}

// folderLines writes each shared folder as one line: its path, its group
// and GID, and what else the entry says.
func folderLines(list []signing.SharedFolder) []string {
	var out []string
	for _, f := range list {
		line := fmt.Sprintf("%s (group %s, %d", f.Path, f.Group, f.GID)
		if f.ReadOnlyFor != "" {
			line += fmt.Sprintf("; read-only for %s, %d", f.ReadOnlyFor, f.ReadOnlyGID)
		}
		if f.NeedsMount != "" {
			line += "; needs the mount " + f.NeedsMount
		}
		out = append(out, line+")")
	}
	return out
}

func describeAccounts(p *printer, old, cur []signing.AdminAccount) {
	for _, a := range cur {
		i := slices.IndexFunc(old, func(o signing.AdminAccount) bool { return o.Name == a.Name })
		if i < 0 {
			p.item("+ admin account %s (uid %d) is created, with %s; since %d", a.Name, a.UID, keyList(a.Keys), a.Since)
			describeDotfileList(p, a.Name, nil, a.Dotfiles)
			continue
		}
		o := old[i]
		if o.UID != a.UID {
			p.item("~ admin account %s: uid %d -> %d", a.Name, o.UID, a.UID)
		}
		if o.Since != a.Since {
			p.item("~ admin account %s is reinstated: since %d -> %d, and every hold on it ends", a.Name, o.Since, a.Since)
		}
		for _, k := range a.Keys {
			if !slices.ContainsFunc(o.Keys, sameKey(k)) {
				p.item("+ admin account %s gains the key %s", a.Name, keyName(k))
			}
		}
		for _, k := range o.Keys {
			if !slices.ContainsFunc(a.Keys, sameKey(k)) {
				p.item("- admin account %s loses the key %s", a.Name, keyName(k))
			}
		}
		describeDotfileList(p, a.Name, o.Dotfiles, a.Dotfiles)
	}
	for _, o := range old {
		if !slices.ContainsFunc(cur, func(a signing.AdminAccount) bool { return a.Name == o.Name }) {
			p.item("- admin account %s is revoked", o.Name)
		}
	}
}

// describeSecrets writes, in words, how each secret's delivery changes:
// the machines that gain or lose it by name, who reads it, and the members
// of the snapshot entry that are not about where it goes. A change of
// scope (tags, readers or generation) means that machines refuse the
// secret's file until it is written again (C1, "The scope check").
func describeSecrets(p *printer, c change, base *signing.Snapshot) {
	old, cur := base.Secrets, c.snapshot.Secrets
	readers := func(s signing.SnapshotSecret) string {
		if s.Readers != signing.ReadersGroup {
			return "root only"
		}
		r := fmt.Sprintf("group %s (gid %d)", s.Group, s.GID)
		if c.members != nil {
			if m := c.members(s.Group); len(m) > 0 {
				r += ": " + strings.Join(m, ", ")
			} else {
				r += ", which has no active member"
			}
		}
		return r
	}
	for _, s := range cur {
		now := machines(c.snapshot, s.Tags)
		i := slices.IndexFunc(old, func(o signing.SnapshotSecret) bool { return o.Name == s.Name })
		if i < 0 {
			p.item("+ secret %s goes to tags %s (%s), read by %s%s", s.Name, strings.Join(s.Tags, ", "), machineList(now), readers(s), delivery(s))
			p.item("  give its value once this is signed: bunkhouse secret set %s", s.Name)
			continue
		}
		o := old[i]
		was := machines(base, o.Tags)
		if !slices.Equal(o.Tags, s.Tags) {
			p.item("~ secret %s: tags %s -> %s", s.Name, strings.Join(o.Tags, ", "), strings.Join(s.Tags, ", "))
		}
		listChange(p, "secret "+s.Name+": machine", was, now, "")
		if readers(o) != readers(s) || o.Group != s.Group {
			p.item("~ secret %s: read by %s -> %s", s.Name, readers(o), readers(s))
		}
		if o.Generation != s.Generation {
			p.item("~ secret %s: generation %d -> %d: no machine delivers a value written for the old one", s.Name, o.Generation, s.Generation)
		}
		if o.EnvVar != s.EnvVar {
			p.item("~ secret %s: environment variable %s -> %s", s.Name, orNone(o.EnvVar), orNone(s.EnvVar))
		}
		if o.HomeLink != s.HomeLink {
			p.item("~ secret %s: link in each reader's home %s -> %s", s.Name, orNone(o.HomeLink), orNone(s.HomeLink))
		}
		listChange(p, "secret "+s.Name+": service", o.Services, s.Services, "")
		if o.Restart != s.Restart {
			p.item("~ secret %s: restart %s -> %s", s.Name, o.Restart, s.Restart)
		}
		if !slices.Equal(o.Tags, s.Tags) || o.Readers != s.Readers || o.Group != s.Group || o.GID != s.GID || o.Generation != s.Generation {
			p.item("  its scope changes, so machines refuse its current file: write it again once this is signed (bunkhouse secret set %s)", s.Name)
		}
	}
	for _, o := range old {
		if !slices.ContainsFunc(cur, func(s signing.SnapshotSecret) bool { return s.Name == o.Name }) {
			p.item("- secret %s is no longer delivered: machines remove it (%s)", o.Name, machineList(machines(base, o.Tags)))
		}
	}
}

// delivery writes how a secret reaches its readers beyond the file.
func delivery(s signing.SnapshotSecret) string {
	var parts []string
	if s.EnvVar != "" {
		parts = append(parts, "as $"+s.EnvVar+" in login shells")
	}
	if s.HomeLink != "" {
		parts = append(parts, "linked at ~/"+s.HomeLink)
	}
	if len(s.Services) > 0 {
		parts = append(parts, "for "+strings.Join(s.Services, ", "))
	}
	if len(parts) == 0 {
		return ""
	}
	return "; " + strings.Join(parts, ", ")
}

// machines returns the names of the hosts of s that have one of tags,
// sorted.
func machines(s *signing.Snapshot, tags []string) []string {
	var out []string
	for _, h := range s.Hosts {
		if slices.ContainsFunc(h.Tags, func(t string) bool { return slices.Contains(tags, t) }) {
			out = append(out, h.Name)
		}
	}
	slices.Sort(out)
	return out
}

func machineList(names []string) string {
	if len(names) == 0 {
		return "no machine has them yet"
	}
	return "machines " + strings.Join(names, ", ")
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// describeDotfileList writes which files of an admin account's signed list
// are added, changed or removed. Their content is in describeAdminDotfiles.
func describeDotfileList(p *printer, account string, old, cur []signing.SignedDotfile) {
	for _, d := range cur {
		i := slices.IndexFunc(old, func(o signing.SignedDotfile) bool { return o.Path == d.Path })
		switch {
		case i < 0:
			p.item("+ admin account %s: dotfile %s (mode %o)", account, d.Path, d.Mode)
		case old[i] != d:
			p.item("~ admin account %s: dotfile %s changes", account, d.Path)
		}
	}
	for _, o := range old {
		if !slices.ContainsFunc(cur, func(d signing.SignedDotfile) bool { return d.Path == o.Path }) {
			p.item("- admin account %s: dotfile %s is removed", account, o.Path)
		}
	}
}

// describeAdminDotfiles writes the content diff of every admin dotfile that
// changed (C1): for each file added, changed or removed in an admin
// account's list, a unified diff from the base's bytes to the change's, or,
// for a file that is not text, its sizes and hashes. Whoever signs is
// approving code that will run in a session that can become root.
func describeAdminDotfiles(p *printer, c change, base *signing.Snapshot) {
	p.section("Admin dotfiles that changed")
	before := p.count
	for _, a := range c.snapshot.AdminAccounts {
		var old []signing.SignedDotfile
		if i := slices.IndexFunc(base.AdminAccounts, func(o signing.AdminAccount) bool { return o.Name == a.Name }); i >= 0 {
			old = base.AdminAccounts[i].Dotfiles
		}
		user := strings.TrimSuffix(a.Name, adminSuffix)
		paths := map[string]bool{}
		for _, d := range slices.Concat(old, a.Dotfiles) {
			paths[d.Path] = true
		}
		for _, path := range slices.Sorted(maps.Keys(paths)) {
			o, wasThere := dotfileAt(old, path)
			n, isThere := dotfileAt(a.Dotfiles, path)
			if wasThere && isThere && o == n {
				continue
			}
			file := "people/admin-dotfiles/" + user + "/" + path
			var oldData, newData []byte
			oldKnown, newKnown := !wasThere, !isThere
			if wasThere {
				oldData, oldKnown = content(c.baseAdminFiles[user], path, o.Hash)
			}
			if isThere {
				newData, newKnown = content(c.adminFiles[user], path, n.Hash)
			}
			switch {
			case !wasThere:
				p.item("%s, new for %s (mode %o):", file, a.Name, n.Mode)
			case !isThere:
				p.item("%s, removed from %s:", file, a.Name)
			case o.Mode != n.Mode && o.Hash == n.Hash:
				p.item("%s, for %s: mode %o -> %o, content unchanged", file, a.Name, o.Mode, n.Mode)
				continue
			case o.Mode != n.Mode:
				p.item("%s, for %s: mode %o -> %o, and the content changes:", file, a.Name, o.Mode, n.Mode)
			default:
				p.item("%s, for %s:", file, a.Name)
			}
			switch {
			case !oldKnown || !newKnown:
				p.indent(fmt.Sprintf("content not at hand: %s -> %s\n", hashOr(o, wasThere), hashOr(n, isThere)))
			case !text(oldData) || !text(newData):
				p.indent(fmt.Sprintf("not text: %s -> %s\n", sizeHash(oldData, wasThere), sizeHash(newData, isThere)))
			default:
				from, to := file+" (accepted policy)", file+" (this change)"
				if !wasThere {
					from = "/dev/null"
				}
				if !isThere {
					to = "/dev/null"
				}
				p.indent(textdiff.Unified(from, to, oldData, newData))
			}
		}
	}
	if p.count == before {
		p.item("none")
	}
}

func dotfileAt(list []signing.SignedDotfile, path string) (signing.SignedDotfile, bool) {
	i := slices.IndexFunc(list, func(d signing.SignedDotfile) bool { return d.Path == path })
	if i < 0 {
		return signing.SignedDotfile{}, false
	}
	return list[i], true
}

// content returns the bytes of the file at path among files when they hash
// to h.
func content(files []load.FileEntry, path string, h signing.Hash) ([]byte, bool) {
	for _, f := range files {
		if f.Path == path && signing.HashOf(f.Data) == h {
			return f.Data, true
		}
	}
	return nil, false
}

// text reports whether b reads as text: UTF-8 with no NUL byte.
func text(b []byte) bool { return utf8.Valid(b) && !bytes.ContainsRune(b, 0) }

func hashOr(d signing.SignedDotfile, there bool) string {
	if !there {
		return "none"
	}
	return d.Hash.String()
}

func sizeHash(b []byte, there bool) string {
	if !there {
		return "none"
	}
	return fmt.Sprintf("%d bytes, %s", len(b), signing.HashOf(b))
}

func describeRevoked(p *printer, old, cur []string) {
	listChange(p, "revoked ticket", old, cur, "")
}

// listChange writes what a list gained and lost. why, when set, says what
// an entry gives.
func listChange(p *printer, what string, old, cur []string, why string) {
	for _, s := range cur {
		if !slices.Contains(old, s) {
			if why != "" {
				p.item("+ %s %s: %s", what, s, why)
			} else {
				p.item("+ %s %s", what, s)
			}
		}
	}
	for _, s := range old {
		if !slices.Contains(cur, s) {
			p.item("- %s %s", what, s)
		}
	}
}

func adminNamed(r *signing.AdminsRecord, name string) *signing.Admin {
	for i := range r.Admins {
		if r.Admins[i].Name == name {
			return &r.Admins[i]
		}
	}
	return nil
}

func sameKey(k *sshsig.PublicKey) func(*sshsig.PublicKey) bool {
	return func(o *sshsig.PublicKey) bool { return o.String() == k.String() }
}

// keyName names a key for a person: its fingerprint and its type, and
// whether it is a security key, which needs a touch for each use.
func keyName(k *sshsig.PublicKey) string {
	kind := "a key in a file or an agent"
	if k.SecurityKey() {
		kind = "a security key"
	}
	return fmt.Sprintf("%s (%s, %s)", k.Fingerprint(), k.Type(), kind)
}

func keyList(keys []*sshsig.PublicKey) string {
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = keyName(k)
	}
	if len(keys) == 1 {
		return "the key " + names[0]
	}
	return "the keys " + strings.Join(names, " and ")
}

func timestamp(unix int64) string {
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

// duration writes seconds as C1 writes durations, in the largest unit that
// divides them.
func duration(seconds int64) string {
	switch {
	case seconds%86400 == 0 && seconds >= 2*86400:
		return fmt.Sprintf("%dd", seconds/86400)
	case seconds%3600 == 0:
		return fmt.Sprintf("%dh", seconds/3600)
	}
	return fmt.Sprintf("%dm", seconds/60)
}

// printer writes the sections and items of a description and counts the
// items.
type printer struct {
	w     io.Writer
	count int
}

func (p *printer) line(format string, args ...any) {
	fmt.Fprintf(p.w, format+"\n", args...)
}

func (p *printer) section(format string, args ...any) {
	fmt.Fprintf(p.w, "\n"+format+":\n", args...)
}

// indent writes text as it is, each line indented under the items.
func (p *printer) indent(text string) {
	for l := range strings.Lines(text) {
		fmt.Fprint(p.w, "      "+l)
	}
}

func (p *printer) item(format string, args ...any) {
	p.count++
	fmt.Fprintf(p.w, "  "+format+"\n", args...)
}
