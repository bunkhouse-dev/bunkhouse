package setup

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// accessWidth is the widest line bunkhouse access writes, so that the
// report reads on a narrow terminal.
const accessWidth = 72

// accessText builds the plain text of bunkhouse access: headings, and
// under them fields of a label and its entries.
type accessText struct{ b strings.Builder }

// para writes text as a paragraph, wrapped.
func (t *accessText) para(text string) { t.wrap(text, "", "") }

// blank writes an empty line.
func (t *accessText) blank() { t.b.WriteString("\n") }

// field writes a label and its entries, indented under a heading: the
// first entry beside the label, each further one on a line of its own under
// it, and an entry too long for one line wrapped onto the next, indented two
// more.
func (t *accessText) field(label string, entries ...string) { t.fieldAt("  ", label, entries...) }

// top writes a label and its entries as field does, at the left margin: the
// lines at the head of the report, as bunkhouse status writes them.
func (t *accessText) top(label string, entries ...string) { t.fieldAt("", label, entries...) }

func (t *accessText) fieldAt(indent, label string, entries ...string) {
	const labelWidth = 14
	pad := indent + strings.Repeat(" ", labelWidth)
	for i, e := range entries {
		first := pad
		if i == 0 {
			first = fmt.Sprintf("%s%-*s", indent, labelWidth, label)
		}
		t.wrap(e, first, pad+"  ")
	}
}

// head writes the lines at the head of the report: the organisation, what
// was read as the accepted policy, and the clock tickets were judged by.
func (t *accessText) head(org, policy, at string) {
	t.top("Organisation", org)
	t.top("Accepted", policy)
	t.top("Tickets", "as of "+at)
}

// wrap writes text after first, going on after rest on further lines, with
// no line wider than accessWidth unless one word is. A newline in text
// starts a further line.
func (t *accessText) wrap(text, first, rest string) {
	line := first
	for i, part := range strings.Split(text, "\n") {
		if i > 0 {
			t.b.WriteString(strings.TrimRight(line, " ") + "\n")
			line = rest
		}
		empty := true
		for _, word := range strings.Fields(part) {
			if !empty && len(line)+1+len(word) > accessWidth {
				t.b.WriteString(strings.TrimRight(line, " ") + "\n")
				line, empty = rest, true
			}
			if !empty {
				line += " "
			}
			line += word
			empty = false
		}
	}
	t.b.WriteString(strings.TrimRight(line, " ") + "\n")
}

// nameList writes a list of names, or none.
func nameList(list []string, none string) string {
	if len(list) == 0 {
		return none
	}
	return strings.Join(list, ", ")
}

// heading is the first line of a tag's or a machine's part.
func (g accessGrants) heading(title string) string {
	h := title + ", " + g.Kind
	if g.AdminOnly {
		h += ", admin-only"
	}
	return h
}

// writeAccess writes the report as plain text: a part for each tag, then
// one for each machine with several tags.
func writeAccess(out io.Writer, r *accessReport) {
	var t accessText
	t.head(r.OrgID, r.Policy, r.At)
	if len(r.Tags) == 0 {
		t.blank()
		t.para("There are no machine tags yet: bunkhouse tag add NAME --delegated or --protected makes one.")
	}
	for _, tag := range r.Tags {
		t.blank()
		t.para(tag.heading("tag:" + tag.Name))
		t.field("Machines", nameList(tag.Machines, "none enrolled"))
		t.grants(markServices(tag.accessGrants, r.ServiceAccounts))
	}
	if len(r.Machines) > 0 {
		t.blank()
		t.para("A machine with several tags gets what they give together, and is admin-only if one of them is:")
	}
	for _, m := range r.Machines {
		t.blank()
		t.para(m.heading(m.Name + " (" + nameList(prefixed("tag:", m.Tags), "") + ")"))
		t.grants(markServices(m.accessGrants, r.ServiceAccounts))
	}
	io.WriteString(out, t.b.String())
}

// serviceMark follows the name of a service account in the lists of the
// text report, so that nobody takes it for a person.
const serviceMark = " (service account)"

// markServices returns g with serviceMark after each name of services in
// its lists of accounts. g itself is left as it was.
func markServices(g accessGrants, services []string) accessGrants {
	mark := func(list []string) []string {
		out := make([]string, len(list))
		for i, u := range list {
			out[i] = u
			if slices.Contains(services, u) {
				out[i] += serviceMark
			}
		}
		return out
	}
	g.Login, g.Sudo = mark(g.Login), mark(g.Sudo)
	g.LocalGroups = slices.Clone(g.LocalGroups)
	for i := range g.LocalGroups {
		g.LocalGroups[i].Members = mark(g.LocalGroups[i].Members)
	}
	g.Secrets = slices.Clone(g.Secrets)
	for i := range g.Secrets {
		g.Secrets[i].ReadBy = mark(g.Secrets[i].ReadBy)
	}
	g.Folders = slices.Clone(g.Folders)
	for i := range g.Folders {
		g.Folders[i].Write, g.Folders[i].Read = mark(g.Folders[i].Write), mark(g.Folders[i].Read)
	}
	return g
}

// grants writes what a tag, or a machine's tags, give: a field for each
// part of accessGrants, in its order.
func (t *accessText) grants(g accessGrants) {
	if g.AdminOnly {
		t.field("Log in", "nobody: no normal account on admin-only machines")
	} else {
		t.field("Log in", nameList(g.Login, "nobody"))
	}
	if g.Kind == "delegated" {
		t.field("sudo", nameList(g.Sudo, "nobody"))
	} else {
		var admins []string
		for _, a := range g.Admins {
			admins = append(admins, adminText(a)...)
		}
		if len(admins) == 0 {
			admins = []string{"none"}
		}
		t.field("Admins", admins...)
	}
	if !g.AdminOnly {
		var groups []string
		for _, lg := range g.LocalGroups {
			groups = append(groups, lg.Group+": "+nameList(lg.Members, "nobody who may log in"))
		}
		if len(groups) == 0 {
			groups = []string{"none"}
		}
		t.field("Local groups", groups...)
	}
	var secrets []string
	for _, s := range g.Secrets {
		secrets = append(secrets, secretText(s))
	}
	if len(secrets) == 0 {
		secrets = []string{"none"}
	}
	t.field("Secrets", secrets...)
	if !g.AdminOnly {
		var folders []string
		for _, f := range g.Folders {
			folders = append(folders, folderText(f))
		}
		if len(folders) == 0 {
			folders = []string{"none"}
		}
		t.field("Shared", folders...)
	}
}

// folderText says who works in a shared folder, and what it waits for.
func folderText(f accessFolder) string {
	text := f.Path + ", group " + f.Group + ": " + nameList(f.Write, "nobody who may log in")
	if f.ReadOnlyFor != "" {
		text += "; read-only " + f.ReadOnlyFor + ": " + nameList(f.Read, "nobody else")
	}
	if f.NeedsMount != "" {
		text += "; once " + f.NeedsMount + " is mounted"
	}
	if f.NotKept != "" {
		text += "\nnot kept: " + f.NotKept
	}
	return text
}

// adminText says how an admin account has root: standing, and each ticket.
func adminText(a accessAdmin) []string {
	locked := ""
	if !a.Active {
		locked = fmt.Sprintf(", locked: %s is not active", a.Owner)
	}
	var out []string
	if a.Standing {
		out = append(out, a.Account+", standing"+locked)
	}
	for _, tk := range a.Tickets {
		out = append(out, a.Account+", "+ticketText(tk)+locked)
	}
	return out
}

// ticketText describes a ticket that counts: until when, and on a line of
// its own its approval id, which bunkhouse approve --revoke takes, and its
// reason.
func ticketText(tk accessTicket) string {
	on := ""
	if tk.Host != "" {
		on = " on " + tk.Host
	}
	return fmt.Sprintf("ticket%s until %s\n%s: %q", on, tk.ExpiresAt, tk.ID, tk.Reason)
}

// secretText says who reads a secret.
func secretText(s accessSecret) string {
	if s.Readers != "group" {
		return s.Name + ", root only"
	}
	return s.Name + ", group " + s.Group + ": " + nameList(s.ReadBy, "nobody here but root")
}

// writePersonAccess writes one person's report as plain text.
func writePersonAccess(out io.Writer, r *accessPersonReport) {
	var t accessText
	t.head(r.OrgID, r.Policy, r.At)
	status := "active"
	switch {
	case !r.Active && r.ServiceAccount:
		status = "removed: it is locked on every machine"
	case !r.Active:
		status = "not active: no login of theirs works, and their admin account is locked"
	}
	if r.ServiceAccount {
		t.top("Account", fmt.Sprintf("%s (%s), a service account, %s", r.Username, r.Name, status))
	} else {
		t.top("Person", fmt.Sprintf("%s (%s), %s", r.Username, r.Name, status))
		account := r.AdminAccount
		if account == "" {
			account = "none"
		}
		t.top("Admin account", account)
	}
	if len(r.Tags) == 0 && len(r.Machines) == 0 {
		t.blank()
		if r.ServiceAccount {
			t.para(fmt.Sprintf("%s may log in on no machine.", r.Username))
		} else {
			t.para(fmt.Sprintf("%s may log in on no machine and has no admin account that works on one.", r.Username))
		}
	}
	for _, tag := range r.Tags {
		t.blank()
		t.para(tag.heading("tag:" + tag.Name))
		t.field("Machines", nameList(tag.Machines, "none enrolled"))
		t.personGrants(tag.accessPersonGrants)
	}
	if len(r.Machines) > 0 {
		t.blank()
		t.para("A machine with several tags gets what they give together, and is admin-only if one of them is:")
	}
	for _, m := range r.Machines {
		t.blank()
		t.para(m.heading(m.Name + " (" + nameList(prefixed("tag:", m.Tags), "") + ")"))
		t.personGrants(m.accessPersonGrants)
	}
	io.WriteString(out, t.b.String())
}

// heading is the first line of a tag's or a machine's part.
func (g accessPersonGrants) heading(title string) string {
	return accessGrants{Kind: g.Kind, AdminOnly: g.AdminOnly}.heading(title)
}

// personGrants writes the fields of what a tag, or a machine's tags, give
// one person.
func (t *accessText) personGrants(g accessPersonGrants) {
	t.field("Log in", yesNo(g.Login))
	var root []string
	if g.Sudo {
		root = append(root, "sudo")
	}
	if g.Admin != nil {
		root = append(root, adminText(*g.Admin)...)
	}
	if len(root) == 0 {
		root = []string{"no"}
	}
	t.field("Root", root...)
	if g.Login {
		t.field("Local groups", nameList(g.LocalGroups, "none"))
		t.field("Secrets", nameList(g.Secrets, "none"))
		t.field("Shared", nameList(g.Folders, "none"))
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// prefixed returns each name of list with prefix before it.
func prefixed(prefix string, list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = prefix + s
	}
	return out
}
