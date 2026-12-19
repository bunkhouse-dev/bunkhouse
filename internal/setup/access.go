package setup

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/build/history/dirhistory"
	"bunkhouse.io/internal/build/history/githistory"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	policysource "bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/signing"
)

// Access returns the bunkhouse access command.
func Access() cli.Command { return accessCommand(osDeps()) }

const accessUsage = `usage: bunkhouse access [--person NAME] [--json] [options]

Shows who has access to what under the accepted policy. For each machine
tag: its kind and machines, who may log in, who has root (sudo on a
delegated tag; on a protected tag the admin accounts, standing or through
an approval ticket and until when), the local groups each person gets,
and the secrets that reach the tag with who reads each. Machines with
several tags get what all their tags give together, and are shown again
on their own. --person shows the same for one person or service account.

Only active people and service accounts count, and only accounts that may
log in get sudo,
local groups or a secret (C3, R15). An admin account works only while its
owner is active. A ticket counts while it verifies under the last admins
record, has started and not expired by this machine's clock, is not
revoked, and names a protected tag or machine and an admin account of the
policy.

The accepted policy is read as bunkhouse status reads it: the accepted
branch, as just fetched, of the working copy given with --dir, the current
directory or the one init set up. Outside Git, the directory itself.

A service account is a normal account like a person's: it is in the lists
with "(service account)" after its name.

--json writes the report as JSON: org_id, policy (what was read), at (the
clock tickets were judged by), service_accounts (the names in the lists
that are service accounts), tags and machines. Each tag has name, kind,
admin_only, machines, login, sudo, admins, local_groups and secrets; each
machine with several tags has name and tags and the rest the same. An
admin has account, owner, active, standing and tickets (approval_id,
host, expires_at, reason); a secret has name, readers ("root" or "group"),
group and read_by. With --person: username, name, service_account,
active, admin_account, and tags and machines as above, each with login,
sudo, admin, local_groups and secrets for that account alone.

Options:
`

func accessCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "access",
		Summary: "Show who can log in where, who has root and who reads each secret.",
		Run: func(ctx context.Context, env *cli.Env, args []string) int {
			return runAccess(ctx, env, d, args)
		},
	}
}

func runAccess(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var dir, org, person string
	var asJSON bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.StringVar(&dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.StringVar(&person, "person", "", "show what this one person or service account can do")
	fs.BoolVar(&asJSON, "json", false, "write the report as JSON")
	pos, code := parseMixed(env, fs, accessUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(env, "unexpected argument %q", pos[0])
	}
	// What the backends say as they work goes to standard error, so that
	// standard output holds the report alone.
	src, from, err := openAccepted(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	r, err := gatherAccess(src, d.now())
	if err != nil {
		return fail(env, fmt.Errorf("the accepted policy (%s): %w", from, err))
	}
	r.Policy = from

	var out any = r
	if person != "" {
		pr, err := r.forPerson(person)
		if err != nil {
			return fail(env, err)
		}
		out = pr
	}
	if asJSON {
		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return fail(env, err)
		}
		fmt.Fprintf(env.Stdout, "%s\n", data)
		return cli.ExitOK
	}
	if pr, ok := out.(*accessPersonReport); ok {
		writePersonAccess(env.Stdout, pr)
	} else {
		writeAccess(env.Stdout, r)
	}
	return cli.ExitOK
}

// acceptedFiles opens the accepted policy and says what it is: in Git, the
// accepted branch as just fetched, the ref status compares the working copy
// with; outside Git, the directory itself.
func acceptedFiles(ctx context.Context, w *workspace) (policysource.Source, string, error) {
	if w.repo == nil {
		d, err := dirhistory.Open(w.dir)
		if err != nil {
			return nil, "", err
		}
		return d.Files(), w.dir, nil
	}
	ref, err := w.accepted(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("the accepted policy: %w", err)
	}
	repo, err := githistory.Open(ctx, w.dir, ref)
	if err != nil {
		return nil, "", fmt.Errorf("reading the accepted policy %s: %w", ref, err)
	}
	for st, err := range repo.States(ctx) {
		if err != nil {
			return nil, "", fmt.Errorf("reading the accepted policy %s: %w", ref, err)
		}
		return st.Files, ref, nil
	}
	return nil, "", fmt.Errorf("the accepted policy %s holds no state", ref)
}

// accessReport is what bunkhouse access shows. It is also the --json
// output, whose shape accessUsage documents.
type accessReport struct {
	OrgID string `json:"org_id"`

	// Policy is what was read: the Git ref of the accepted policy, or a
	// directory.
	Policy string `json:"policy"`

	// At is the time tickets were judged at, RFC 3339 in UTC.
	At string `json:"at"`

	// ServiceAccounts are the active service accounts, sorted: the names
	// in the lists below that are not people.
	ServiceAccounts []string `json:"service_accounts"`

	Tags []accessTag `json:"tags"`

	// Machines are the machines with more than one tag (C1, "A host with
	// several tags gets the union of what they grant").
	Machines []accessMachine `json:"machines"`

	// accounts are the people and service accounts, by username, for
	// forPerson.
	accounts map[string]load.Account
	// adminAccounts are the admin accounts of the snapshot, by owner.
	adminAccounts map[string]string
	// logins are each tag's login as its file writes it, by tag: what
	// the welcome note names for a person who may log in nowhere.
	logins map[string][]string
}

// accessTag is one machine tag and what it gives.
type accessTag struct {
	Name     string   `json:"name"`
	Machines []string `json:"machines"`
	accessGrants
}

// accessMachine is one machine with several tags, and what they give it
// together.
type accessMachine struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
	accessGrants
}

// accessGrants is what a tag, or the tags of one machine together, give.
// Every list is sorted, and holds active people only.
type accessGrants struct {
	Kind string `json:"kind"` // protected or delegated

	// AdminOnly says that the machines serve no normal account: on a
	// machine, when any of its tags is admin-only (C1).
	AdminOnly bool `json:"admin_only"`

	// Login are the people and service accounts who may log in.
	Login []string `json:"login"`

	// Sudo, on a delegated tag, are the people in sudo who may log in (C1,
	// "sudo and local_groups reach only accounts that may log in").
	Sudo []string `json:"sudo"`

	// Admins, on a protected tag, are the admin accounts with a source
	// there: standing, or a ticket that counts (C3, "Active or locked").
	Admins []accessAdmin `json:"admins"`

	// LocalGroups are the local groups, each with the people in it who
	// may log in.
	LocalGroups []accessLocalGroup `json:"local_groups"`

	// Secrets are the secrets whose machines name the tag.
	Secrets []accessSecret `json:"secrets"`

	// Folders are the shared folders the machines keep (C3, "Shared
	// folders"), sorted by path.
	Folders []accessFolder `json:"shared_folders"`
}

// accessFolder is a shared folder, and who works in it.
type accessFolder struct {
	Path       string `json:"path"`
	Group      string `json:"group"`
	NeedsMount string `json:"needs_mount,omitempty"`

	// Write are the group's members who may log in. ReadOnlyFor is the
	// group that may read it, and Read those of its members who may log
	// in and are not in Write.
	Write       []string `json:"write"`
	ReadOnlyFor string   `json:"read_only_for,omitempty"`
	Read        []string `json:"read"`

	// NotKept says why the machines keep no folder there: two of their
	// tags name the path differently, or one inside another (C3).
	NotKept string `json:"not_kept,omitempty"`
}

// accessAdmin is an admin account with a source on a protected tag.
type accessAdmin struct {
	Account string `json:"account"`
	Owner   string `json:"owner"`

	// Active says that the owner is an active person. C1, "Ownership":
	// "An owned account is disabled whenever its owner is not an active
	// person."
	Active bool `json:"active"`

	// Standing says that standing_admins names the owner.
	Standing bool `json:"standing"`

	// Tickets are the tickets that count for the account here.
	Tickets []accessTicket `json:"tickets"`
}

// accessTicket is an approval ticket that counts.
type accessTicket struct {
	ID string `json:"approval_id"`

	// Host names the machine of a ticket for one machine; "" for a ticket
	// for a tag.
	Host string `json:"host,omitempty"`

	ExpiresAt string `json:"expires_at"`
	Reason    string `json:"reason"`
}

// accessLocalGroup is one local group and who gets it.
type accessLocalGroup struct {
	Group   string   `json:"group"`
	Members []string `json:"members"`
}

// accessSecret is a secret that reaches the machines, and who reads it.
type accessSecret struct {
	Name string `json:"name"`

	// Readers is root or group, as the snapshot has it.
	Readers string `json:"readers"`
	Group   string `json:"group,omitempty"`

	// ReadBy are the people who read it beside root: the reader group's
	// members who may log in (C3, "Delivery to a reader group"). None on
	// an admin-only machine, where every secret is in effect root-only.
	ReadBy []string `json:"read_by"`
}

// gatherAccess works out the report from the files of the accepted policy
// in src, with now the clock tickets are judged by. The signed part is
// derived from the files, as check 9 holds the accepted snapshot to; the
// accounts, groups and tags are what the outer payload carries, so removed
// people and service accounts are left out of every list (derive.Outer).
func gatherAccess(src policysource.Source, now time.Time) (*accessReport, error) {
	p, findings := load.Load(src)
	if load.Blocked(findings) {
		return nil, errors.New("it does not pass bunkhouse check, which lists why")
	}
	s, err := derive.Snapshot(p, signing.Hash{}, nil)
	if err != nil {
		return nil, err
	}
	o, err := derive.Outer(p, s)
	if err != nil {
		return nil, err
	}
	x := &accessIndex{
		s:      s,
		people: map[string]load.Person{},
		tags:   map[string]signing.SnapshotTag{},
		outer:  map[string]outer.Tag{},
		groups: map[string][]string{},
	}
	for _, person := range p.People {
		x.people[person.Username] = person
	}
	for _, t := range s.Tags {
		x.tags[t.Name] = t
	}
	for _, t := range o.Tags {
		x.outer[t.Name] = t
	}
	for _, g := range o.Groups {
		x.groups[g.Name] = g.Members
	}
	x.tickets = liveTicketsAt(p, src, s, now)

	r := &accessReport{
		OrgID:           s.OrgID,
		At:              now.UTC().Format(time.RFC3339),
		ServiceAccounts: []string{},
		Tags:            []accessTag{},
		Machines:        []accessMachine{},
		accounts:        map[string]load.Account{},
		adminAccounts:   map[string]string{},
		logins:          map[string][]string{},
	}
	for _, t := range p.Tags {
		for _, ref := range t.Login {
			r.logins[t.Name] = append(r.logins[t.Name], ref.String())
		}
	}
	for _, a := range p.Accounts() {
		r.accounts[a.Username] = a
		if a.Service && a.Active() {
			r.ServiceAccounts = append(r.ServiceAccounts, a.Username)
		}
	}
	slices.Sort(r.ServiceAccounts)
	for _, a := range s.AdminAccounts {
		r.adminAccounts[strings.TrimSuffix(a.Name, "-admin")] = a.Name
	}
	for _, t := range s.Tags {
		var hosts []signing.SnapshotHost
		for _, h := range s.Hosts {
			if slices.Contains(h.Tags, t.Name) {
				hosts = append(hosts, h)
			}
		}
		at := accessTag{Name: t.Name, Machines: []string{}, accessGrants: x.grants([]string{t.Name}, hosts)}
		for _, h := range hosts {
			at.Machines = append(at.Machines, h.Name)
		}
		r.Tags = append(r.Tags, at)
	}
	for _, h := range s.Hosts {
		if len(h.Tags) > 1 {
			r.Machines = append(r.Machines, accessMachine{Name: h.Name, Tags: h.Tags, accessGrants: x.grants(h.Tags, []signing.SnapshotHost{h})})
		}
	}
	return r, nil
}

// accessIndex is the accepted policy, looked up by name.
type accessIndex struct {
	s       *signing.Snapshot
	people  map[string]load.Person
	tags    map[string]signing.SnapshotTag
	outer   map[string]outer.Tag
	groups  map[string][]string // flattened, active people only
	tickets []*signing.Ticket
}

// grants works out what tags give the machines hosts together, as C3 (R15)
// resolves a host: what the tags grant adds up, the machines are admin-only
// if any tag is, and a normal account gets sudo, local groups and secrets
// only if it is in login of one of the tags. For a tag on its own, tags is
// that tag and hosts are its machines, whose host tickets count on them.
func (x *accessIndex) grants(tags []string, hosts []signing.SnapshotHost) accessGrants {
	g := accessGrants{
		Login:       []string{},
		Sudo:        []string{},
		Admins:      []accessAdmin{},
		LocalGroups: []accessLocalGroup{},
		Secrets:     []accessSecret{},
		Folders:     []accessFolder{},
	}
	var sudo []string
	local := map[string][]string{}
	for _, name := range tags {
		t := x.tags[name]
		g.Kind = string(t.Kind)
		g.AdminOnly = g.AdminOnly || t.AdminOnly
		o := x.outer[name]
		g.Login = append(g.Login, o.Login...)
		if o.Delegated != nil {
			sudo = append(sudo, o.Delegated.Sudo...)
		}
		for _, lg := range o.LocalGroups {
			local[lg.Group] = append(local[lg.Group], lg.Members...)
		}
	}
	if g.AdminOnly {
		g.Login, sudo, local = []string{}, nil, nil
	}
	g.Login = sortedSet(g.Login)
	mayLogIn := func(list []string) []string {
		out := []string{}
		for _, u := range sortedSet(list) {
			if slices.Contains(g.Login, u) {
				out = append(out, u)
			}
		}
		return out
	}
	g.Sudo = mayLogIn(sudo)
	for _, name := range sortedKeys(local) {
		g.LocalGroups = append(g.LocalGroups, accessLocalGroup{Group: name, Members: mayLogIn(local[name])})
	}

	if g.Kind == string(signing.Protected) {
		for _, a := range x.s.AdminAccounts {
			owner := strings.TrimSuffix(a.Name, "-admin")
			ad := accessAdmin{Account: a.Name, Owner: owner, Active: x.people[owner].Active(), Tickets: []accessTicket{}}
			for _, name := range tags {
				ad.Standing = ad.Standing || slices.Contains(x.tags[name].StandingAdmins, a.Name)
			}
			for _, t := range x.tickets {
				if t.Account != a.Name {
					continue
				}
				tt := accessTicket{ID: t.ApprovalID, ExpiresAt: utc(t.ExpiresAt), Reason: t.Reason}
				if t.Target.HostKey != nil {
					i := slices.IndexFunc(hosts, func(h signing.SnapshotHost) bool { return h.HostKey.Equal(t.Target.HostKey) })
					if i < 0 {
						continue
					}
					tt.Host = hosts[i].Name
				} else if !slices.Contains(tags, t.Target.Tag) {
					continue
				}
				ad.Tickets = append(ad.Tickets, tt)
			}
			if ad.Standing || len(ad.Tickets) > 0 {
				g.Admins = append(g.Admins, ad)
			}
		}
	}

	for _, sec := range x.s.Secrets {
		if !slices.ContainsFunc(sec.Tags, func(t string) bool { return slices.Contains(tags, t) }) {
			continue
		}
		as := accessSecret{Name: sec.Name, Readers: string(sec.Readers), Group: sec.Group, ReadBy: []string{}}
		if sec.Readers == signing.ReadersGroup {
			as.ReadBy = mayLogIn(x.groups[sec.Group])
		}
		g.Secrets = append(g.Secrets, as)
	}
	if !g.AdminOnly {
		g.Folders = x.folders(tags, mayLogIn)
	}
	return g
}

// folders works out the shared folders of tags together, as C3 says a host
// keeps them: from the snapshot on a protected tag and the outer payload on
// a delegated one, with none kept where two tags name one path differently
// or one path is inside another.
func (x *accessIndex) folders(tags []string, mayLogIn func([]string) []string) []accessFolder {
	byPath := map[string][]signing.SharedFolder{}
	for _, name := range tags {
		list := x.tags[name].SharedFolders
		if o := x.outer[name]; o.Delegated != nil {
			list = o.Delegated.SharedFolders
		}
		for _, sf := range list {
			sf.GID, sf.ReadOnlyGID = 0, 0 // the outer payload's carry none
			byPath[sf.Path] = append(byPath[sf.Path], sf)
		}
	}
	paths := sortedKeys(byPath)
	out := []accessFolder{}
	for _, path := range paths {
		sf := byPath[path][0]
		f := accessFolder{Path: path, Group: sf.Group, NeedsMount: sf.NeedsMount, ReadOnlyFor: sf.ReadOnlyFor,
			Write: mayLogIn(x.groups[sf.Group]), Read: []string{}}
		for _, u := range mayLogIn(x.groups[sf.ReadOnlyFor]) {
			if !slices.Contains(f.Write, u) {
				f.Read = append(f.Read, u)
			}
		}
		if slices.ContainsFunc(byPath[path], func(o signing.SharedFolder) bool { return o != sf }) {
			f.NotKept = "two tags name it differently"
		} else if i := slices.IndexFunc(paths, func(o string) bool {
			return strings.HasPrefix(path, o+"/") || strings.HasPrefix(o, path+"/")
		}); i >= 0 {
			f.NotKept = "it and " + paths[i] + " are one inside the other"
		}
		out = append(out, f)
	}
	return out
}

// liveTicketsAt returns the tickets of p that count at now: those a host
// honours by rules 1 to 4, 6 and 7 of "Approval ticket" in C2. The ticket
// verifies under the last record of admins.chain.json (rules 1 and 2), has
// started and not expired (3), is not revoked in approvals/revoked (4),
// names a protected tag or a machine of one (6), and names an admin account
// of s with its UID (7). Rule 5 and the hold of rule 8 are each machine's.
// When the chain cannot be read, no ticket counts.
func liveTicketsAt(p *load.Policy, src policysource.Source, s *signing.Snapshot, now time.Time) []*signing.Ticket {
	data, err := src.ReadFile(signed.ChainFile, signed.MaxChainFile)
	if err != nil {
		return nil
	}
	chain, err := signed.ReadChain(data)
	if err != nil || len(chain) == 0 {
		return nil
	}
	head, err := signing.ParseSignedRecord(chain[len(chain)-1])
	if err != nil {
		return nil
	}
	var out []*signing.Ticket
	for _, tf := range p.Tickets {
		t := tf.Ticket
		if t == nil || signing.VerifyTicket(t, tf.Envelope, head, s.OrgID) != nil {
			continue
		}
		if now.Unix() < t.IssuedAt || now.Unix() >= t.ExpiresAt {
			continue
		}
		if slices.Contains(s.RevokedApprovals, t.ApprovalID) {
			continue
		}
		if !slices.ContainsFunc(s.AdminAccounts, func(a signing.AdminAccount) bool { return a.Name == t.Account && a.UID == t.UID }) {
			continue
		}
		protected := false
		if t.Target.HostKey != nil {
			for _, h := range s.Hosts {
				if h.HostKey.Equal(t.Target.HostKey) {
					protected = slices.ContainsFunc(h.Tags, func(name string) bool {
						return slices.ContainsFunc(s.Tags, func(st signing.SnapshotTag) bool { return st.Name == name && st.Kind == signing.Protected })
					})
				}
			}
		} else {
			protected = slices.ContainsFunc(s.Tags, func(st signing.SnapshotTag) bool { return st.Name == t.Target.Tag && st.Kind == signing.Protected })
		}
		if protected {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b *signing.Ticket) int { return strings.Compare(a.ApprovalID, b.ApprovalID) })
	return out
}

// accessPersonReport is what bunkhouse access --person shows, and its
// --json output.
type accessPersonReport struct {
	OrgID  string `json:"org_id"`
	Policy string `json:"policy"`
	At     string `json:"at"`

	Username string `json:"username"`
	Name     string `json:"name"`

	// ServiceAccount says that the account is a service account of
	// people/service-accounts.yaml, not a person.
	ServiceAccount bool `json:"service_account"`

	Active bool `json:"active"`

	// AdminAccount is the person's admin account, or "" for none.
	// A service account never has one.
	AdminAccount string `json:"admin_account"`

	// Tags and Machines are those of the report where the person has
	// something: a login, or an admin account with a source.
	Tags     []accessPersonTag     `json:"tags"`
	Machines []accessPersonMachine `json:"machines"`
}

type accessPersonTag struct {
	Name     string   `json:"name"`
	Machines []string `json:"machines"`
	accessPersonGrants
}

type accessPersonMachine struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
	accessPersonGrants
}

// accessPersonGrants is what a tag, or a machine's tags together, give one
// person.
type accessPersonGrants struct {
	Kind      string `json:"kind"`
	AdminOnly bool   `json:"admin_only"`
	Login     bool   `json:"login"`
	Sudo      bool   `json:"sudo"`

	// Admin is the person's admin account there, or null when it has no
	// source there.
	Admin *accessAdmin `json:"admin"`

	LocalGroups []string `json:"local_groups"`
	Secrets     []string `json:"secrets"`

	// Folders are the shared folders the person writes in, and then
	// those they only read, each with " (read-only)" after it.
	Folders []string `json:"shared_folders"`
}

// forPerson is the report for one person or service account.
func (r *accessReport) forPerson(username string) (*accessPersonReport, error) {
	account, ok := r.accounts[username]
	if !ok {
		return nil, fmt.Errorf("%s is not a person of people/people.yaml or a service account of people/service-accounts.yaml in the accepted policy", username)
	}
	pr := &accessPersonReport{
		OrgID: r.OrgID, Policy: r.Policy, At: r.At,
		Username: username, Name: account.Name, ServiceAccount: account.Service, Active: account.Active(),
		AdminAccount: r.adminAccounts[username],
		Tags:         []accessPersonTag{},
		Machines:     []accessPersonMachine{},
	}
	for _, t := range r.Tags {
		if g, ok := t.forPerson(username); ok {
			pr.Tags = append(pr.Tags, accessPersonTag{Name: t.Name, Machines: t.Machines, accessPersonGrants: g})
		}
	}
	for _, m := range r.Machines {
		if g, ok := m.forPerson(username); ok {
			pr.Machines = append(pr.Machines, accessPersonMachine{Name: m.Name, Tags: m.Tags, accessPersonGrants: g})
		}
	}
	return pr, nil
}

// forPerson is what g gives one person, and whether that is anything.
func (g accessGrants) forPerson(username string) (accessPersonGrants, bool) {
	pg := accessPersonGrants{
		Kind:        g.Kind,
		AdminOnly:   g.AdminOnly,
		Login:       slices.Contains(g.Login, username),
		Sudo:        slices.Contains(g.Sudo, username),
		LocalGroups: []string{},
		Secrets:     []string{},
		Folders:     []string{},
	}
	for _, a := range g.Admins {
		if a.Owner == username {
			pg.Admin = &a
		}
	}
	for _, lg := range g.LocalGroups {
		if slices.Contains(lg.Members, username) {
			pg.LocalGroups = append(pg.LocalGroups, lg.Group)
		}
	}
	for _, s := range g.Secrets {
		if slices.Contains(s.ReadBy, username) {
			pg.Secrets = append(pg.Secrets, s.Name)
		}
	}
	var reads []string
	for _, f := range g.Folders {
		switch {
		case f.NotKept != "":
		case slices.Contains(f.Write, username):
			pg.Folders = append(pg.Folders, f.Path)
		case slices.Contains(f.Read, username):
			reads = append(reads, f.Path+" (read-only)")
		}
	}
	pg.Folders = append(pg.Folders, reads...)
	return pg, pg.Login || pg.Admin != nil
}

// sortedSet returns list sorted, without repeats, and never nil.
func sortedSet(list []string) []string {
	out := slices.Clone(list)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// sortedKeys returns the keys of m, sorted.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
