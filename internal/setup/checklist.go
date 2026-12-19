package setup

import (
	"crypto/ed25519"
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/build/history/githistory"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/load"
	policysource "bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/secrets"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
)

const secretChecklistUsage = `usage: bunkhouse secret rotation-checklist USER [options]

Lists the secrets USER could read, and how: as a member of a reader group
with a laptop key, through a laptop key still among a file's recipients,
as root through their admin account on the machines that get it, by a
standing admin entry or an approval ticket for a tag or one machine, or
with sudo on a delegated machine. Root through any tag of a machine counts,
not only the secret's own tags. Each comes with the command that rotates
it. Run it when someone leaves, and rotate what it lists.

It works before and after the person is removed. It reads the working
copy, then the accepted policy's history back to the last version in which
USER was an active person, so the groups, tickets and entries they had
then still count once a removal or a directory sync has taken them out. A
reason found only in that history names the commit it was found in. Groups
they left while they were still active are not counted.

The list is a starting point: change each value where it came from too,
because a copy taken before stays valid until then.

Options:
`

func (r *secretRun) checklist(args []string) int {
	pos, code := r.parse(secretChecklistUsage, args, false, false)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(r.env, "give the person's username, once")
	}
	user := pos[0]
	if err := r.open(); err != nil {
		return r.fail(err)
	}
	v, err := r.verify("")
	if err != nil {
		return r.fail(err)
	}
	st := v.st
	if !slices.ContainsFunc(st.Policy.People, func(x load.Person) bool { return x.Username == user }) {
		return r.fail(fmt.Errorf("%s is not a person in people/people.yaml", user))
	}
	states, complete, err := r.checklistStates(v, user)
	if err != nil {
		return r.fail(err)
	}
	found := 0
	for _, sec := range st.Snapshot.Secrets {
		var recipients []string
		if data, err := r.readSecretFile(sec.Name); err == nil && data != nil {
			if f, err := sopsfile.Parse(data); err == nil {
				recipients = f.Recipients()
			}
		}
		var how []string
		seen := map[string]bool{}
		for _, s := range states {
			for _, why := range readReasons(s.policy, st.Snapshot, user, sec, recipients) {
				if seen[why] {
					continue
				}
				seen[why] = true
				if s.commit != "" {
					why += fmt.Sprintf(", in the accepted policy at commit %.12s", s.commit)
				}
				how = append(how, why)
			}
		}
		if len(how) == 0 {
			continue
		}
		found++
		r.say(sec.Name+":", []string{"How: " + strings.Join(how, "; "), "Rotate: bunkhouse secret rotate " + sec.Name})
	}
	if !complete {
		r.ui.Say("The accepted policy's history was not read back to a version in which %s was active, so groups, tickets and entries taken out before now are not counted.", user)
	}
	if found == 0 {
		r.ui.Say("%s could read none of the secrets the signed policy lists.", user)
		return cli.ExitOK
	}
	r.ui.Say("Change each value where it came from too: a copy taken before stays valid until then.")
	return cli.ExitOK
}

// checklistState is one state of the policy the checklist reads: the
// working copy, whose commit is "", or a commit of the accepted policy.
type checklistState struct {
	commit string
	policy *load.Policy
}

// checklistStates returns the states of the policy that say what user
// could read, newest first: the working copy, then the accepted policy at
// each commit of its first-parent history, through the newest one in which
// user is an active person. complete is false when that one was not
// reached: the policy is not in Git, or its history stops short of it.
func (r *secretRun) checklistStates(v *verified, user string) (states []checklistState, complete bool, err error) {
	states = []checklistState{{policy: v.st.Policy}}
	if v.ref == "" {
		return states, active(v.st.Policy, user), nil
	}
	repo, err := githistory.Open(r.ctx, r.w.dir, v.ref)
	if err != nil {
		return nil, false, fmt.Errorf("reading the accepted policy's history: %w", err)
	}
	for s, err := range repo.States(r.ctx) {
		if err != nil {
			return nil, false, fmt.Errorf("reading the accepted policy's history: %w", err)
		}
		p, _ := load.Load(whoSource{s.Files})
		states = append(states, checklistState{commit: s.ID, policy: p})
		if active(p, user) {
			return states, true, nil
		}
	}
	return states, false, nil
}

// active reports whether user is an active person in p.
func active(p *load.Policy, user string) bool {
	return slices.ContainsFunc(p.People, func(x load.Person) bool { return x.Username == user && x.Active() })
}

// whoSource is a state of the policy with only the files that say who
// could read a secret: the people and their laptop keys, the groups, the
// tags and machines, and the approvals. Leaving out the secret files and
// the dotfiles keeps each commit of the history cheap to read.
type whoSource struct{ policysource.Source }

// whoFiles are the entries kept, by directory.
var whoFiles = map[string][]string{
	".":      {"groups.yaml", "people", "machines", "approvals"},
	"people": {"people.yaml", "service-accounts.yaml", "idp-groups.yaml", "keys", "admin-keys"},
}

func (s whoSource) ReadDir(dir string) ([]policysource.Entry, error) {
	list, err := s.Source.ReadDir(dir)
	keep, narrowed := whoFiles[dir]
	if err != nil || !narrowed {
		return list, err
	}
	return slices.DeleteFunc(list, func(e policysource.Entry) bool { return !slices.Contains(keep, e.Name) }), nil
}

// readReasons says how user could read the secret sec in the state p of
// the policy: through its reader group, whatever user's status; through a
// laptop key of theirs among recipients, the recipients of its file; or as
// root on its machines, by a standing admin entry in p or in the signed
// snapshot s, an approval ticket for a tag or for one of its machines, or
// sudo on a delegated tag. Root through any tag of a machine reads what
// the machine gets, so a grant on another tag of one of its machines
// counts too. Machines are found in p and in s.
func readReasons(p *load.Policy, s *signing.Snapshot, user string, sec signing.SnapshotSecret, recipients []string) []string {
	var how []string
	add := func(format string, a ...any) {
		if why := fmt.Sprintf(format, a...); !slices.Contains(how, why) {
			how = append(how, why)
		}
	}
	if sec.Readers == signing.ReadersGroup && secrets.MemberOf(p, sec.Group, user) {
		add("member of %s", sec.Group)
	}
	for _, f := range p.Recipients {
		if f.Username == user && slices.ContainsFunc(f.Recipients, func(x load.Value[string]) bool { return slices.Contains(recipients, x.V) }) {
			add("their laptop key is among its file's recipients")
		}
	}

	// where names the machines that get sec on which root through tag
	// is root: "tag:NAME" for one of sec's tags, else the machines that
	// carry both tag and one of sec's tags; "" when there are none.
	shared := sharedMachines(p, s, sec.Tags)
	where := func(tag string) string {
		if slices.Contains(sec.Tags, tag) {
			return "tag:" + tag
		}
		if ms := shared[tag]; len(ms) > 0 {
			return strings.Join(ms, ", ") + " through tag:" + tag
		}
		return ""
	}
	admin := user + "-admin"
	isUser := func(ref load.Ref) bool { return ref.Prefix == "user" && ref.Name == user }
	for _, t := range p.Tags {
		at := where(t.Name)
		if at == "" {
			continue
		}
		if slices.ContainsFunc(t.StandingAdmins, isUser) {
			add("root on %s (standing admin as %s)", at, admin)
		}
		if t.Kind == string(signing.Delegated) && slices.ContainsFunc(t.Sudo, func(ref load.Ref) bool {
			return isUser(ref) || ref.Prefix == "group" && secrets.MemberOf(p, ref.Name, user)
		}) {
			add("root on %s (sudo on a delegated machine)", at)
		}
	}
	for _, t := range s.Tags {
		if at := where(t.Name); at != "" && slices.Contains(t.StandingAdmins, admin) {
			add("root on %s (standing admin as %s)", at, admin)
		}
	}
	for _, tk := range p.Tickets {
		t := tk.Ticket
		if t == nil || t.Account != admin {
			continue
		}
		if t.Target.Tag != "" {
			if at := where(t.Target.Tag); at != "" {
				add("root on %s (approval ticket %s for %s)", at, tk.ID, admin)
			}
			continue
		}
		if name, tags := hostOfTicket(p, s, t.Target.HostKey); name != "" && slices.ContainsFunc(tags, func(tag string) bool { return slices.Contains(sec.Tags, tag) }) {
			add("root on %s (approval ticket %s for %s)", name, tk.ID, admin)
		}
	}
	return how
}

// sharedMachines returns, for each tag not in tags, the names of the
// machines that carry it and one of tags: from machines/enrolled.yaml in
// p, then the signed snapshot s for machines p does not list.
func sharedMachines(p *load.Policy, s *signing.Snapshot, tags []string) map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	note := func(name string, hostTags []string) {
		if seen[name] {
			return
		}
		seen[name] = true
		if !slices.ContainsFunc(hostTags, func(t string) bool { return slices.Contains(tags, t) }) {
			return
		}
		for _, t := range hostTags {
			if !slices.Contains(tags, t) {
				out[t] = append(out[t], name)
			}
		}
	}
	for _, h := range p.Hosts {
		var hostTags []string
		for _, ref := range h.Tags {
			hostTags = append(hostTags, ref.Name)
		}
		note(h.Name, hostTags)
	}
	for _, h := range s.Hosts {
		note(h.Name, h.Tags)
	}
	return out
}

// hostOfTicket names the machine whose host key is key, and its tags: from
// machines/enrolled.yaml in p, else from the signed snapshot s.
func hostOfTicket(p *load.Policy, s *signing.Snapshot, key ed25519.PublicKey) (string, []string) {
	if key == nil {
		return "", nil
	}
	want := "ed25519:" + signing.EncodeBase64(key)
	for _, h := range p.Hosts {
		if h.HostKey.V == want {
			var tags []string
			for _, ref := range h.Tags {
				tags = append(tags, ref.Name)
			}
			return h.Name, tags
		}
	}
	for _, h := range s.Hosts {
		if h.HostKey.Equal(key) {
			return h.Name, h.Tags
		}
	}
	return "", nil
}
