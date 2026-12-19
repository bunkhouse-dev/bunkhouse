package secrets

import (
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// Summary says who gets a secret, in a person's terms: machines by name,
// the reader group and its members, the laptop keys. It never holds a
// value. PLAN, section 1.3: "The summary for add, grant, revoke, rotate:
// machines that gain or lose it (by name, from the verified snapshot), the
// group and its current members, laptop keys it is encrypted to, warnings".
type Summary struct {
	Name       string
	Generation int64
	Tags       []string

	// Machines are the hosts of the verified snapshot with one of Tags.
	Machines []string

	// Group is the reader group, "" for root only; Members its active
	// members, and Keyless those of them with no laptop key.
	Group   string
	Members []string
	Keyless []string

	// Laptops are the laptop keys of the members.
	Laptops []Laptop

	EnvVar, HomeLink string
	Services         []string

	// Warnings are what a reader should know: a delegated tag.
	Warnings []string
}

// Describe summarises the entry sec, with the machines of the verified
// snapshot s and the members and laptop keys of the working copy.
func (st *State) Describe(s *signing.Snapshot, sec signing.SnapshotSecret) *Summary {
	sm := &Summary{Name: sec.Name, Generation: sec.Generation, Tags: sec.Tags, EnvVar: sec.EnvVar, HomeLink: sec.HomeLink, Services: sec.Services}
	for _, h := range s.Hosts {
		if slices.ContainsFunc(h.Tags, func(t string) bool { return slices.Contains(sec.Tags, t) }) {
			sm.Machines = append(sm.Machines, h.Name)
		}
	}
	slices.Sort(sm.Machines)
	kinds := map[string]string{}
	for _, t := range st.Policy.Tags {
		kinds[t.Name] = t.Kind
	}
	for _, t := range s.Tags {
		kinds[t.Name] = string(t.Kind)
	}
	for _, t := range sec.Tags {
		if kinds[t] == string(signing.Delegated) {
			// C1, follow-up 7, and security model L21.
			sm.Warnings = append(sm.Warnings, fmt.Sprintf("tag:%s is delegated: root on its machines follows the unsigned files, and can read %s", t, sec.Name))
		}
	}
	if sec.Readers != signing.ReadersGroup {
		return sm
	}
	sm.Group = sec.Group
	sm.Members = Members(st.Policy, sec.Group)
	keys := map[string][]string{}
	for _, f := range st.Policy.Recipients {
		for _, r := range f.Recipients {
			keys[f.Username] = append(keys[f.Username], r.V)
		}
	}
	for _, m := range sm.Members {
		if len(keys[m]) == 0 {
			sm.Keyless = append(sm.Keyless, m)
		}
		for _, r := range keys[m] {
			sm.Laptops = append(sm.Laptops, Laptop{Person: m, Recipient: r})
		}
	}
	return sm
}

// Lines writes the summary, one fact a line.
func (sm *Summary) Lines() []string {
	var out []string
	machines := "no machine has " + tagList(sm.Tags) + " yet"
	if len(sm.Machines) > 0 {
		machines = strings.Join(sm.Machines, ", ") + " (" + tagList(sm.Tags) + ")"
	}
	out = append(out, "Machines: "+machines)
	if sm.Group == "" {
		out = append(out, "Readers: root on those machines only")
	} else {
		members := "nobody yet"
		if len(sm.Members) > 0 {
			members = strings.Join(sm.Members, ", ")
		}
		out = append(out, fmt.Sprintf("Readers: root, and the group %s: %s", sm.Group, members))
		out = append(out, "Laptop keys: "+laptopList(sm.Laptops))
		if len(sm.Keyless) > 0 {
			out = append(out, fmt.Sprintf("No laptop key (reads it on the machines only): %s", strings.Join(sm.Keyless, ", ")))
		}
	}
	if sm.EnvVar != "" {
		out = append(out, fmt.Sprintf("Variable: %s, in the readers' login shells", sm.EnvVar))
	}
	if sm.HomeLink != "" {
		out = append(out, fmt.Sprintf("Link: ~/%s in each reader's home", sm.HomeLink))
	}
	if len(sm.Services) > 0 {
		out = append(out, "Services: "+strings.Join(sm.Services, ", "))
	}
	for _, w := range sm.Warnings {
		out = append(out, "Warning: "+w)
	}
	return out
}

// Changes says what changes from before to after: the machines and the
// people who gain or lose the secret. before may be nil, for a new secret.
func Changes(before, after *Summary) []string {
	var out []string
	if before == nil {
		before = &Summary{}
	}
	if gained := minus(after.Machines, before.Machines); len(gained) > 0 {
		out = append(out, "Machines that gain it: "+strings.Join(gained, ", "))
	}
	if lost := minus(before.Machines, after.Machines); len(lost) > 0 {
		out = append(out, "Machines that lose it: "+strings.Join(lost, ", "))
	}
	if gained := minus(after.Members, before.Members); len(gained) > 0 {
		out = append(out, "People who gain it: "+strings.Join(gained, ", "))
	}
	lostMachines := minus(before.Machines, after.Machines)
	if lost := minus(before.Members, after.Members); len(lost) > 0 {
		out = append(out, "People who lose it: "+strings.Join(lost, ", "))
		// C3, R14 event 2: an account that no longer reads a secret on a
		// host is torn down there.
		if len(before.Machines) > 0 {
			out = append(out, fmt.Sprintf("Their sessions on %s end when %s this change.", strings.Join(before.Machines, ", "), applies(before.Machines)))
		}
	} else if len(lostMachines) > 0 && len(before.Members) > 0 {
		out = append(out, fmt.Sprintf("The readers' sessions on %s end when %s this change.", strings.Join(lostMachines, ", "), applies(lostMachines)))
	}
	if before.Generation != 0 && after.Generation > before.Generation {
		out = append(out, fmt.Sprintf("Generation %d to %d: every earlier file stops being delivered", before.Generation, after.Generation))
	}
	return out
}

// applies is "that machine applies" or "those machines apply".
func applies(machines []string) string {
	if len(machines) == 1 {
		return "that machine applies"
	}
	return "those machines apply"
}

// minus returns what a has and b does not.
func minus(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func tagList(tags []string) string {
	out := make([]string, len(tags))
	for i, t := range tags {
		out[i] = "tag:" + t
	}
	return strings.Join(out, ", ")
}

// laptopList names laptop keys by person: "priya, sarah (2 keys)".
func laptopList(l []Laptop) string {
	if len(l) == 0 {
		return "none"
	}
	count := map[string]int{}
	var people []string
	for _, k := range l {
		if count[k.Person] == 0 {
			people = append(people, k.Person)
		}
		count[k.Person]++
	}
	for i, p := range people {
		if count[p] > 1 {
			people[i] = fmt.Sprintf("%s (%d keys)", p, count[p])
		}
	}
	return strings.Join(people, ", ")
}

// Members returns the active accounts of a group, people and service
// accounts, through the groups it names, sorted. A reference that does not
// resolve adds nobody: check 5 reports it.
func Members(p *load.Policy, group string) []string {
	active := map[string]bool{}
	for _, a := range p.Accounts() {
		active[a.Username] = a.Active()
	}
	groups := map[string]*load.Group{}
	for i := range p.Groups {
		groups[p.Groups[i].Name] = &p.Groups[i]
	}
	var out []string
	walked := map[string]bool{}
	var walk func(name string)
	walk = func(name string) {
		g := groups[name]
		if g == nil || walked[name] {
			return
		}
		walked[name] = true
		for _, r := range g.Members {
			switch r.Prefix {
			case "user":
				if active[r.Name] && !slices.Contains(out, r.Name) {
					out = append(out, r.Name)
				}
			case "group":
				walk(r.Name)
			}
		}
	}
	walk(group)
	slices.Sort(out)
	return out
}

// MemberOf reports whether user is a member of group, directly or through
// the groups it names, whatever user's status. A person who was removed
// stays in a group's members until someone takes them out, and what they
// could read while they were in it is what the rotation checklist lists.
func MemberOf(p *load.Policy, group, user string) bool {
	groups := map[string]*load.Group{}
	for i := range p.Groups {
		groups[p.Groups[i].Name] = &p.Groups[i]
	}
	walked := map[string]bool{}
	var in func(name string) bool
	in = func(name string) bool {
		g := groups[name]
		if g == nil || walked[name] {
			return false
		}
		walked[name] = true
		for _, r := range g.Members {
			if r.Prefix == "user" && r.Name == user || r.Prefix == "group" && in(r.Name) {
				return true
			}
		}
		return false
	}
	return in(group)
}

// Proposed is an entry of secrets/access.yaml in the snapshot's terms, as
// a signature would take it, for a summary before it is signed. Its GID is
// the group's in the working copy.
func (st *State) Proposed(name string) (signing.SnapshotSecret, error) {
	return st.written(name)
}
