package dirsync

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// The files a phase writes.
const (
	peopleFile    = edit.PeopleFile
	idpGroupsFile = "people/idp-groups.yaml"
)

// MaxAttempts is the last attempt of the username function. C1: "attempt
// starts at 0 and goes up by one while the result is invalid, reserved or
// taken, up to 99."
const MaxAttempts = 99

// Phase is one of the two changes of a run.
type Phase struct {
	// Change is the change, or nil when there is nothing to change.
	Change *edit.Change

	// Removed are the people the change moves to removed (phase one).
	Removed []string

	// Affected are the people phase one takes something from: those it
	// removes, and those it takes out of a group, including a group that
	// is gone. The cap counts them.
	Affected []string

	// Lines say what the change does, one line each.
	Lines []string

	// Skipped are the entries phase two left as they were, each with why.
	// The run exits non-zero when there is any (C1, "A run", step 6).
	Skipped []string

	// Notes are said to the person after the change: reinstatements.
	Notes []string
}

// ErrState is a state of the policy directory the sync job does not change:
// one that fails its checks, or has no sync.yaml.
var ErrState = errors.New("the policy directory")

// open loads src for a phase and refuses a state that fails its checks.
func open(src source.Source, now time.Time) (*load.Policy, error) {
	p, findings := load.Load(src)
	findings = append(findings, check.All(p, now)...)
	var blocking []string
	for _, f := range findings {
		if f.Severity == load.Blocking {
			blocking = append(blocking, "  "+f.String())
		}
	}
	if len(blocking) > 0 {
		return nil, fmt.Errorf("%w fails its checks, and the sync job changes only a state that passes:\n%s", ErrState, strings.Join(blocking, "\n"))
	}
	if p.Sync == nil {
		return nil, fmt.Errorf("%w has no sync.yaml: there is no identity provider to sync from", ErrState)
	}
	return p, nil
}

// Removals is phase one: "One change with every removal": people whose
// account at the identity provider is suspended or deleted, groups that are
// gone, and members who left a group.
func Removals(src source.Source, l *Listing, now time.Time) (*Phase, error) {
	p, err := open(src, now)
	if err != nil {
		return nil, err
	}
	ph := &Phase{}
	people := slices.Clone(p.People)
	peopleChanged := false
	at := now.UTC().Truncate(time.Second)
	for i := range people {
		person := &people[i]
		u, listed := l.Users[person.IDPID.V]
		if !person.Active() || (listed && !u.Suspended) {
			continue
		}
		person.Status, person.RemovedAt = "removed", at
		peopleChanged = true
		ph.Removed = append(ph.Removed, person.Username)
		ph.affect(person.Username)
		why := "deleted"
		if listed {
			why = "suspended"
		}
		ph.Lines = append(ph.Lines, fmt.Sprintf("remove %s: %s at the identity provider", person.Username, why))
	}

	groups := mirrored(p)
	groupsChanged := false
	usernames := byIDP(people)
	for i := range groups {
		g := &groups[i]
		lg, listed := l.Groups[g.IDPID.V]
		switch {
		case !g.Active():
		case !listed:
			for _, m := range g.Members {
				ph.affect(m.Name)
			}
			g.Status, g.Members = "removed", nil
			groupsChanged = true
			ph.Lines = append(ph.Lines, fmt.Sprintf("remove the group %s: gone from the identity provider, or no longer matches include", g.Name))
		default:
			want := memberSet(lg.Members, usernames)
			kept := slices.DeleteFunc(slices.Clone(g.Members), func(m load.Ref) bool { return !want[m.Name] })
			for _, m := range g.Members {
				if !want[m.Name] {
					ph.affect(m.Name)
					ph.Lines = append(ph.Lines, fmt.Sprintf("take %s out of the group %s", m.Name, g.Name))
				}
			}
			if len(kept) != len(g.Members) {
				g.Members = kept
				groupsChanged = true
			}
		}
	}
	if !peopleChanged && !groupsChanged {
		return ph, nil
	}
	c := &edit.Change{Files: map[string][]byte{}, Summary: removalSummary(ph)}
	if peopleChanged {
		c.Files[peopleFile] = load.RenderPeople(people)
	}
	if groupsChanged {
		c.Files[idpGroupsFile] = load.RenderIDPGroups(groups)
	}
	ph.Change = c
	return ph, verify(src, p, c, now)
}

// affect adds name to the people phase one takes something from.
func (ph *Phase) affect(name string) {
	if !slices.Contains(ph.Affected, name) {
		ph.Affected = append(ph.Affected, name)
	}
}

func removalSummary(ph *Phase) string {
	if len(ph.Removed) > 0 {
		return fmt.Sprintf("sync: remove %d %s and take leavers out of groups", len(ph.Removed), plural(len(ph.Removed), "person", "people"))
	}
	return "sync: take leavers out of groups"
}

// Namer runs the username function: one Session per person to allocate.
type Namer interface {
	Start(ctx context.Context, source []byte) (NameSession, error)
}

// NameSession is the username function for one person: "one child per
// person to allocate".
type NameSession interface {
	Name(email, givenName, familyName string, attempt int) (string, error)
	Close() error
}

// Additions is phase two: "One change with new people, new groups, new
// members, changed names and addresses, and people who came back." A
// failure for one entry skips that entry, which is left as it was and
// reported.
func Additions(ctx context.Context, src source.Source, l *Listing, namer Namer, now time.Time) (*Phase, error) {
	p, err := open(src, now)
	if err != nil {
		return nil, err
	}
	ph := &Phase{}
	alloc := edit.NewAllocator(p)
	people := slices.Clone(p.People)
	var retired []string
	changed := false

	// taken holds every name a new person or group may not have: the
	// usernames of people and service accounts, group names and every name
	// retired-ids has bound.
	taken := map[string]bool{}
	for _, a := range p.Accounts() {
		taken[a.Username] = true
	}
	for _, g := range p.Groups {
		taken[g.Name] = true
	}
	for _, line := range p.RetiredIDs {
		if line.Kind == "uid" || line.Kind == "gid" || line.Kind == "subid" {
			taken[line.Name] = true
		}
	}

	// People who are there: names, addresses and people who came back.
	known := map[string]bool{}
	for i := range people {
		person := &people[i]
		known[person.IDPID.V] = true
		u, listed := l.Users[person.IDPID.V]
		if !listed {
			continue
		}
		if u.Name != person.Name {
			if why := load.DisplayNameProblem(u.Name); why != "" {
				ph.Skipped = append(ph.Skipped, fmt.Sprintf("the new display name of %s %s", person.Username, why))
			} else {
				ph.Lines = append(ph.Lines, fmt.Sprintf("rename %s to %q", person.Username, u.Name))
				person.Name = u.Name
				changed = true
			}
		}
		if u.Email != person.Email.V {
			if why := load.EmailProblem(u.Email); why != "" {
				ph.Skipped = append(ph.Skipped, fmt.Sprintf("the new email of %s %s", person.Username, why))
			} else {
				ph.Lines = append(ph.Lines, fmt.Sprintf("change the email of %s to %s", person.Username, u.Email))
				person.Email = load.Value[string]{Pos: load.Pos{Line: 1}, V: u.Email}
				changed = true
			}
		}
		if !person.Active() && !u.Suspended {
			person.Status, person.RemovedAt = "active", time.Time{}
			changed = true
			ph.Lines = append(ph.Lines, fmt.Sprintf("restore %s: active at the identity provider again", person.Username))
			if slices.Contains(p.AdminKeyFiles, person.Username) {
				ph.Notes = append(ph.Notes, fmt.Sprintf("%s is back and has an admin account: %s-admin stays held on every host that saw the removal until an admin reinstates it with bunkhouse sign (C1, \"Suspended and revoked\").", person.Username, person.Username))
			}
		}
	}

	// New people, in a fixed order so that a run gives the same names.
	var joiners []User
	for _, u := range l.Users {
		if !known[u.ID] && !u.Suspended {
			joiners = append(joiners, u)
		}
	}
	slices.SortFunc(joiners, func(a, b User) int { return strings.Compare(a.ID, b.ID) })
	for _, u := range joiners {
		switch {
		case !load.ValidIDPID(u.ID):
			ph.Skipped = append(ph.Skipped, fmt.Sprintf("the person with id %q: the id is not 1 to 64 characters of A-Z, a-z, 0-9, \".\", \"_\" and \"-\"", u.ID))
			continue
		case load.DisplayNameProblem(u.Name) != "":
			ph.Skipped = append(ph.Skipped, fmt.Sprintf("the person %s: the display name %s", u.Email, load.DisplayNameProblem(u.Name)))
			continue
		case load.EmailProblem(u.Email) != "":
			ph.Skipped = append(ph.Skipped, fmt.Sprintf("the person with id %s: the email %q %s", u.ID, u.Email, load.EmailProblem(u.Email)))
			continue
		}
		username, err := allocateName(ctx, namer, p.UsernamesSource, u, taken)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			ph.Skipped = append(ph.Skipped, fmt.Sprintf("the person %s: %v", u.Email, err))
			continue
		}
		uid, block, err := alloc.Person()
		if err != nil {
			ph.Skipped = append(ph.Skipped, fmt.Sprintf("the person %s: %v", u.Email, err))
			continue
		}
		taken[username] = true
		person := load.Person{Username: username, Name: u.Name, Status: "active",
			Email: load.Value[string]{Pos: load.Pos{Line: 1}, V: u.Email},
			IDPID: load.Value[string]{Pos: load.Pos{Line: 1}, V: u.ID}}
		person.UID.V, person.SubIDStart.V = uid, block
		people = append(people, person)
		retired = append(retired, edit.RetiredPerson(username, uid, block, now)...)
		changed = true
		ph.Lines = append(ph.Lines, fmt.Sprintf("add %s (%s), UID %d", username, u.Email, uid))
	}

	// Groups: new groups, new members, addresses, and groups that are back.
	usernames := byIDP(people)
	groups := mirrored(p)
	byGroupIDP := map[string]int{}
	for i, g := range groups {
		byGroupIDP[g.IDPID.V] = i
	}
	var listed []ListedGroup
	for _, lg := range l.Groups {
		listed = append(listed, lg)
	}
	slices.SortFunc(listed, func(a, b ListedGroup) int { return strings.Compare(a.ID, b.ID) })
	groupsChanged := false
	for _, lg := range listed {
		members := refs(memberSet(lg.Members, usernames))
		i, ok := byGroupIDP[lg.ID]
		if !ok {
			name := lg.Name
			switch {
			case !load.ValidIDPID(lg.ID):
				ph.Skipped = append(ph.Skipped, fmt.Sprintf("the group %s: its id %q is not 1 to 64 characters of A-Z, a-z, 0-9, \".\", \"_\" and \"-\"", name, lg.ID))
				continue
			case check.GroupNameProblem(name) != "":
				ph.Skipped = append(ph.Skipped, fmt.Sprintf("the group %s: the name %s", name, check.GroupNameProblem(name)))
				continue
			case taken[name]:
				ph.Skipped = append(ph.Skipped, fmt.Sprintf("the group %s: the name is taken, or retired in retired-ids; give the group an address that yields a free name", name))
				continue
			case lg.Email != "" && load.EmailProblem(lg.Email) != "":
				ph.Skipped = append(ph.Skipped, fmt.Sprintf("the group %s: its email %q %s", name, lg.Email, load.EmailProblem(lg.Email)))
				continue
			}
			gid, err := alloc.Group()
			if err != nil {
				ph.Skipped = append(ph.Skipped, fmt.Sprintf("the group %s: %v", name, err))
				continue
			}
			taken[name] = true
			g := load.Group{Name: name, Mirrored: true, Status: "active", Members: members,
				IDPID: load.Value[string]{Pos: load.Pos{Line: 1}, V: lg.ID}}
			g.GID.V = gid
			if lg.Email != "" {
				g.IDPEmail = load.Value[string]{Pos: load.Pos{Line: 1}, V: lg.Email}
			}
			groups = append(groups, g)
			retired = append(retired, edit.RetiredGroup(name, gid, now))
			groupsChanged = true
			ph.Lines = append(ph.Lines, fmt.Sprintf("add the group %s, GID %d, with %d %s", name, gid, len(members), plural(len(members), "member", "members")))
			continue
		}
		g := &groups[i]
		if !g.Active() {
			g.Status = "active"
			groupsChanged = true
			ph.Lines = append(ph.Lines, fmt.Sprintf("restore the group %s", g.Name))
		}
		if lg.Email != g.IDPEmail.V {
			if lg.Email != "" && load.EmailProblem(lg.Email) != "" {
				ph.Skipped = append(ph.Skipped, fmt.Sprintf("the new email of the group %s %s", g.Name, load.EmailProblem(lg.Email)))
			} else {
				g.IDPEmail = load.Value[string]{}
				if lg.Email != "" {
					g.IDPEmail = load.Value[string]{Pos: load.Pos{Line: 1}, V: lg.Email}
				}
				groupsChanged = true
				ph.Lines = append(ph.Lines, fmt.Sprintf("the group %s has the address %q now; its name stays", g.Name, lg.Email))
			}
		}
		have := map[string]bool{}
		for _, m := range g.Members {
			have[m.Name] = true
		}
		for _, m := range members {
			if !have[m.Name] {
				g.Members = append(g.Members, m)
				groupsChanged = true
				ph.Lines = append(ph.Lines, fmt.Sprintf("add %s to the group %s", m.Name, g.Name))
			}
		}
	}

	if !changed && !groupsChanged {
		return ph, nil
	}
	c := &edit.Change{Files: map[string][]byte{}, Summary: "sync: add and update people and groups"}
	if changed {
		c.Files[peopleFile] = load.RenderPeople(people)
	}
	if groupsChanged {
		c.Files[idpGroupsFile] = load.RenderIDPGroups(groups)
	}
	if err := edit.AppendRetired(src, c, retired); err != nil {
		return nil, err
	}
	ph.Change = c
	return ph, verify(src, p, c, now)
}

// allocateName runs the username function for one person in its own
// session, attempt 0 to 99, until the name is usable and free.
func allocateName(ctx context.Context, namer Namer, src []byte, u User, taken map[string]bool) (string, error) {
	s, err := namer.Start(ctx, src)
	if err != nil {
		return "", fmt.Errorf("the username function did not start: %w", err)
	}
	defer s.Close()
	var last string
	for attempt := 0; attempt <= MaxAttempts; attempt++ {
		name, err := s.Name(u.Email, u.GivenName, u.FamilyName, attempt)
		if err != nil {
			return "", fmt.Errorf("the username function failed at attempt %d: %w", attempt, err)
		}
		why := check.UsernameProblem(name)
		if why == "" && taken[name] {
			why = "is taken"
		}
		if why == "" {
			return name, nil
		}
		last = fmt.Sprintf("%q %s", name, why)
	}
	return "", fmt.Errorf("no attempt from 0 to %d gave a usable name; the last, %s", MaxAttempts, last)
}

// verify checks the state with the change in place: it passes the checks,
// the comparisons with the state before it, and check 13. C1: "Each of the
// two changes of a run passes the check by itself."
func verify(src source.Source, base *load.Policy, c *edit.Change, now time.Time) error {
	after := edit.With(src, c)
	p, findings := load.Load(after)
	findings = append(findings, check.All(p, now)...)
	_, baseFindings := load.Load(src)
	findings = append(findings, check.AgainstBase(base, baseFindings, p)...)
	findings = append(findings, check.SyncChange(src, after)...)
	var blocking []string
	for _, f := range findings {
		if f.Severity == load.Blocking {
			blocking = append(blocking, "  "+f.String())
		}
	}
	if len(blocking) > 0 {
		return fmt.Errorf("the change fails the checks, so nothing was written:\n%s", strings.Join(blocking, "\n"))
	}
	return nil
}

// mirrored returns copies of the mirrored groups of p.
func mirrored(p *load.Policy) []load.Group {
	var out []load.Group
	for _, g := range p.Groups {
		if g.Mirrored {
			g.Members = slices.Clone(g.Members)
			out = append(out, g)
		}
	}
	return out
}

// byIDP maps each person's idp_id to the username.
func byIDP(people []load.Person) map[string]string {
	out := make(map[string]string, len(people))
	for _, p := range people {
		out[p.IDPID.V] = p.Username
	}
	return out
}

// memberSet is the usernames of the members that are people. C1: "A member
// who is not a person in people/people.yaml ... is not in members."
func memberSet(ids []string, usernames map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, id := range ids {
		if u, ok := usernames[id]; ok {
			out[u] = true
		}
	}
	return out
}

// refs is the set as user: references, sorted.
func refs(set map[string]bool) []load.Ref {
	var out []load.Ref
	for u := range set {
		out = append(out, load.Ref{Prefix: "user", Name: u})
	}
	slices.SortFunc(out, func(a, b load.Ref) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
