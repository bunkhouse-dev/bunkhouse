package edit

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// The ranges of C1, "Names and IDs".
const (
	FirstUID      = 10000
	LastUID       = 24999
	FirstGID      = 40100
	LastGID       = 59999
	FirstSubID    = 1879048192
	SubIDBlock    = 65536
	LastSubIDStop = 2147352575 // the last sub-ID of the pool
)

// NewPerson is a person to add by hand.
type NewPerson struct {
	// Username is the person's username; C1: "The username must pass the
	// name rules; usernames.go is not used."
	Username string

	// Name is the display name, and Email an email if wanted.
	Name, Email string

	// Keys are SSH key lines for people/keys/<username>.pub.
	Keys []string

	// Groups are the groups of groups.yaml the person is a member of: new
	// ones are made, and existing ones get the person as a member.
	Groups []string
}

// ErrSync is a by-hand change in an organisation that has an identity
// provider. C1: "With sync.yaml, every person has an idp_id and the by-hand
// command refuses to run."
var ErrSync = errors.New("sync.yaml exists: people come from the identity provider through the sync job, and the by-hand command refuses to run")

// AddPerson adds a person by hand. C1, "Without an identity provider": the
// command "allocates the UID and the sub-ID block and appends to
// retired-ids, exactly as the sync job does", and writes people/people.yaml
// in the fixed form.
//
// Its keys are appended to people/keys/<username>.pub. A group given that
// is not in groups.yaml is a new managed group, appended with the next GID
// and the person as its one member ("The allocator appends new groups").
// A group that is there gets the person added to its members, in place,
// when members is a one-line flow list as C1 writes it; the rest of the
// file stays as it was. Any other shape is the people's to change: the
// change goes ahead and a note gives the line to add.
func AddPerson(src source.Source, now time.Time, n NewPerson) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if s.p.SyncYAML {
		return nil, ErrSync
	}
	if err := s.nameFree(n.Username); err != nil {
		return nil, err
	}
	if n.Name == "" {
		return nil, errors.New("a person needs a display name")
	}
	if len(n.Keys) == 0 {
		return nil, fmt.Errorf("give %s at least one SSH key: a normal account logs in with a key from people/keys/ only", n.Username)
	}
	c := &Change{Files: map[string][]byte{}, Summary: "add the person " + n.Username}

	uid, block, err := s.nextPerson()
	if err != nil {
		return nil, err
	}
	p := load.Person{Username: n.Username, Name: n.Name, Status: "active"}
	p.UID.V, p.SubIDStart.V = uid, block
	if n.Email != "" {
		p.Email = load.Value[string]{Pos: load.Pos{Line: 1}, V: n.Email}
	}
	c.Files[PeopleFile] = load.RenderPeople(append(slices.Clone(s.p.People), p))
	day := date(now)
	lines := []string{
		fmt.Sprintf("uid %d %s %s", uid, n.Username, day),
		fmt.Sprintf("subid %d %s %s", block, n.Username, day),
	}

	if err := s.addKeys(c, n.Username, n.Keys); err != nil {
		return nil, err
	}
	if len(n.Groups) > 0 {
		groupLines, err := s.addGroups(c, n.Username, n.Groups, now)
		if err != nil {
			return nil, err
		}
		lines = append(lines, groupLines...)
	}
	if err := s.retired(c, lines); err != nil {
		return nil, err
	}
	c.Notes = append(c.Notes, fmt.Sprintf("%s has UID %d and the sub-ID block from %d.", n.Username, uid, block))
	return c, nil
}

// nameFree refuses a username that is malformed, reserved or bound. C1:
// "Bindings are permanent. Once a name is bound to an ID, that name never
// maps to another ID".
func (s *state) nameFree(name string) error {
	if err := names.Username(name); err != nil {
		return err
	}
	if load.WindowsDevice(name) {
		return fmt.Errorf("%s is a name Windows keeps for a device, so its key file people/keys/%s.pub could not be checked out there; choose another username", name, name)
	}
	for _, p := range s.p.People {
		if p.Username == name {
			return fmt.Errorf("%s is a person already (status %s)", name, p.Status)
		}
	}
	for _, a := range s.p.ServiceAccounts {
		if a.Username == name {
			return fmt.Errorf("%s is a service account already (status %s): people and service accounts share one namespace", name, a.Status.V)
		}
	}
	for _, g := range s.p.Groups {
		if g.Name == name {
			return fmt.Errorf("%s is a group: usernames and group names are unique together", name)
		}
	}
	for _, l := range s.p.RetiredIDs {
		if (l.Kind == "uid" || l.Kind == "gid") && l.Name == name {
			return fmt.Errorf("%s was bound to %s %d on %s, and a binding is never reused", name, l.Kind, l.ID, l.Date.Format("2006-01-02"))
		}
	}
	return nil
}

// nextPerson returns the next UID and sub-ID block (Allocator).
func (s *state) nextPerson() (int64, int64, error) {
	return NewAllocator(s.p).Person()
}

// addKeys appends key lines to the person's keys file, as the change has
// it so far, all but those it holds already. C1: "Tools may append a line".
func (s *state) addKeys(c *Change, username string, keys []string) error {
	path := KeysFile(username)
	data, ok := c.Files[path]
	if !ok {
		var err error
		if data, _, err = s.read(path); err != nil {
			return err
		}
	}
	have := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if k, problem := load.ParseKeyLine(strings.TrimSpace(line)); problem == "" {
			have[k.String()] = true
		}
	}
	var add []string
	for _, line := range keys {
		line = strings.TrimSpace(line)
		k, problem := load.ParseKeyLine(line)
		if problem != "" {
			return fmt.Errorf("the key %s: %s", load.Quote(line), problem)
		}
		if have[k.String()] {
			continue
		}
		have[k.String()] = true
		add = append(add, line)
	}
	if len(add) > 0 {
		c.Files[path] = appendText(data, strings.Join(add, "\n")+"\n")
	}
	return nil
}

// addGroups adds the person to each group: a new group is appended with
// the next GID, and a group in groups.yaml gets the member in place. It
// returns the retired-ids lines of the new groups.
func (s *state) addGroups(c *Change, username string, groups []string, now time.Time) ([]string, error) {
	alloc := NewAllocator(s.p)
	data, exists, err := s.read(GroupsFile)
	if err != nil {
		return nil, err
	}
	member := "user:" + username
	var text strings.Builder
	var lines, seen []string
	for _, name := range groups {
		if err := names.Group(name); err != nil {
			return nil, err
		}
		if name == username || slices.Contains(seen, name) {
			return nil, fmt.Errorf("the group %s is named twice, or as the person", name)
		}
		seen = append(seen, name)
		if slices.ContainsFunc(s.p.Groups, func(g load.Group) bool { return g.Name == name }) {
			if edited, ok := addMember(data, name, member); ok {
				data = edited
				c.Files[GroupsFile] = data
			} else {
				c.Notes = append(c.Notes, fmt.Sprintf("The group %s in %s does not write members as a one-line list such as [user:a, group:b], so the tool left it alone: add %s to its members there.", name, GroupsFile, member))
			}
			continue
		}
		if s.p.IDPGroups {
			return nil, errors.New("people/idp-groups.yaml exists: groups come from the identity provider")
		}
		for _, l := range s.p.RetiredIDs {
			if (l.Kind == "gid" || l.Kind == "uid") && l.Name == name {
				return nil, fmt.Errorf("%s was bound to %s %d, and a binding is never reused", name, l.Kind, l.ID)
			}
		}
		gid, err := alloc.Group()
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&text, "  %s:\n    gid: %d\n    members: [%s]\n", name, gid, member)
		lines = append(lines, RetiredGroup(name, gid, now))
	}
	if text.Len() == 0 {
		return lines, nil
	}
	switch {
	case !exists:
		c.Files[GroupsFile] = []byte("schema: 1\ngroups:\n" + text.String())
	case emptyMapping(data, "groups"):
		return nil, fmt.Errorf("%w: %s writes groups: {}, which a tool does not rewrite. Replace that line with these and run the command again:\ngroups:\n%s", ErrPaste, GroupsFile, text.String())
	default:
		c.Files[GroupsFile] = appendText(data, text.String())
	}
	return lines, nil
}

// addMember adds member to the members of the group name in groups.yaml,
// when the group's entry is "  name:" under groups: and its members are
// a one-line flow list ("    members: [user:sarah, group:ml-platform]",
// as C1 writes it). It reports false when the entry has another shape.
//
// Only the member and one separator are added, and every other byte of
// the file stays as it was, the spacing inside the list included: the
// separator is the list's own, the text between its first two items, or
// ", " when it has fewer. A list sorted by byte value stays sorted; any
// other order gets the member at its end.
func addMember(data []byte, name, member string) ([]byte, bool) {
	lines := strings.SplitAfter(string(data), "\n")
	i := membersLine(lines, name)
	if i < 0 {
		return nil, false
	}
	line := lines[i]
	body := strings.TrimRight(line, "\r\n")
	edited, ok := flowAdd(body, valueStart(body, len("    members:")), member)
	if !ok {
		return nil, false
	}
	lines[i] = edited + line[len(body):]
	return []byte(strings.Join(lines, "")), true
}

// removeMember takes member out of the members of the group name in
// groups.yaml, as addMember adds one: only the member and one separator go,
// and every other byte of the file stays as it was. found is false when
// the group's list does not hold the member, and ok false when the entry
// has another shape.
func removeMember(data []byte, name, member string) (out []byte, found, ok bool) {
	lines := strings.SplitAfter(string(data), "\n")
	i := membersLine(lines, name)
	if i < 0 {
		return nil, false, false
	}
	line := lines[i]
	body := strings.TrimRight(line, "\r\n")
	edited, found, ok := flowRemove(body, valueStart(body, len("    members:")), member)
	if !ok || !found {
		return nil, found, ok
	}
	lines[i] = edited + line[len(body):]
	return []byte(strings.Join(lines, "")), true, true
}

// membersLine is the index of the line "    members: ..." of the group
// name, whose entry is "  name:" under groups:, or -1.
func membersLine(lines []string, name string) int {
	inGroups, inEntry := false, false
	for i, line := range lines {
		body := strings.TrimRight(line, "\r\n")
		indent := len(body) - len(strings.TrimLeft(body, " "))
		blank := strings.TrimSpace(body) == "" || strings.HasPrefix(strings.TrimSpace(body), "#")
		switch {
		case blank:
			continue
		case indent == 0:
			inGroups, inEntry = body == "groups:" || strings.HasPrefix(body, "groups: #"), false
		case !inGroups:
		case indent == 2:
			key, _, _ := strings.Cut(strings.TrimSpace(body), ":")
			inEntry = key == name
		case inEntry && indent == 4 && strings.HasPrefix(body, "    members:"):
			return i
		}
	}
	return -1
}

// SetStatus removes a person (status removed, with removed_at) or restores
// one (status active), and writes people/people.yaml in its fixed form. C1:
// "remove sets status: "removed" and removed_at. restore sets the person
// active again. Neither needs a signature."
//
// Group lists are left as they are: a removed person is still a person,
// so their references resolve (check 5), and hosts lock the account
// whatever its groups. restore then gives the person their groups back.
func SetStatus(src source.Source, now time.Time, username string, active bool) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if s.p.SyncYAML {
		return nil, ErrSync
	}
	people := slices.Clone(s.p.People)
	i := slices.IndexFunc(people, func(p load.Person) bool { return p.Username == username })
	if i < 0 {
		return nil, fmt.Errorf("%s is not a person in %s", username, PeopleFile)
	}
	p := &people[i]
	verb := "remove"
	if active {
		verb = "restore"
	}
	if p.Active() == active {
		return nil, fmt.Errorf("%s is %s already: nothing to %s", username, p.Status, verb)
	}
	if active {
		p.Status, p.RemovedAt = "active", time.Time{}
	} else {
		p.Status, p.RemovedAt = "removed", now.UTC().Truncate(time.Second)
	}
	c := &Change{Files: map[string][]byte{PeopleFile: load.RenderPeople(people)}, Summary: verb + " the person " + username}
	if slices.Contains(s.p.AdminKeyFiles, username) {
		if active {
			c.Notes = append(c.Notes, fmt.Sprintf("%s-admin was held on every host that saw the removal: an admin lifts the hold with bunkhouse sign, which reinstates it.", username))
		} else {
			c.Notes = append(c.Notes, fmt.Sprintf("%s-admin is suspended now, and held on every host that sees this.", username))
		}
	}
	return c, nil
}

// KeyUpdate is a change to one person's keys file: lines to append, and
// keys from GitHub to take out.
type KeyUpdate struct {
	Add  []string
	Drop []GitHubKey
}

// GitHubKey is a key, as "type base64", that a keys file holds on a line
// whose comment is github:Handle.
type GitHubKey struct {
	Key, Handle string
}

// UpdateKeys changes the keys files of people, by username. It takes out
// each line that holds a key of Drop and whose comment is github:HANDLE for
// that key's handle, and then appends the lines of Add whose key the file
// does not hold. C1, "People own it": a tool that reads the person's keys
// from GitHub "may take out a key line whose comment is github:HANDLE and
// whose key GitHub no longer lists for that handle"; "It never takes out a
// line without that comment, and changes no other byte of the file." The
// caller shows the change and asks first. It returns nil when nothing
// changes.
func UpdateKeys(src source.Source, now time.Time, updates map[string]KeyUpdate) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	c := &Change{Files: map[string][]byte{}}
	for _, username := range slices.Sorted(maps.Keys(updates)) {
		if !slices.ContainsFunc(s.p.People, func(p load.Person) bool { return p.Username == username }) {
			return nil, fmt.Errorf("%s is not a person in %s", username, PeopleFile)
		}
		u := updates[username]
		if len(u.Drop) > 0 {
			path := KeysFile(username)
			data, _, err := s.read(path)
			if err != nil {
				return nil, err
			}
			if kept, dropped := dropGitHubKeys(data, u.Drop); dropped {
				c.Files[path] = kept
			}
		}
		if err := s.addKeys(c, username, u.Add); err != nil {
			return nil, err
		}
	}
	if len(c.Files) == 0 {
		return nil, nil
	}
	return c, Check(src, c, now)
}

// dropGitHubKeys returns data without the lines that hold a key of drop
// with the comment github:HANDLE of its handle, every other byte as it was,
// and whether it took a line out.
func dropGitHubKeys(data []byte, drop []GitHubKey) ([]byte, bool) {
	lines := strings.SplitAfter(string(data), "\n")
	var out strings.Builder
	dropped := false
	for _, line := range lines {
		text := strings.TrimSpace(line)
		k, problem := load.ParseKeyLine(text)
		if problem == "" && !strings.HasPrefix(text, "#") {
			comment := strings.Fields(text)[2:]
			if slices.ContainsFunc(drop, func(g GitHubKey) bool {
				return g.Key == k.String() && g.Handle != "" && slices.Contains(comment, "github:"+g.Handle)
			}) {
				dropped = true
				continue
			}
		}
		out.WriteString(line)
	}
	return []byte(out.String()), dropped
}
