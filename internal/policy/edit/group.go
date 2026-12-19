package edit

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// AddGroup makes a managed group in groups.yaml with the next GID and the
// members given, user:NAME or group:NAME, and appends its retired-ids line:
// the allocation person add --group makes (C1, "Names and IDs", and
// "Appending to YAML that people own"). The entry is appended under groups,
// with its members as a list on one line, sorted, so that later member
// changes are made in place.
func AddGroup(src source.Source, now time.Time, name string, members []string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if err := names.Group(name); err != nil {
		return nil, err
	}
	if g := s.group(name); g != nil {
		if g.Mirrored {
			return nil, s.mirrored(g)
		}
		return nil, fmt.Errorf("the group %s is in %s already: bunkhouse group set changes its members", name, GroupsFile)
	}
	if s.person(name) {
		return nil, fmt.Errorf("%s is a person: usernames and group names are unique together", name)
	}
	if s.service(name) != nil {
		return nil, fmt.Errorf("%s is a service account: usernames and group names are unique together", name)
	}
	for _, l := range s.p.RetiredIDs {
		if (l.Kind == "gid" || l.Kind == "uid") && l.Name == name {
			return nil, fmt.Errorf("%s was bound to %s %d on %s, and a binding is never reused", name, l.Kind, l.ID, l.Date.Format("2006-01-02"))
		}
	}
	refs, err := s.members(members)
	if err != nil {
		return nil, err
	}
	if slices.Contains(refs, "group:"+name) {
		return nil, fmt.Errorf("the group %s cannot be a member of itself", name)
	}
	gid, err := NewAllocator(s.p).Group()
	if err != nil {
		return nil, err
	}
	data, exists, err := s.read(GroupsFile)
	if err != nil {
		return nil, err
	}
	text := fmt.Sprintf("  %s:\n    gid: %d\n    members: [%s]\n", name, gid, strings.Join(refs, ", "))
	c := &Change{Files: map[string][]byte{}, Summary: "add the group " + name}
	switch {
	case !exists:
		c.Files[GroupsFile] = []byte("schema: 1\ngroups:\n" + text)
	case emptyMapping(data, "groups"):
		return nil, fmt.Errorf("%w: %s writes groups: {}, which a tool does not rewrite. Replace that line with these and run the command again:\ngroups:\n%s", ErrPaste, GroupsFile, text)
	default:
		c.Files[GroupsFile] = appendText(data, text)
	}
	if err := s.retired(c, []string{RetiredGroup(name, gid, now)}); err != nil {
		return nil, err
	}
	c.Notes = append(c.Notes, fmt.Sprintf("The group %s has GID %d, for good: its name and GID are never used for anything else.", name, gid))
	return c, nil
}

// ChangeGroup adds members to and takes members out of a group of
// groups.yaml, each in place: C1, "People own it": "in groups.yaml a tool
// may add one member to, or take one out of, a group whose members is a
// list on one line, and changes no other byte of the file". A group of
// people/idp-groups.yaml is refused: its members follow the directory.
func ChangeGroup(src source.Source, now time.Time, name string, add, remove []string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	g, err := s.managedGroup(name)
	if err != nil {
		return nil, err
	}
	if len(add) == 0 && len(remove) == 0 {
		return nil, errors.New("give --add-member or --remove-member")
	}
	adding, err := s.members(add)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, m := range g.Members {
		have[m.String()] = true
	}
	data, _, err := s.read(GroupsFile)
	if err != nil {
		return nil, err
	}
	byHand := fmt.Errorf("the group %s in %s does not write members as a one-line list such as [user:a, group:b], so the tool leaves it alone: change its members there by hand", name, GroupsFile)
	var did []string
	for _, typed := range remove {
		ref, err := s.memberRef(typed)
		if err != nil {
			return nil, err
		}
		m := ref.String()
		if !have[m] {
			return nil, fmt.Errorf("%s is not a member of the group %s%s", load.Quote(m), name, didYouMean(m, slices.Sorted(mapKeys(have))))
		}
		edited, found, ok := removeMember(data, name, m)
		if !ok || !found {
			return nil, byHand
		}
		data, have[m] = edited, false
		did = append(did, "take out "+m)
	}
	for _, m := range adding {
		if m == "group:"+name {
			return nil, fmt.Errorf("the group %s cannot be a member of itself", name)
		}
		if have[m] {
			return nil, fmt.Errorf("%s is a member of the group %s already", m, name)
		}
		edited, ok := addMember(data, name, m)
		if !ok {
			return nil, byHand
		}
		data, have[m] = edited, true
		did = append(did, "add "+m)
	}
	c := &Change{Files: map[string][]byte{GroupsFile: data}, Summary: fmt.Sprintf("change the group %s: %s", name, strings.Join(did, ", "))}
	return c, nil
}

// RemoveGroup takes a group's entry out of groups.yaml, when nothing refers
// to it. C1, "groups.yaml": "An entry may be deleted only when nothing
// refers to it. Its name and GID stay retired." The entry's own lines go,
// and nothing else of the file; the last entry leaves groups written {}.
func RemoveGroup(src source.Source, now time.Time, name string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if _, err := s.managedGroup(name); err != nil {
		return nil, err
	}
	if uses := GroupUses(s.p, name); len(uses) > 0 {
		return nil, fmt.Errorf("the group %s is still in use, so it stays: %s. Take those out first", name, strings.Join(uses, "; "))
	}
	data, _, err := s.read(GroupsFile)
	if err != nil {
		return nil, err
	}
	text := strings.SplitAfter(string(data), "\n")
	first, end, ok := keySpan(text, "groups", name)
	if !ok {
		return nil, fmt.Errorf("%s: the entry of %s is not written as a tool can change it: under groups:, two spaces deep, its keys four spaces deep", GroupsFile, name)
	}
	out := slices.Concat(text[:first], text[end:])
	managed := 0
	for _, g := range s.p.Groups {
		if !g.Mirrored {
			managed++
		}
	}
	if managed == 1 {
		i := slices.IndexFunc(out, func(l string) bool { return topKey(l) == "groups" })
		if i < 0 {
			return nil, fmt.Errorf("%s: the groups key is not written as a tool can change it, so the last entry cannot leave it written {}", GroupsFile)
		}
		out[i] = "groups: {}\n"
	}
	c := &Change{Files: map[string][]byte{GroupsFile: []byte(strings.Join(out, ""))}, Summary: "remove the group " + name}
	c.Notes = append(c.Notes, fmt.Sprintf("The name %s and its GID stay in retired-ids and are never used again.", name))
	return c, nil
}

// GroupUses says what refers to the group name: other groups, tags and
// secrets, each in a few words. A removed secret counts, since its entry
// stays for good.
func GroupUses(p *load.Policy, name string) []string {
	var out []string
	is := func(r load.Ref) bool { return r.Prefix == "group" && r.Name == name }
	for _, g := range p.Groups {
		if slices.ContainsFunc(g.Members, is) {
			out = append(out, "a member of the group "+g.Name)
		}
	}
	for _, t := range p.Tags {
		var keys []string
		if slices.ContainsFunc(t.Login, is) {
			keys = append(keys, "login")
		}
		if slices.ContainsFunc(t.Sudo, is) {
			keys = append(keys, "sudo")
		}
		for _, lg := range t.LocalGroups {
			if slices.ContainsFunc(lg.Members, is) {
				keys = append(keys, "local_groups."+lg.Name)
			}
		}
		for _, sf := range t.SharedFolders {
			if is(sf.Group) || sf.ReadOnlyFor != nil && is(*sf.ReadOnlyFor) {
				keys = append(keys, "shared_folders "+sf.Path.V)
			}
		}
		if len(keys) > 0 {
			out = append(out, fmt.Sprintf("%s of tag:%s", strings.Join(keys, ", "), t.Name))
		}
	}
	if p.SecretAccess != nil {
		for _, e := range p.SecretAccess.Secrets {
			if e.ReaderGroup != nil && is(*e.ReaderGroup) {
				what := "the reader group of the secret " + e.Name
				if e.Removed {
					what += ", which is removed and keeps its entry for good"
				}
				out = append(out, what)
			}
		}
	}
	return out
}

// members resolves the members given, and returns them sorted, each once.
func (s *state) members(given []string) ([]string, error) {
	var out []string
	for _, m := range given {
		ref, err := s.memberRef(m)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, ref.String()) {
			out = append(out, ref.String())
		}
	}
	slices.Sort(out)
	return out, nil
}

// managedGroup is the group name of groups.yaml. A group of
// people/idp-groups.yaml is refused, and an unknown one gets the nearest.
func (s *state) managedGroup(name string) (*load.Group, error) {
	g := s.group(name)
	if g == nil {
		var known []string
		for _, g := range s.p.Groups {
			known = append(known, g.Name)
		}
		return nil, fmt.Errorf("there is no group %s in %s%s", load.Quote(name), GroupsFile, didYouMean(name, known))
	}
	if g.Mirrored {
		return nil, s.mirrored(g)
	}
	return g, nil
}

// mirrored says that a group comes from the directory and follows it.
func (s *state) mirrored(g *load.Group) error {
	from := "the identity provider"
	if s.p.Sync != nil {
		switch s.p.Sync.Provider {
		case "google":
			from = "Google Workspace"
		case "microsoft":
			from = "Microsoft Entra ID"
		}
	}
	return fmt.Errorf("the group %s comes from %s: the sync job writes it in %s, and it follows the directory. Change it there", g.Name, from, IDPGroupsFile)
}

// keySpan finds the entry name under the top-level key parent: the line
// "  name:", with a comment after it or none, and the lines after it up to
// its last line with content, which are indented deeper. Blank lines and
// comments between its lines are part of it, and those after its last line
// are not. It returns the index of the first line and of the line after
// the last.
func keySpan(text []string, parent, name string) (first, end int, ok bool) {
	first, inParent := -1, false
	for i, l := range text {
		body := strings.TrimRight(l, "\r\n")
		content := strings.TrimSpace(body)
		if content == "" || strings.HasPrefix(content, "#") {
			continue
		}
		if !strings.HasPrefix(body, " ") {
			inParent = topKey(l) == parent
			continue
		}
		if !inParent || !strings.HasPrefix(body, "  ") || strings.HasPrefix(body, "   ") {
			continue
		}
		key, rest, found := strings.Cut(body[2:], ":")
		if rest = strings.TrimSpace(rest); found && key == name && (rest == "" || strings.HasPrefix(rest, "#")) {
			first = i
			break
		}
	}
	if first < 0 {
		return 0, 0, false
	}
	end = first + 1
	for i := first + 1; i < len(text); i++ {
		content := strings.TrimSpace(text[i])
		if content == "" || strings.HasPrefix(content, "#") {
			continue
		}
		if !strings.HasPrefix(text[i], "   ") {
			break
		}
		end = i + 1
	}
	return first, end, true
}

// topKey is the key of a line at the top level, "key:" with a value, a
// comment or nothing after it, or "".
func topKey(line string) string {
	if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "#") {
		return ""
	}
	key, _, ok := strings.Cut(line, ":")
	if !ok {
		return ""
	}
	return key
}

func mapKeys(m map[string]bool) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k, v := range m {
			if v && !yield(k) {
				return
			}
		}
	}
}
