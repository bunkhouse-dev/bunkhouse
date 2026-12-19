package migrate

import (
	"slices"
	"strconv"
	"strings"
)

// sudoGroups are the groups whose members have root through sudo on a
// stock Debian, Ubuntu or RHEL-family machine, whatever the sudoers files
// say: a member counts as having sudo.
var sudoGroups = []string{"sudo", "wheel", "admin"}

// sudoRules is who the sudoers files name in a user specification.
type sudoRules struct {
	all    []string            // files with a rule for ALL
	users  map[string][]string // user name, or #UID, to the files that name it
	groups map[string][]string // group name, or #GID, to the files that name it
}

// readSudoers reads the user specifications of the sudoers files: the
// users, %groups and #IDs before each rule's host list, with User_Alias
// expanded. It reads what a team's own files hold, not every corner of the
// sudoers grammar: a negated entry is left out, and so are netgroups and
// non-Unix groups.
func readSudoers(files []sudoersFile) sudoRules {
	r := sudoRules{users: map[string][]string{}, groups: map[string][]string{}}
	aliases := map[string][]string{}
	type spec struct {
		path  string
		users []string
	}
	var specs []spec
	for _, f := range files {
		for _, line := range sudoersLines(f.Text) {
			word, rest, _ := strings.Cut(line, " ")
			switch word {
			case "Defaults", "Host_Alias", "Cmnd_Alias", "Cmd_Alias", "Runas_Alias":
				continue
			case "User_Alias":
				// User_Alias NAME = a, b : NAME2 = c
				for def := range strings.SplitSeq(rest, ":") {
					name, list, ok := strings.Cut(def, "=")
					if ok {
						aliases[strings.TrimSpace(name)] = splitList(list)
					}
				}
				continue
			}
			if strings.HasPrefix(word, "Defaults") || strings.HasPrefix(line, "#include") || strings.HasPrefix(line, "@include") {
				continue
			}
			before, _, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			specs = append(specs, spec{path: f.Path, users: userList(before)})
		}
	}
	var expand func(items []string, depth int) []string
	expand = func(items []string, depth int) []string {
		var out []string
		for _, it := range items {
			if a, ok := aliases[it]; ok && depth < 8 {
				out = append(out, expand(a, depth+1)...)
			} else {
				out = append(out, it)
			}
		}
		return out
	}
	add := func(m map[string][]string, k, path string) {
		if !slices.Contains(m[k], path) {
			m[k] = append(m[k], path)
		}
	}
	for _, s := range specs {
		for _, u := range expand(s.users, 0) {
			switch {
			case u == "ALL":
				if !slices.Contains(r.all, s.path) {
					r.all = append(r.all, s.path)
				}
			case strings.HasPrefix(u, "!"), strings.HasPrefix(u, "+"), strings.HasPrefix(u, "%:"):
			case strings.HasPrefix(u, "%"):
				add(r.groups, strings.TrimPrefix(u, "%"), s.path)
			default:
				add(r.users, u, s.path)
			}
		}
	}
	return r
}

// sudoersLines are the lines of a sudoers file with comments taken out,
// continuation lines joined and runs of blanks made one space. An #include
// line is kept.
func sudoersLines(text string) []string {
	var out []string
	var cur strings.Builder
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#include") {
			out = append(out, trimmed)
			continue
		}
		if i := commentStart(line); i >= 0 {
			line = line[:i]
		}
		cont := strings.HasSuffix(line, `\`)
		cur.WriteString(strings.TrimSuffix(line, `\`))
		cur.WriteString(" ")
		if cont {
			continue
		}
		if s := strings.Join(strings.Fields(cur.String()), " "); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	if s := strings.Join(strings.Fields(cur.String()), " "); s != "" {
		out = append(out, s)
	}
	return out
}

// commentStart is where a comment starts in line, or -1. A # followed by
// a digit is a UID or GID, as in #1000 or %#1000, and not a comment.
func commentStart(line string) int {
	for i := 0; i < len(line); i++ {
		if line[i] != '#' {
			continue
		}
		if i+1 < len(line) && line[i+1] >= '0' && line[i+1] <= '9' {
			continue
		}
		return i
	}
	return -1
}

// userList is the user list at the start of a user specification: the
// items before the first blank that is not next to a comma.
func userList(before string) []string {
	s := strings.TrimSpace(before)
	s = strings.ReplaceAll(s, ", ", ",")
	s = strings.ReplaceAll(s, " ,", ",")
	first, _, _ := strings.Cut(s, " ")
	return splitList(first)
}

// splitList splits a comma-separated sudoers list.
func splitList(s string) []string {
	var out []string
	for it := range strings.SplitSeq(s, ",") {
		if it = strings.TrimSpace(it); it != "" {
			out = append(out, it)
		}
	}
	return out
}

// sudoFor says how a local account has sudo: each sudoers file with a rule
// that names it, by name, UID, ALL or a group it is in, and each of
// sudoGroups it is in. memberOf are the names and GIDs of its groups, its
// primary group among them.
func (r sudoRules) sudoFor(a localAccount, memberOf []localGroup) []string {
	var via []string
	addAll := func(paths []string) {
		for _, p := range paths {
			if !slices.Contains(via, p) {
				via = append(via, p)
			}
		}
	}
	addAll(r.all)
	addAll(r.users[a.Name])
	addAll(r.users["#"+strconv.FormatInt(a.UID, 10)])
	for _, g := range memberOf {
		addAll(r.groups[g.Name])
		addAll(r.groups["#"+strconv.FormatInt(g.GID, 10)])
	}
	slices.Sort(via)
	for _, g := range memberOf {
		if slices.Contains(sudoGroups, g.Name) {
			via = append(via, "group "+g.Name)
		}
	}
	return via
}
