package apply

import (
	"maps"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/system"
)

// SudoersGroups returns the groups that the host's own sudo rules name, and
// whether that is unknown: C3, R3, the fourth check, "no sudo rule on the
// host names it". C3 does not say how a group named in sudoers is found;
// the reading here (PLAN.md, reading 5) is the stricter one. Every file sudo
// reads is walked as the sudo check's fingerprint walks it (sudoersWalk), and
// every group named anywhere in it outside a comment is collected: %name,
// %:name and %#gid, in rule user lists, User_Alias lines, Defaults and
// anywhere else, in lower case, with a group named by GID written "#<gid>".
// Collecting too much only refuses a group. It is unknown when a file the
// walk reaches cannot be read or does not parse, when an include names the
// host (%h), or when nsswitch.conf takes sudo rules from a source other than
// files; then no local group passes the check.
// Enrollment uses it as well, for condition 3 against the groups of the
// bundle it enrolls from.
func SudoersGroups(sys system.System) (groups []string, unknown bool) {
	found := map[string]bool{}
	conf, kind := readInput(sys, "/etc/nsswitch.conf")
	if kind == "unreadable" || len(nssServices(conf, "sudoers")) > 0 {
		unknown = true
	}
	w := sudoersWalk{sys: sys, seen: map[string]bool{}, put: func(kind, name string, content []byte) {
		switch kind {
		case "file":
			names, ok := sudoersGroupNames(string(content))
			if !ok {
				unknown = true
			}
			for _, n := range names {
				found[n] = true
			}
		case "missing":
			// A host without /etc/sudoers has no sudo rules. A file that
			// an include names and that is not there is not known.
			if name != sudoersRoot {
				unknown = true
			}
		case "unreadable":
			unknown = true
		}
	}}
	w.file(sudoersRoot)
	w.dir(system.SudoersDir)
	return slices.Sorted(maps.Keys(found)), unknown || w.unknown
}

// sudoersGroupNames returns every group that the sudoers text names, and
// false when the text does not parse: a quoted string or an escape with no
// end, or a %# that is not followed by a GID. A backslash escapes the next
// character, a line feed included, which continues the line; a quoted string
// is skipped whole; a # at the start of a line or after a blank starts a
// comment, unless a digit follows, which makes it a UID.
func sudoersGroupNames(s string) ([]string, bool) {
	var names []string
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			if i+1 == len(s) {
				return nil, false
			}
			i++
		case c == '"':
			end, ok := quotedEnd(s, i)
			if !ok {
				return nil, false
			}
			i = end
		case c == '#' && (i == 0 || isBlank(s[i-1]) || s[i-1] == '\n') && !(i+1 < len(s) && isDigit(s[i+1])):
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case c == '%':
			name, next, ok := groupToken(s, i+1)
			if !ok {
				return nil, false
			}
			if name != "" {
				names = append(names, name)
			}
			i = next - 1
		}
	}
	return names, true
}

// groupToken reads the group a % starts, from s[i]: an optional ":" (a
// group of a source other than the files), an optional "#" (a GID), then a
// quoted string or a run of characters up to a blank or a punctuation mark
// of the sudoers grammar. It returns the name in lower case, "#<gid>" for a
// GID, and the index after it.
func groupToken(s string, i int) (string, int, bool) {
	if i < len(s) && s[i] == ':' {
		i++
	}
	byID := i < len(s) && s[i] == '#'
	if byID {
		i++
	}
	var b strings.Builder
	if i < len(s) && s[i] == '"' {
		end, ok := quotedEnd(s, i)
		if !ok {
			return "", 0, false
		}
		b.WriteString(unescape(s[i+1 : end]))
		i = end + 1
	} else {
		for i < len(s) && !isBlank(s[i]) && !strings.ContainsRune("\n,=():!\"", rune(s[i])) {
			if s[i] == '\\' {
				if i+1 == len(s) {
					return "", 0, false
				}
				if s[i+1] == '\n' {
					// A line continued: a blank, which ends the name.
					break
				}
				i++
			}
			b.WriteByte(s[i])
			i++
		}
	}
	name := strings.ToLower(b.String())
	if !byID {
		return name, i, true
	}
	if name == "" || strings.Trim(name, "0123456789") != "" {
		return "", 0, false
	}
	return "#" + name, i, true
}

// quotedEnd returns the index of the quote that closes the quoted string
// starting at s[i].
func quotedEnd(s string, i int) (int, bool) {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return j, true
		}
	}
	return 0, false
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
