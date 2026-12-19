package enroll

import (
	"fmt"
	"strings"

	"bunkhouse.io/internal/agent/apply"
)

// NsswitchPath is the C library's name service configuration.
const NsswitchPath = "/etc/nsswitch.conf"

// NsswitchBackup is the copy of NsswitchPath that enrollment keeps from
// before its first change.
const NsswitchBackup = "/etc/nsswitch.conf.bunkhouse-orig"

// Module is the lookup module's service name in nsswitch.conf.
const Module = apply.NSSModule

// continueAction is what C4 puts between files and the module on the
// initgroups line.
const continueAction = "[SUCCESS=continue]"

// The lines C4 changes, and what goes directly after files on each. C4,
// "Where it is listed": "The agent adds bunkhouse directly after files on the
// passwd and group lines of /etc/nsswitch.conf. If the file has an
// initgroups line, it adds [SUCCESS=continue] bunkhouse directly after files
// there ... The agent changes no other line."
var moduleLines = []struct {
	db       string
	required bool
	after    []string
}{
	{"passwd", true, []string{Module}},
	{"group", true, []string{Module}},
	{"initgroups", false, []string{continueAction, Module}},
}

// token is one service or one action of a line, with where it is in the
// line.
type token struct {
	text       string
	start, end int
	action     bool
}

// nssLine is one line of nsswitch.conf that names a database.
type nssLine struct {
	index  int // the line's number in the file, from 0
	db     string
	tokens []token
}

// parseNsswitch finds the lines for the databases C4 changes. The C library
// ends a line at "#", takes the database name up to ":" without regard to
// case, and reads services and bracketed actions after it. A database named
// twice is refused, since which line the C library would use is not for
// enrollment to guess.
func parseNsswitch(lines []string) (map[string]nssLine, error) {
	found := map[string]nssLine{}
	for i, line := range lines {
		body, _, _ := strings.Cut(line, "#")
		name, rest, ok := strings.Cut(body, ":")
		if !ok {
			continue
		}
		db := strings.ToLower(strings.TrimSpace(name))
		known := false
		for _, m := range moduleLines {
			known = known || m.db == db
		}
		if !known {
			continue
		}
		if _, dup := found[db]; dup {
			return nil, fmt.Errorf("%s has more than one %s line", NsswitchPath, db)
		}
		tokens, err := tokenize(rest, len(name)+1)
		if err != nil {
			return nil, fmt.Errorf("%s, the %s line: %w", NsswitchPath, db, err)
		}
		found[db] = nssLine{index: i, db: db, tokens: tokens}
	}
	return found, nil
}

// tokenize splits the services part of a line, which starts at offset in the
// line.
func tokenize(s string, offset int) ([]token, error) {
	var out []token
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '[':
			j := strings.IndexByte(s[i:], ']')
			if j < 0 {
				return nil, fmt.Errorf("an action that is not closed")
			}
			out = append(out, token{text: s[i : i+j+1], start: offset + i, end: offset + i + j + 1, action: true})
			i += j + 1
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\r[", rune(s[j])) {
				j++
			}
			out = append(out, token{text: s[i:j], start: offset + i, end: offset + j})
			i = j
		}
	}
	return out, nil
}

// sameAction compares two actions as the C library reads them: the case of
// the status and the action does not matter, and neither do spaces.
func sameAction(a, b string) bool {
	norm := func(s string) string { return strings.ToUpper(strings.Join(strings.Fields(s), "")) }
	return norm(a) == norm(b)
}

// place reports where files is on a line and whether what C4 puts after it
// is there, and refuses a line it cannot change as C4 says.
func place(l nssLine, after []string) (files int, present bool, err error) {
	files = -1
	for i, t := range l.tokens {
		if !t.action && t.text == "files" {
			if files >= 0 {
				return 0, false, fmt.Errorf("the %s line of %s lists files twice", l.db, NsswitchPath)
			}
			files = i
		}
	}
	if files < 0 {
		return 0, false, fmt.Errorf("the %s line of %s does not list files, so there is no place for %s directly after it", l.db, NsswitchPath, Module)
	}
	present = len(l.tokens) >= files+1+len(after)
	for k, want := range after {
		if !present {
			break
		}
		t := l.tokens[files+1+k]
		if want == continueAction {
			present = t.action && sameAction(t.text, want)
		} else {
			present = !t.action && t.text == want
		}
	}
	modules := 0
	for _, t := range l.tokens {
		if !t.action && t.text == Module {
			modules++
		}
	}
	switch {
	case present && modules == 1:
		return files, true, nil
	case modules > 0:
		return 0, false, fmt.Errorf("the %s line of %s lists %s, and not only directly after files as C4 places it", l.db, NsswitchPath, Module)
	case files+1 < len(l.tokens) && l.tokens[files+1].action:
		// An action belongs to the service before it: putting the module
		// between files and its action would give the action to the
		// module.
		return 0, false, fmt.Errorf("the %s line of %s has the action %s after files, and adding %s there would change what it does", l.db, NsswitchPath, l.tokens[files+1].text, Module)
	}
	return files, false, nil
}

// AddModule returns nsswitch.conf with the module listed as C4 says, and
// whether that changed it. Every other line, and every other byte of the
// changed lines, stays as it was: comments, spacing and the services after
// the module.
func AddModule(content []byte) ([]byte, bool, error) {
	lines := strings.Split(string(content), "\n")
	found, err := parseNsswitch(lines)
	if err != nil {
		return nil, false, err
	}
	changed := false
	for _, m := range moduleLines {
		l, ok := found[m.db]
		if !ok {
			if m.required {
				return nil, false, fmt.Errorf("%s has no %s line", NsswitchPath, m.db)
			}
			continue
		}
		files, present, err := place(l, m.after)
		if err != nil {
			return nil, false, err
		}
		if present {
			continue
		}
		at := l.tokens[files].end
		line := lines[l.index]
		lines[l.index] = line[:at] + " " + strings.Join(m.after, " ") + line[at:]
		changed = true
	}
	return []byte(strings.Join(lines, "\n")), changed, nil
}

// RemoveModule undoes AddModule: it takes out what C4 puts directly after
// files, with the space before each part, and reports whether that changed
// the file. A module listed anywhere else is refused, since enrollment did
// not put it there.
func RemoveModule(content []byte) ([]byte, bool, error) {
	lines := strings.Split(string(content), "\n")
	found, err := parseNsswitch(lines)
	if err != nil {
		return nil, false, err
	}
	changed := false
	for _, m := range moduleLines {
		l, ok := found[m.db]
		if !ok {
			continue
		}
		modules := 0
		for _, t := range l.tokens {
			if !t.action && t.text == Module {
				modules++
			}
		}
		if modules == 0 {
			continue
		}
		files, present, err := place(l, m.after)
		if err != nil {
			return nil, false, err
		}
		if !present {
			return nil, false, fmt.Errorf("the %s line of %s lists %s, and not where enrollment put it", m.db, NsswitchPath, Module)
		}
		from := l.tokens[files].end
		to := l.tokens[files+len(m.after)].end
		line := lines[l.index]
		lines[l.index] = line[:from] + line[to:]
		changed = true
	}
	return []byte(strings.Join(lines, "\n")), changed, nil
}
