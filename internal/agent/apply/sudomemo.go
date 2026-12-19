package apply

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/authkeys/table"
)

// SudoRecheck is the longest the agent answers C3, condition 3, from a
// remembered answer. Group memberships that a directory service gives can
// change what sudo grants without any file on the host changing.
const SudoRecheck = time.Hour

// sudoInputs are the host files besides the sudoers files whose content
// can change what `sudo -l -U` answers: sudo's own configuration, the name
// service order, the local accounts and groups and the table the agent's
// module serves (group rules), and the host's names (host rules).
var sudoInputs = []string{"/etc/sudo.conf", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group",
	"/etc/hosts", "/etc/hostname", table.Path}

// sudoersRoot is the file sudo reads its rules from first.
const sudoersRoot = "/etc/sudoers"

// SudoMemo remembers the last answer of the sudo check of C3, condition 3,
// with a fingerprint of what the answer depends on: the content of every
// sudoers file (/etc/sudoers, /etc/sudoers.d and every file and directory
// they include), the accounts asked about, the sudo programs the host has,
// and sudoInputs. Every run computes the fingerprint; sudo is asked again
// only when it differs, or when the answer is SudoRecheck old. sudo logs
// every `sudo -l`, so asking on every run fills the host's log.
//
// A host whose nsswitch.conf lists a sudoers source other than files, or
// whose sudoers includes a path that names the host (%h), is asked on every
// run: its rules can change with no file to fingerprint.
//
// The zero value remembers nothing. It lives in memory, so an agent that
// restarts asks once.
type SudoMemo struct {
	// Now returns the time. Nil means time.Now.
	Now func() time.Time

	held   bool
	sum    [sha256.Size]byte
	at     time.Time
	faults []string

	// denied are the names sudo answered wrongly for, kept while the sudo
	// rules themselves (rules) are unchanged. A sudo that could not answer
	// is no wrong answer: that name is skipped while its fault is held, and
	// not kept here. An account that is not
	// served loses the groups a rule may name, and sudo then answers for
	// it as the agent wrote; it stays denied all the same, so that it is
	// not served again until the rules change or the agent restarts.
	denied []string
	rules  [sha256.Size]byte
}

// check returns the faults of condition 3 for names, asking sudo only when
// the memo cannot answer, and the names that are denied: those with a fault
// now, and those sudo answered wrongly for while the rules are unchanged. A
// nil memo always asks.
func (m *SudoMemo) check(sys system.System, names []string) (faults, denied []string, err error) {
	if m == nil {
		faults, _, err := sudoFacts(sys, names)
		return faults, faultNames(faults), err
	}
	sum, rules, keep, err := sudoFingerprint(sys, names)
	if err != nil {
		return nil, nil, err
	}
	if rules != m.rules {
		m.rules, m.denied = rules, nil
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	t := now()
	if !(m.held && m.sum == sum && !t.Before(m.at) && t.Sub(m.at) < SudoRecheck) {
		m.held = false
		f, d, err := sudoFacts(sys, names)
		if err != nil {
			return nil, nil, err
		}
		m.held, m.sum, m.at, m.faults = keep, sum, t, slices.Clone(f)
		for _, n := range d {
			if !slices.Contains(m.denied, n) {
				m.denied = append(m.denied, n)
			}
		}
	}
	denied = slices.Clone(m.denied)
	for _, n := range faultNames(m.faults) {
		if !slices.Contains(denied, n) {
			denied = append(denied, n)
		}
	}
	return slices.Clone(m.faults), denied, nil
}

// sudoFingerprint hashes what the sudo check depends on. rules hashes the
// part that is the sudo rules themselves: everything but the accounts asked
// about and the files that say who they are. keep is false when the answer
// must not be remembered.
func sudoFingerprint(sys system.System, names []string) (sum, rules [sha256.Size]byte, keep bool, err error) {
	h, r := sha256.New(), sha256.New()
	// Not the rules: the accounts, the files that say who they are, and
	// the agent's own drop-ins, which change when an account stops being
	// served. The drop-in directory's listing is left out too; each other
	// file in it is in.
	who := map[string]bool{"/etc/passwd": true, "/etc/group": true, table.Path: true, path.Clean(system.SudoersDir): true}
	own := path.Clean(system.SudoersDir) + "/" + SudoersPrefix
	put := func(kind, name string, content []byte) {
		rule := kind != "account" && !who[name] && !strings.HasPrefix(name, own)
		for _, s := range []string{kind, name, string(content)} {
			fmt.Fprintf(h, "%d:%s", len(s), s)
			if rule {
				fmt.Fprintf(r, "%d:%s", len(s), s)
			}
		}
	}
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	for _, name := range sorted {
		put("account", name, nil)
	}
	for _, program := range system.SudoPrograms {
		id, err := sys.SudoProgramID(program)
		if err != nil {
			return sum, rules, false, err
		}
		put("program", program, []byte(id))
	}
	keep = true
	for _, p := range sudoInputs {
		content, kind := readInput(sys, p)
		put(kind, p, content)
		if p == "/etc/nsswitch.conf" && len(nssServices(content, "sudoers")) > 0 {
			keep = false
		}
	}
	w := sudoersWalk{sys: sys, put: put, seen: map[string]bool{}}
	w.file(sudoersRoot)
	// The drop-in directory is read whether or not /etc/sudoers names it:
	// the agent's own rules are there.
	w.dir(system.SudoersDir)
	copy(sum[:], h.Sum(nil))
	copy(rules[:], r.Sum(nil))
	return sum, rules, keep && !w.unknown, nil
}

// readInput reads a host file for the fingerprint. A missing file is empty,
// and one that cannot be read is fingerprinted by the error, which does not
// change while the file stays unreadable.
func readInput(sys system.System, p string) (content []byte, kind string) {
	content, err := sys.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "missing"
	}
	if err != nil {
		return []byte(err.Error()), "unreadable"
	}
	return content, "file"
}

// sudoersWalk reads a sudoers file and every file and directory it
// includes, as sudo does: `@include` and `#include` name a file,
// `@includedir` and `#includedir` a directory whose files are read. A
// relative path is relative to the directory of the file that names it.
// Every file in an included directory is read, including those sudo skips
// (names with a dot or ending in ~): a stricter fingerprint, not a looser.
type sudoersWalk struct {
	sys     system.System
	put     func(kind, name string, content []byte)
	seen    map[string]bool
	unknown bool
}

func (w *sudoersWalk) file(p string) {
	p = path.Clean(p)
	if w.seen[p] {
		return
	}
	w.seen[p] = true
	content, kind := readInput(w.sys, p)
	w.put(kind, p, content)
	if kind != "file" {
		return
	}
	for line := range strings.SplitSeq(string(content), "\n") {
		directive, arg := includeDirective(line)
		if directive == "" {
			continue
		}
		target := includePath(arg)
		if strings.Contains(target, "%h") {
			// The path names the host; which file sudo reads cannot be
			// told without sudo's idea of the host's name.
			w.unknown = true
			continue
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(p), target)
		}
		if directive == "include" {
			w.file(target)
		} else {
			w.dir(target)
		}
	}
}

func (w *sudoersWalk) dir(d string) {
	d = path.Clean(d)
	if w.seen[d+"/"] {
		return
	}
	w.seen[d+"/"] = true
	names, err := w.sys.ListDir(d)
	if err != nil {
		w.put("unreadable", d+"/", []byte(err.Error()))
		return
	}
	w.put("dir", d, []byte(strconv.Itoa(len(names))+":"+strings.Join(names, "/")))
	for _, name := range names {
		w.file(path.Join(d, name))
	}
}

// includeDirective returns "include" or "includedir" and its argument for
// a line that is one, and "" for any other line.
func includeDirective(line string) (directive, arg string) {
	line = strings.TrimSpace(line)
	for _, d := range []string{"@includedir", "#includedir", "@include", "#include"} {
		rest, ok := strings.CutPrefix(line, d)
		if ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
			return d[1:], strings.TrimSpace(rest)
		}
	}
	return "", ""
}

// includePath reads the path of an include directive: either a quoted
// string, with backslash escapes, or the rest of the line.
func includePath(arg string) string {
	if !strings.HasPrefix(arg, `"`) {
		return arg
	}
	var b strings.Builder
	for i := 1; i < len(arg); i++ {
		switch c := arg[i]; {
		case c == '\\' && i+1 < len(arg):
			i++
			b.WriteByte(arg[i])
		case c == '"':
			return b.String()
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
