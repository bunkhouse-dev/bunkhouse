package apply

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/bundle/outer"
)

// lookupBatch is how many keys one getent run asks for.
const lookupBatch = 200

// Lookups are the names and IDs that the agent might serve, which it asks
// every name service about.
type Lookups struct {
	Accounts []state.Binding
	Groups   []state.Binding
}

// LookupsFor returns the identities of a payload, of the admin accounts of
// its snapshot and of the bindings. Either p or s may be nil. C3, R9: the
// clash rule "covers admin account names as well".
func LookupsFor(p *outer.Payload, s *verify.Snapshot, b state.Bindings) Lookups {
	l := Lookups{Accounts: slices.Clone(b.Accounts), Groups: slices.Clone(b.Groups)}
	if p != nil {
		for _, a := range p.Accounts {
			l.Accounts = append(l.Accounts, state.Binding{Name: a.Username, ID: a.UID})
		}
		for _, g := range p.Groups {
			l.Groups = append(l.Groups, state.Binding{Name: g.Name, ID: g.GID})
		}
	}
	if s != nil {
		for _, a := range s.AdminAccounts {
			l.Accounts = append(l.Accounts, state.Binding{Name: a.Name, ID: a.UID})
		}
	}
	// Each account's private group has its name and its UID as GID, and
	// C3, condition 2, holds for it as for any managed group.
	l.Groups = append(l.Groups, l.Accounts...)
	l.Groups = append(l.Groups, state.Binding{Name: core.PeopleGroup, ID: core.PeopleGID})
	return l
}

// NSSModule is the agent's lookup module's service name in nsswitch.conf
// (C4, "Where it is listed").
const NSSModule = "bunkhouse"

// nssServices returns the services that /etc/nsswitch.conf lists for db,
// other than files and the agent's module, in order.
func nssServices(conf []byte, db string) []string {
	var out []string
	for line := range strings.SplitSeq(string(conf), "\n") {
		line, _, _ = strings.Cut(line, "#")
		name, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != db {
			continue
		}
		depth := 0
		for _, w := range strings.Fields(rest) {
			// An action such as [NOTFOUND=return] is not a service.
			if strings.HasPrefix(w, "[") {
				depth++
			}
			if depth == 0 && w != "files" && w != NSSModule && !slices.Contains(out, w) {
				out = append(out, w)
			}
			if strings.HasSuffix(w, "]") && depth > 0 {
				depth--
			}
		}
	}
	return out
}

// GatherFacts reads the host's own facts for resolution.
//
// C3, Host safety conditions: "A local entry is told from a served one by
// comparing getent -s files with plain getent." Every entry of the files is
// local. An entry that plain getent gives for one of the lookups is local
// too, unless it is exactly an entry of the table the agent wrote, which is
// the agent's own module answering. "Conditions 5 and 6 read /etc/gshadow as
// well as /etc/group: group administrators, group passwords, and members
// listed only there."
//
// A source that lists an entry the agent also serves, and comes after the
// agent's module in the host's order, is not seen this way: getent stops at
// the module's answer. So each source that nsswitch.conf lists, other than
// files and the module, is asked on its own as well: condition 2 holds
// "from any other NSS source on the host".
//
// Condition 3 is checked as C3 says: every program of system.SudoPrograms
// that the host has is asked `-l -U <name>` for every account of the table
// on disk, and the rules it lists must be exactly the rule of the agent's
// drop-in for the account, or none. Each difference is a fact to report.
// sudo is asked only when memo cannot answer (SudoMemo); a nil memo asks on
// every call.
//
// The groups the host's sudo rules name, for R3's fourth check, are read
// from the sudoers files on every call (sudoersGroups).
func GatherFacts(sys system.System, l Lookups, memo *SudoMemo) (core.Facts, error) {
	var f core.Facts
	users := map[string]bool{}
	addUser := func(line string) {
		name, id, ok := entry(line)
		if !ok || users[name+":"+id] {
			return
		}
		uid, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return
		}
		users[name+":"+id] = true
		f.Users = append(f.Users, core.LocalUser{Name: name, UID: uint32(uid)})
	}
	groups := map[string]int{}
	addGroup := func(line string) {
		name, id, ok := entry(line)
		if !ok {
			return
		}
		gid, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return
		}
		members := splitMembers(field(line, 3))
		if i, seen := groups[name+":"+id]; seen {
			f.Groups[i].Members = append(f.Groups[i].Members, members...)
			return
		}
		groups[name+":"+id] = len(f.Groups)
		f.Groups = append(f.Groups, core.LocalGroup{Name: name, GID: uint32(gid), Members: members})
	}

	lines, err := sys.Getent("passwd", "files")
	if err != nil {
		return core.Facts{}, err
	}
	for _, line := range lines {
		addUser(line)
	}
	if lines, err = sys.Getent("group", "files"); err != nil {
		return core.Facts{}, err
	}
	for _, line := range lines {
		addGroup(line)
	}

	// /etc/gshadow: name:password:administrators:members.
	shadow, err := sys.ReadFile("/etc/gshadow")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return core.Facts{}, err
	}
	for line := range strings.SplitSeq(string(shadow), "\n") {
		name := field(line, 0)
		if name == "" {
			continue
		}
		listed := append(splitMembers(field(line, 2)), splitMembers(field(line, 3))...)
		found := false
		for i := range f.Groups {
			if f.Groups[i].Name == name {
				f.Groups[i].Members = append(f.Groups[i].Members, listed...)
				found = true
			}
		}
		if !found && len(listed) > 0 {
			// Members of a group the files do not have: the names
			// still clash. GID 0 is root's, which is local anyway.
			f.Groups = append(f.Groups, core.LocalGroup{Name: name, Members: listed})
		}
	}

	ours, err := ownTable(sys)
	if err != nil {
		return core.Facts{}, err
	}
	conf, err := sys.ReadFile("/etc/nsswitch.conf")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return core.Facts{}, err
	}
	for _, q := range []struct {
		db   string
		ids  []state.Binding
		add  func(string)
		ours map[string]bool
	}{
		{"passwd", l.Accounts, addUser, ours.accounts},
		{"group", l.Groups, addGroup, ours.groups},
	} {
		var keys []string
		seen := map[string]bool{}
		for _, b := range q.ids {
			for _, k := range []string{b.Name, strconv.FormatInt(b.ID, 10)} {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
		}
		services := append([]string{""}, nssServices(conf, q.db)...)
		for _, service := range services {
			for batch := range slices.Chunk(keys, lookupBatch) {
				lines, err := sys.Getent(q.db, service, batch...)
				if err != nil {
					return core.Facts{}, err
				}
				for _, line := range lines {
					name, id, ok := entry(line)
					// Only plain getent can give the module's own
					// answer.
					if ok && (service != "" || !q.ours[name+":"+id]) {
						q.add(line)
					}
				}
			}
		}
	}

	f.SudoAsked = ours.names
	if f.Sudo, f.SudoDenied, err = memo.check(sys, ours.names); err != nil {
		return core.Facts{}, err
	}
	f.SudoersGroups, f.SudoersUnknown = SudoersGroups(sys)

	// C3, condition 1, checked on every run.
	for _, sub := range []struct {
		file string
		list *[]core.IDRange
	}{{"/etc/subuid", &f.SubUIDs}, {"/etc/subgid", &f.SubGIDs}} {
		b, err := sys.ReadFile(sub.file)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return core.Facts{}, err
		}
		ranges, bad := core.ParseSubIDs(b)
		*sub.list = ranges
		for _, n := range bad {
			f.Reports = append(f.Reports, fmt.Sprintf("%s, line %d: not name:start:count, so it gives no range", sub.file, n))
		}
	}

	// C3, condition 8, checked on every run. Resolution reads it on a
	// protected host only.
	if on, err := sys.TailscaleSSH(); err != nil {
		f.TailscaleSSH = "cannot tell whether Tailscale SSH is on: " + err.Error()
	} else if on {
		f.TailscaleSSH = "Tailscale SSH is on"
	}

	text, err := sys.ReadFile("/etc/shells")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return core.Facts{}, err
	}
	for line := range strings.SplitSeq(string(text), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "/") {
			f.Shells = append(f.Shells, line)
		}
	}
	return f, nil
}

// sudoFacts asks every installed sudo program about each name, and
// returns what differs from the agent's drop-ins, and the names it differs
// for.
func sudoFacts(sys system.System, names []string) (faults, denied []string, err error) {
	// answered holds the names some program answered for. A program that
	// cannot answer is no fault for a name another one answered for: they
	// read the same sudoers files. sudo-rs cannot run at all inside the
	// agent's service, which sets no_new_privs.
	answered := map[string]bool{}
	unanswered := map[string][]string{}
	for _, program := range system.SudoPrograms {
		for _, name := range names {
			out, status, installed, err := sys.SudoList(program, name)
			if err != nil {
				return nil, nil, err
			}
			if !installed {
				break
			}
			want, err := sys.ReadFile(system.SudoersDir + "/" + SudoersPrefix + name)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, nil, err
			}
			wantRules, ok := listedRule(want, name)
			if !ok {
				faults = append(faults, fmt.Sprintf("%s: the sudo drop-in %s%s is not one the agent writes", name, SudoersPrefix, name))
				denied = append(denied, name)
				continue
			}
			rules, ok := sudoAnswer(out, name)
			switch {
			case status != 0 || !ok:
				unanswered[name] = append(unanswered[name], fmt.Sprintf("%s: %s -l -U could not tell what sudo grants it (status %d)", name, program, status))
				continue
			case program == "sudo-rs" && len(rules) == 0:
				// sudo-rs drops a rule with NOTAFTER as a syntax error
				// (spike S1), so beside classic sudo on Ubuntu 26.04 it
				// grants nothing for the agent's rule, which is no grant
				// beyond it.
			case !slices.Equal(rules, wantRules):
				faults = append(faults, fmt.Sprintf("%s: %s grants it %q, and the agent wrote %q", name, program, rules, wantRules))
				denied = append(denied, name)
			}
			answered[name] = true
		}
	}
	for _, name := range names {
		if !answered[name] {
			faults = append(faults, unanswered[name]...)
		}
	}
	return faults, denied, nil
}

// faultNames returns the names that faults are about, each once: every
// account with a fault of condition 3 is skipped in the run that has it.
func faultNames(faults []string) []string {
	var names []string
	for _, f := range faults {
		if name, _, ok := strings.Cut(f, ": "); ok && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// listedRule returns the rule line that sudo -l lists for the drop-in the
// agent writes for name (sudoContent), none for no drop-in, and false for
// one the agent does not write.
func listedRule(dropIn []byte, name string) ([]string, bool) {
	if dropIn == nil {
		return nil, true
	}
	line, ok := strings.CutSuffix(string(dropIn), "\n")
	if !ok || strings.Contains(line, "\n") {
		return nil, false
	}
	rest, ok := strings.CutPrefix(line, name+" ALL=(ALL:ALL) NOTAFTER=")
	if !ok || !strings.HasSuffix(rest, " NOPASSWD: ALL") {
		return nil, false
	}
	return []string{"(ALL : ALL) NOTAFTER=" + rest}, true
}

// sudoAnswer reads what `sudo -l -U name` printed: the rules it lists, and
// whether it is an answer at all.
func sudoAnswer(out []byte, name string) ([]string, bool) {
	var rules []string
	answered, listing := false, false
	for line := range strings.SplitSeq(string(out), "\n") {
		switch {
		case strings.HasPrefix(line, "User "+name+" is not allowed to run sudo on "):
			answered = true
		case strings.HasPrefix(line, "User "+name+" may run the following commands on "):
			answered, listing = true, true
		case listing && strings.HasPrefix(line, " "):
			rules = append(rules, strings.TrimSpace(line))
		case listing:
			listing = false
		}
	}
	return rules, answered
}

// own is the names and IDs of the table on disk, as "name:id", and the
// names of its accounts.
type own struct {
	accounts, groups map[string]bool
	names            []string
}

// ownTable reads the table the agent wrote. A table that is missing or does
// not parse holds nothing: the module serves nothing from such a file (C4,
// "A reader that cannot trust a file serves nothing from it").
func ownTable(sys system.System) (own, error) {
	o := own{accounts: map[string]bool{}, groups: map[string]bool{}}
	t, err := readTable(sys)
	if err != nil || t == nil {
		return o, err
	}
	for _, a := range t.Accounts {
		o.accounts[a.Name+":"+strconv.FormatUint(uint64(a.UID), 10)] = true
		o.names = append(o.names, a.Name)
	}
	for _, g := range t.Groups {
		o.groups[g.Name+":"+strconv.FormatUint(uint64(g.GID), 10)] = true
	}
	return o, nil
}

// readTable returns the table on disk, nil when there is none, and an empty
// table when the file does not parse.
func readTable(sys system.System) (*state.Table, error) {
	b, err := sys.ReadFile(table.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := &state.Table{}
	parsed, err := table.Parse(b)
	if err != nil {
		return t, nil
	}
	accounts, err := parsed.Accounts()
	if err != nil {
		return t, nil
	}
	groups, err := parsed.Groups()
	if err != nil {
		return t, nil
	}
	for _, a := range accounts {
		t.Accounts = append(t.Accounts, state.Account{Name: a.Name, UID: a.UID, GID: a.GID, Gecos: a.Gecos, Home: a.Home,
			Shell: a.Shell, Login: a.Login, Locked: a.Shell == core.LockedShell})
	}
	for _, g := range groups {
		t.Groups = append(t.Groups, state.Group{Name: g.Name, GID: g.GID, Members: g.Members})
	}
	return t, nil
}

// entry returns the name and the ID of a passwd or group line.
func entry(line string) (name, id string, ok bool) {
	name, id = field(line, 0), field(line, 2)
	return name, id, name != "" && id != ""
}

// field returns the field numbered i, counting from 0, of a line of colon
// separated fields.
func field(line string, i int) string {
	fields := strings.Split(line, ":")
	if i >= len(fields) {
		return ""
	}
	return fields[i]
}

func splitMembers(s string) []string {
	var out []string
	for m := range strings.SplitSeq(s, ",") {
		if m = strings.TrimSpace(m); m != "" {
			out = append(out, m)
		}
	}
	return out
}
