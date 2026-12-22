// Package fakesystem is a system.System in memory, for tests of the code
// that decides what to do to a host. It records every change in order, can
// fail any change, and can crash in place of any change so that a test can
// restart the agent from what was left.
package fakesystem

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/authkeys/table"
)

// Crash is what Fake panics with in place of the change CrashAt names.
type Crash struct{ Op string }

// Fake is a host in memory. The zero value is a host with no files, no
// classic sudo and no processes; set the fields before use.
type Fake struct {
	// Files holds every file by host path: the local account files,
	// /etc/shells, the table, the keys files and the sudo drop-ins.
	Files map[string][]byte

	// OtherPasswd and OtherGroup are the lines a name service other than
	// the files and the agent's module answers with.
	OtherPasswd, OtherGroup []string

	// Classic is whether the active sudo is classic sudo.
	Classic bool

	// TailscaleSSHOn and TailscaleSSHErr are what TailscaleSSH answers.
	TailscaleSSHOn  bool
	TailscaleSSHErr error

	// SudoRules holds, by account name, the rules that sudo -l lists for
	// it besides the drop-in the agent wrote, as sudo lists them.
	SudoRules map[string][]string

	// SudoFails holds, by account name, the exit status of a sudo -l that
	// fails and prints nothing.
	SudoFails map[string]int

	// SudoBuild stands for the content of the host's sudo program:
	// changing it is installing another build. SudoAsked counts the
	// SudoList calls, for every program.
	SudoBuild string
	SudoAsked int

	// Later holds, by NSS service, the passwd and group lines of a source
	// that /etc/nsswitch.conf lists after the agent's module: plain
	// getent does not show them, `getent -s <service>` does.
	Later map[string]Lines

	// Homes holds the homes that exist, by path, with their owner.
	Homes map[string]uint32

	// Running holds the UIDs that have processes, and Stubborn those whose
	// processes outlive EndSessions. Scheduled holds those with scheduled
	// work: a crontab, at jobs or linger.
	Running, Stubborn, Scheduled map[uint32]bool

	// Meta holds the owner and mode of each file of Files that the
	// methods for secrets, homes and views wrote, by host path.
	Meta map[string]Meta

	// Links holds host paths that are symbolic links. WriteUnder,
	// RemoveUnder and ReadUnder refuse a path through one, as the real
	// host does.
	Links map[string]bool

	// Procs are the processes that GIDHolders looks through and Kill
	// ends.
	Procs []Proc

	// Folders holds the shared folders that exist, by host path, as they
	// are set. Mounts holds the mount points, and Missing the directories
	// that are not there. EnsureSharedFolder refuses a path through one of
	// Links, as the real host does.
	Folders map[string]system.SharedFolder
	Mounts  map[string]bool
	Missing map[string]bool

	// Ops lists the changes made, in order, as "replace <path>", "remove
	// <path>", "sudoers <name>", "unsudoers <name>", "home <path>",
	// "adminhome <path>", "gpasswd -a <name> <group>", "gpasswd -d <name>
	// <group>", "end <uid>", "unschedule <uid>", "secret <name>",
	// "unsecret <name>", "kill <pid>", "write <path>", "unwrite <path>",
	// "view <name>", "unlink <home>", "dropin <unit> <secret>", "undropin
	// <unit> <secret>", "daemon-reload", "restart <unit>", "edit <path>"
	// and "folder <path>".
	Ops []string

	// CrashAt, when not 0, makes the change numbered CrashAt (counting
	// from 1) panic with Crash instead of being made.
	CrashAt int

	// Fail makes a change whose description starts with a key fail with
	// the error, unmade.
	Fail map[string]error

	// After, when set, is called after each change that was made.
	After func(f *Fake, op string)

	changes int

	// setup is what system.Setup reads and changes.
	setup

	// services is what system.Systemd reads and changes.
	services

	// nfs is what system.NFS reads and changes.
	nfs
}

var _ system.System = (*Fake)(nil)

// New returns a host with local files for root and lou, the given extra
// lines of /etc/passwd and /etc/group, /etc/shells, and classic sudo.
func New() *Fake {
	return &Fake{
		Files: map[string][]byte{
			"/etc/passwd":  []byte("root:x:0:0:root:/root:/bin/bash\nlou:x:1000:1000:Lou:/home/lou:/bin/bash\n"),
			"/etc/group":   []byte("root:x:0:\nsudo:x:27:lou\nlou:x:1000:\ndocker:x:999:lou\n"),
			"/etc/gshadow": []byte("root:*::\nsudo:*::lou\nlou:!::\ndocker:!::lou\n"),
			"/etc/shells":  []byte("# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/zsh\n"),
		},
		Classic:   true,
		Folders:   map[string]system.SharedFolder{},
		Mounts:    map[string]bool{},
		Missing:   map[string]bool{},
		Meta:      map[string]Meta{},
		Links:     map[string]bool{},
		Homes:     map[string]uint32{"/home/lou": 1000},
		Running:   map[uint32]bool{},
		Stubborn:  map[uint32]bool{},
		Scheduled: map[uint32]bool{},
	}
}

// change runs one change: it is counted, may crash or fail, and is
// recorded.
func (f *Fake) change(op string, do func()) error {
	f.changes++
	if f.CrashAt != 0 && f.changes == f.CrashAt {
		panic(Crash{Op: op})
	}
	for prefix, err := range f.Fail {
		if strings.HasPrefix(op, prefix) {
			return fmt.Errorf("%s: %w", op, err)
		}
	}
	do()
	f.Ops = append(f.Ops, op)
	if f.After != nil {
		f.After(f, op)
	}
	return nil
}

// Changes returns how many changes have been asked for, made or not.
func (f *Fake) Changes() int { return f.changes }

// ReadFile returns a file.
func (f *Fake) ReadFile(p string) ([]byte, error) {
	b, ok := f.Files[p]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
	}
	return slices.Clone(b), nil
}

// ListDir lists the names directly in dir, as os.ReadDir does: its files,
// its directories, and the directories that files further down imply.
func (f *Fake) ListDir(dir string) ([]string, error) {
	var names []string
	add := func(p string) {
		rel, ok := strings.CutPrefix(p, dir+"/")
		if !ok || rel == "" {
			return
		}
		name, _, _ := strings.Cut(rel, "/")
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for p := range f.Files {
		add(p)
	}
	for p := range f.Dirs {
		add(p)
	}
	slices.Sort(names)
	return names, nil
}

// ReplaceFile replaces a file.
func (f *Fake) ReplaceFile(dir, name string, content []byte) error {
	p := path.Join(dir, name)
	return f.change("replace "+p, func() { f.Files[p] = slices.Clone(content) })
}

// EditShadowFile replaces a file with what edit makes of it, recorded as
// "edit <path>" when the content changes.
func (f *Fake) EditShadowFile(p string, edit func([]byte) ([]byte, error)) error {
	old := f.Files[p]
	next, err := edit(slices.Clone(old))
	if err != nil {
		return err
	}
	if string(next) == string(old) {
		return nil
	}
	return f.change("edit "+p, func() { f.Files[p] = slices.Clone(next) })
}

// EnsureSharedFolder makes or sets a shared folder as the real host does,
// recorded as "folder <path>" when it changes.
func (f *Fake) EnsureSharedFolder(sf system.SharedFolder) (system.FolderResult, error) {
	if sf.NeedsMount != "" && !f.Mounts[sf.NeedsMount] {
		return system.FolderUnchanged, fmt.Errorf("%s %w", sf.NeedsMount, system.ErrNotMounted)
	}
	for dir := sf.Path; dir != "/"; dir = path.Dir(dir) {
		if f.Links[dir] {
			return system.FolderUnchanged, fmt.Errorf("%s %w", dir, system.ErrFolderLink)
		}
		if f.Missing[dir] && dir != sf.Path {
			return system.FolderUnchanged, fmt.Errorf("%s %w", dir, system.ErrNoParent)
		}
	}
	had, ok := f.Folders[sf.Path]
	if ok && !f.Missing[sf.Path] && had == sf {
		return system.FolderUnchanged, nil
	}
	result := system.FolderFixed
	if !ok || f.Missing[sf.Path] {
		result = system.FolderCreated
	}
	return result, f.change("folder "+sf.Path, func() {
		delete(f.Missing, sf.Path)
		f.Folders[sf.Path] = sf
	})
}

// RemoveFile removes a file.
func (f *Fake) RemoveFile(dir, name string) error {
	// rootfile.Remove refuses a name that starts with a dot, which is a
	// file still being written.
	if strings.HasPrefix(name, ".") || strings.Contains(name, "/") {
		return fmt.Errorf("fakesystem: not a plain file name: %q", name)
	}
	p := path.Join(dir, name)
	return f.change("remove "+p, func() { delete(f.Files, p) })
}

// InstallSudoers installs a drop-in. A rule that `visudo` would refuse is
// one that Fail names.
func (f *Fake) InstallSudoers(name string, content []byte) error {
	return f.change("sudoers "+name, func() { f.Files[path.Join(system.SudoersDir, name)] = slices.Clone(content) })
}

// RemoveSudoers removes a drop-in.
func (f *Fake) RemoveSudoers(name string) error {
	return f.change("unsudoers "+name, func() { delete(f.Files, path.Join(system.SudoersDir, name)) })
}

// SudoIsClassic returns Classic.
func (f *Fake) SudoIsClassic() (bool, error) { return f.Classic, nil }

// TailscaleSSH answers with TailscaleSSHOn and TailscaleSSHErr.
func (f *Fake) TailscaleSSH() (bool, error) { return f.TailscaleSSHOn, f.TailscaleSSHErr }

// SudoProgramID names SudoBuild for the program sudo, which is the only
// one the fake has.
func (f *Fake) SudoProgramID(program string) (string, error) {
	if program != "sudo" {
		return "", nil
	}
	return "/usr/bin/sudo " + f.SudoBuild + "\n", nil
}

// Lines are the lines of the passwd and the group database of one source.
type Lines struct{ Passwd, Group []string }

// SudoList answers as classic sudo does. For the program sudo it lists the
// rule of the agent's drop-in for name, if there is one, and SudoRules; for
// another, what OtherSudo holds. sudo.ws is classic sudo under its own name
// and reads the same sudoers files, so it lists the agent's drop-in too.
func (f *Fake) SudoList(program, name string) ([]byte, int, bool, error) {
	f.SudoAsked++
	if status, ok := f.SudoFails[name]; ok && program == "sudo" {
		return nil, status, true, nil
	}
	var rules []string
	if program != "sudo" {
		other, ok := f.OtherSudo[program]
		if ok && f.SudoCannotRun[program] {
			return nil, 1, true, nil
		}
		if !ok {
			return nil, 0, false, nil
		}
		if program == "sudo.ws" {
			if b, ok := f.Files[path.Join(system.SudoersDir, "bunkhouse-"+name)]; ok {
				rule, _ := strings.CutPrefix(strings.TrimSpace(string(b)), name+" ALL=(ALL:ALL) ")
				rules = append(rules, "(ALL : ALL) "+rule)
			}
		}
		rules = append(rules, other[name]...)
	} else {
		if b, ok := f.Files[path.Join(system.SudoersDir, "bunkhouse-"+name)]; ok {
			rule, _ := strings.CutPrefix(strings.TrimSpace(string(b)), name+" ALL=(ALL:ALL) ")
			rules = append(rules, "(ALL : ALL) "+rule)
		}
		rules = append(rules, f.SudoRules[name]...)
	}
	if len(rules) == 0 {
		return []byte("User " + name + " is not allowed to run sudo on fake.\n"), 0, true, nil
	}
	out := "Matching Defaults entries for " + name + " on fake:\n    env_reset\n\nUser " + name + " may run the following commands on fake:\n"
	for _, r := range rules {
		out += "    " + r + "\n"
	}
	return []byte(out), 0, true, nil
}

// Getent answers from /etc/passwd and /etc/group for the files service, and
// for every service from those, then the table as the agent's module would,
// then the other service's lines. A service of Later answers with its own
// lines, and any other with none.
func (f *Fake) Getent(db, service string, keys ...string) ([]string, error) {
	file := "/etc/" + db
	var lines []string
	for line := range strings.SplitSeq(string(f.Files[file]), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	if service == "" {
		lines = append(lines, f.module(db)...)
		if db == "passwd" {
			lines = append(lines, f.OtherPasswd...)
		} else {
			lines = append(lines, f.OtherGroup...)
		}
	} else if later, ok := f.Later[service]; ok {
		lines = later.Passwd
		if db == "group" {
			lines = later.Group
		}
	} else if service != "files" {
		// A source with nothing in it, as one whose library is missing.
		lines = nil
	}
	if len(keys) == 0 {
		return lines, nil
	}
	var out []string
	for _, line := range lines {
		fields := strings.Split(line, ":")
		if len(fields) > 2 && (slices.Contains(keys, fields[0]) || slices.Contains(keys, fields[2])) {
			out = append(out, line)
		}
	}
	return out, nil
}

// module returns the entries of the table as getent prints them.
func (f *Fake) module(db string) []string {
	b, ok := f.Files[table.Path]
	if !ok {
		return nil
	}
	t, err := table.Parse(b)
	if err != nil {
		return nil
	}
	var lines []string
	if db == "passwd" {
		accounts, _ := t.Accounts()
		for _, a := range accounts {
			lines = append(lines, fmt.Sprintf("%s:*:%d:%d:%s:%s:%s", a.Name, a.UID, a.GID, a.Gecos, a.Home, a.Shell))
		}
		return lines
	}
	groups, _ := t.Groups()
	for _, g := range groups {
		lines = append(lines, fmt.Sprintf("%s:*:%d:%s", g.Name, g.GID, strings.Join(g.Members, ",")))
	}
	return lines
}

// CreateHome records a home unless one is at the path. Like the real
// host, it refuses one there that another UID owns.
func (f *Fake) CreateHome(home string, uid, gid uint32) (bool, error) {
	if owner, ok := f.Homes[home]; ok {
		if owner != uid {
			return false, fmt.Errorf("fakesystem: %s belongs to UID %d, not %d: %w", home, owner, uid, system.ErrNotHome)
		}
		return false, nil
	}
	if err := f.change("home "+home, func() { f.Homes[home] = uid }); err != nil {
		return false, err
	}
	return true, nil
}

// CreateAdminHome records an admin home unless one is at the path. Like
// the real host, it refuses a path that is not directly in
// system.AdminHomesDir.
func (f *Fake) CreateAdminHome(home string, uid, gid uint32) (bool, error) {
	if path.Dir(home) != system.AdminHomesDir || path.Base(home) == "" || strings.HasPrefix(path.Base(home), ".") {
		return false, fmt.Errorf("fakesystem: not an admin home: %q", home)
	}
	if _, ok := f.Homes[home]; ok {
		return false, nil
	}
	if err := f.change("adminhome "+home, func() { f.Homes[home] = uid }); err != nil {
		return false, err
	}
	return true, nil
}

// AddGroupMember adds name to the group in /etc/group and /etc/gshadow, as
// gpasswd -a does: it fails, unmade, when /etc/group does not have the group
// or name does not resolve, and adds a member once.
func (f *Fake) AddGroupMember(group, name string) error {
	if !f.hasGroup(group) {
		return fmt.Errorf("fakesystem: group %q does not exist in /etc/group", group)
	}
	if lines, _ := f.Getent("passwd", "", name); len(lines) == 0 {
		return fmt.Errorf("fakesystem: user %q does not exist", name)
	}
	return f.change("gpasswd -a "+name+" "+group, func() {
		f.editMembers(group, func(m []string) []string {
			if !slices.Contains(m, name) {
				m = append(m, name)
			}
			return m
		})
	})
}

// RemoveGroupMember removes name from the group in /etc/group and
// /etc/gshadow, as gpasswd -d does: it fails, unmade, when neither lists it.
func (f *Fake) RemoveGroupMember(group, name string) error {
	listed := false
	for _, file := range []string{"/etc/group", "/etc/gshadow"} {
		for line := range strings.SplitSeq(string(f.Files[file]), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) == 4 && fields[0] == group && slices.Contains(strings.Split(fields[3], ","), name) {
				listed = true
			}
		}
	}
	if !listed {
		return fmt.Errorf("fakesystem: user %q is not a member of %q", name, group)
	}
	return f.change("gpasswd -d "+name+" "+group, func() {
		f.editMembers(group, func(m []string) []string {
			return slices.DeleteFunc(m, func(s string) bool { return s == name })
		})
	})
}

func (f *Fake) hasGroup(group string) bool {
	for line := range strings.SplitSeq(string(f.Files["/etc/group"]), "\n") {
		if name, _, _ := strings.Cut(line, ":"); name == group {
			return true
		}
	}
	return false
}

// editMembers changes the members field of every line of group in
// /etc/group and /etc/gshadow.
func (f *Fake) editMembers(group string, edit func([]string) []string) {
	for _, file := range []string{"/etc/group", "/etc/gshadow"} {
		b, ok := f.Files[file]
		if !ok {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			fields := strings.Split(line, ":")
			if len(fields) != 4 || fields[0] != group {
				continue
			}
			var members []string
			if fields[3] != "" {
				members = strings.Split(fields[3], ",")
			}
			fields[3] = strings.Join(edit(members), ",")
			lines[i] = strings.Join(fields, ":")
		}
		f.Files[file] = []byte(strings.Join(lines, "\n"))
	}
}

// EndScheduled ends the UID's scheduled work, a change only when it has
// some.
func (f *Fake) EndScheduled(uid uint32, _ string) error {
	if !f.Scheduled[uid] {
		return nil
	}
	return f.change("unschedule "+strconv.FormatUint(uint64(uid), 10), func() { delete(f.Scheduled, uid) })
}

// EndSessions ends the UID's processes, unless they are stubborn.
func (f *Fake) EndSessions(uid uint32) (bool, error) {
	err := f.change("end "+strconv.FormatUint(uint64(uid), 10), func() {
		if !f.Stubborn[uid] {
			delete(f.Running, uid)
		}
	})
	if err != nil {
		return true, err
	}
	return f.Running[uid], nil
}
