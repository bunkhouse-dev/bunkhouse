package fakesystem

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"bunkhouse.io/internal/agent/system"
)

// The parts of Fake that system.Setup reads and changes. They are kept apart
// from the fields of Fake so that the zero value of each means what a fresh
// host has: systemd running, no unit, no directory.
type setup struct {
	// Dirs holds the directories that exist, by host path, with their
	// mode.
	Dirs map[string]fs.FileMode

	// Modes holds the mode of each file in Files that WriteFile wrote; any
	// other file has mode 0644.
	Modes map[string]fs.FileMode

	// Owners holds the owner of a file or directory that is not root's.
	Owners map[string]uint32

	// Links holds the symbolic links, by host path, with their target.
	Links map[string]string

	// Units holds the systemd units that were enabled or started, by
	// name.
	Units map[string]*Unit

	// NoSystemd makes Systemctl fail as on a host that systemd does not
	// run.
	NoSystemd bool

	// SSHDCheck, when set, is what `sshd -t` says of the configuration
	// in Files: "" when it passes, else the error sshd prints.
	SSHDCheck func(f *Fake) string

	// Alts holds the alternatives groups, by name.
	Alts map[string]*Alt

	// Packages holds dpkg's status of each package it knows, by name:
	// "ii" or "rc".
	Packages map[string]string

	// Installable holds the packages that InstallPackage can install,
	// each with what installing it does beside marking it "ii".
	Installable map[string]func(f *Fake)

	// Uninstall holds, by package, what removing it does beside its
	// status.
	Uninstall map[string]func(f *Fake)

	// SELinux makes the host one with SELinux enabled, whose policy
	// holds the modules in SELinuxModules.
	SELinux        bool
	SELinuxModules []string

	// Relabeled holds each path that Relabel gave its label to with
	// SELinux enabled, in order, with "-R " before it for a recursive
	// one.
	Relabeled []string

	// OtherSudo holds, for the sudo programs other than sudo (sudo.ws
	// and sudo-rs), the rules that `-l -U` lists for each account name.
	// A program that is not in it is not installed.
	OtherSudo map[string]map[string][]string

	// SudoCannotRun holds the sudo programs that run and answer nothing,
	// with status 1, as sudo-rs does inside the agent's service, which
	// sets no_new_privs.
	SudoCannotRun map[string]bool

	// SudoersRefused holds, by the path of a visudo, what it says when it
	// refuses the host's sudo rules. A visudo not in it passes them.
	SudoersRefused map[string]string
}

// Alt is an alternatives group: its mode, "auto" or "manual", the path it
// points at, and its alternatives with their priority and the visudo that
// goes with each.
type Alt struct {
	Mode    string
	Value   string
	Choices []AltChoice
}

// AltChoice is one alternative of a group.
type AltChoice struct {
	Path     string
	Priority int
	Visudo   string
}

// best is the alternative with the highest priority.
func (a *Alt) best() string {
	best := AltChoice{Priority: -1 << 31}
	for _, c := range a.Choices {
		if c.Priority > best.Priority {
			best = c
		}
	}
	return best.Path
}

// Unit is the state of a systemd unit.
type Unit struct {
	Enabled, Active bool

	// Failed is a unit that systemd gave up on: is-failed answers 0, and
	// a start or reset-failed clears it.
	Failed bool

	// Starts counts how often it was started or restarted.
	Starts int
}

var _ system.Setup = (*Fake)(nil)

// Stat describes a file, a directory or a symbolic link.
func (f *Fake) Stat(p string) (system.FileInfo, error) {
	uid := f.Owners[p]
	if _, ok := f.Links[p]; ok {
		return system.FileInfo{Mode: fs.ModeSymlink | 0o777, UID: uid}, nil
	}
	if mode, ok := f.Dirs[p]; ok {
		return system.FileInfo{Mode: fs.ModeDir | mode, UID: uid}, nil
	}
	if _, ok := f.Files[p]; ok {
		mode, ok := f.Modes[p]
		if !ok {
			mode = 0o644
		}
		return system.FileInfo{Mode: mode, UID: uid}, nil
	}
	// A directory that a file below it implies, as WriteUnder makes one.
	for q := range f.Files {
		if strings.HasPrefix(q, p+"/") {
			return system.FileInfo{Mode: fs.ModeDir | 0o755, UID: uid}, nil
		}
	}
	return system.FileInfo{}, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
}

// WriteFile writes a file with its mode, given to root.
func (f *Fake) WriteFile(p string, content []byte, mode fs.FileMode) error {
	return f.change("write "+p, func() {
		f.Files[p] = slices.Clone(content)
		if f.Modes == nil {
			f.Modes = map[string]fs.FileMode{}
		}
		f.Modes[p] = mode.Perm()
		delete(f.Owners, p)
	})
}

// Remove removes a file, or an empty directory, as os.Remove does.
func (f *Fake) Remove(p string) error {
	if _, ok := f.Dirs[p]; ok {
		if names, _ := f.ListDir(p); len(names) > 0 {
			return &fs.PathError{Op: "remove", Path: p, Err: syscall.ENOTEMPTY}
		}
	}
	return f.change("remove "+p, func() {
		delete(f.Files, p)
		delete(f.Modes, p)
		delete(f.Links, p)
		delete(f.Dirs, p)
	})
}

// MakeDir makes a directory, or sets the mode of one, given to root.
func (f *Fake) MakeDir(p string, mode fs.FileMode) error {
	if _, ok := f.Files[p]; ok {
		return fmt.Errorf("fakesystem: %s is not a directory", p)
	}
	if _, ok := f.Links[p]; ok {
		return fmt.Errorf("fakesystem: %s is not a directory", p)
	}
	return f.change("mkdir "+p, func() {
		if f.Dirs == nil {
			f.Dirs = map[string]fs.FileMode{}
		}
		f.Dirs[p] = mode.Perm()
		delete(f.Owners, p)
	})
}

// RemoveAll removes a directory and everything below it.
func (f *Fake) RemoveAll(p string) error {
	return f.change("rmtree "+p, func() {
		under := func(q string) bool { return q == p || strings.HasPrefix(q, p+"/") }
		for q := range f.Files {
			if under(q) {
				delete(f.Files, q)
				delete(f.Modes, q)
			}
		}
		for q := range f.Dirs {
			if under(q) {
				delete(f.Dirs, q)
			}
		}
		for q := range f.Links {
			if under(q) {
				delete(f.Links, q)
			}
		}
	})
}

// AddSystemUser adds the account and its group to /etc/passwd and
// /etc/group, with the highest free ID below 1000 for both.
func (f *Fake) AddSystemUser(name string) error {
	used := map[string]bool{}
	for _, file := range []string{"/etc/passwd", "/etc/group"} {
		for line := range strings.SplitSeq(string(f.Files[file]), "\n") {
			if fields := strings.Split(line, ":"); len(fields) > 2 {
				if fields[0] == name {
					return fmt.Errorf("fakesystem: useradd: %s exists", name)
				}
				used[fields[2]] = true
			}
		}
	}
	id := 999
	for used[strconv.Itoa(id)] {
		id--
	}
	return f.change("useradd "+name, func() {
		f.Files["/etc/passwd"] = append(f.Files["/etc/passwd"],
			fmt.Sprintf("%s:x:%d:%d:Bunkhouse key lookup:/nonexistent:%s\n", name, id, id, system.NologinShell)...)
		f.Files["/etc/group"] = append(f.Files["/etc/group"], fmt.Sprintf("%s:x:%d:\n", name, id)...)
	})
}

// RemoveSystemUser removes the account and its group.
func (f *Fake) RemoveSystemUser(name string) error {
	return f.change("userdel "+name, func() {
		for _, file := range []string{"/etc/passwd", "/etc/group"} {
			var keep []string
			for line := range strings.SplitSeq(string(f.Files[file]), "\n") {
				if line != "" && !strings.HasPrefix(line, name+":") {
					keep = append(keep, line+"\n")
				}
			}
			f.Files[file] = []byte(strings.Join(keep, ""))
		}
	})
}

// SSHD answers `sshd -t` with SSHDCheck, and `sshd -T -C user=<name>,...`
// from a small model of sshd's configuration (see effective).
func (f *Fake) SSHD(args ...string) ([]byte, int, error) {
	switch {
	case len(args) == 1 && args[0] == "-t":
		if f.SSHDCheck != nil {
			if msg := f.SSHDCheck(f); msg != "" {
				return []byte(msg + "\n"), 255, nil
			}
		}
		return nil, 0, nil
	case len(args) == 3 && args[0] == "-T" && args[1] == "-C":
		user := ""
		for kv := range strings.SplitSeq(args[2], ",") {
			if v, ok := strings.CutPrefix(kv, "user="); ok {
				user = v
			}
		}
		if user == "" {
			return []byte("no user\n"), 255, nil
		}
		return []byte(f.effective(user)), 0, nil
	}
	return nil, 255, fmt.Errorf("fakesystem: sshd %s", strings.Join(args, " "))
}

// sshdDefaults are the values the model starts from, as `sshd -T` prints
// them on Debian.
var sshdDefaults = map[string]string{
	"authenticationmethods":     "any",
	"authorizedkeyscommand":     "none",
	"authorizedkeyscommanduser": "none",
	"authorizedkeysfile":        ".ssh/authorized_keys .ssh/authorized_keys2",
	"passwordauthentication":    "yes",
	"permitrootlogin":           "without-password",
	"pubkeyauthentication":      "yes",
	"trustedusercakeys":         "none",
}

// effective is the model: /etc/ssh/sshd_config and then the files of
// /etc/ssh/sshd_config.d whose names end in .conf, in order of name, as the
// Include line at the top of Debian's file reads them. Outside a Match block
// the first value of a keyword wins; inside the Match User blocks that apply
// to user, the first such value wins over the global one. A Match block ends
// at the next Match line or at the end of its file. Keywords are compared
// without regard to case.
func (f *Fake) effective(user string) string {
	files := []string{"/etc/ssh/sshd_config"}
	var dropins []string
	for p := range f.Files {
		if path.Dir(p) == "/etc/ssh/sshd_config.d" && strings.HasSuffix(p, ".conf") && !strings.HasPrefix(path.Base(p), ".") {
			dropins = append(dropins, p)
		}
	}
	slices.Sort(dropins)
	files = append(files, dropins...)

	global := map[string]string{}
	matched := map[string]string{}
	for _, file := range files {
		in, applies := false, false
		for line := range strings.SplitSeq(string(f.Files[file]), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			key, value := strings.ToLower(fields[0]), strings.Join(fields[1:], " ")
			if key == "match" {
				in = true
				applies = matchUser(fields[1:], user)
				continue
			}
			switch {
			case !in:
				if _, ok := global[key]; !ok {
					global[key] = value
				}
			case applies:
				if _, ok := matched[key]; !ok {
					matched[key] = value
				}
			}
		}
	}
	keys := slices.Sorted(func(yield func(string) bool) {
		for k := range sshdDefaults {
			if !yield(k) {
				return
			}
		}
	})
	var b strings.Builder
	for _, k := range keys {
		v := cmp.Or(matched[k], global[k], sshdDefaults[k])
		fmt.Fprintf(&b, "%s %s\n", k, v)
	}
	return b.String()
}

// matchUser reports whether `Match User <list>` or `Match all` applies to
// user. A negated pattern that matches makes the list fail, as in sshd.
func matchUser(criteria []string, user string) bool {
	if len(criteria) == 1 && strings.EqualFold(criteria[0], "all") {
		return true
	}
	if len(criteria) != 2 || !strings.EqualFold(criteria[0], "user") {
		return false
	}
	got := false
	for pattern := range strings.SplitSeq(criteria[1], ",") {
		negated := strings.HasPrefix(pattern, "!")
		pattern = strings.TrimPrefix(pattern, "!")
		if ok, _ := path.Match(pattern, user); ok {
			if negated {
				return false
			}
			got = true
		}
	}
	return got
}

// ReloadSSH records the reload.
func (f *Fake) ReloadSSH() error {
	return f.change("reload ssh", func() {})
}

// Systemctl acts on Units. A unit can be enabled only when its file is in
// /etc/systemd/system or /usr/lib/systemd/system. is-active, is-enabled and
// is-failed answer 0 or 3 and change nothing.
func (f *Fake) Systemctl(verb, unit string) (int, error) {
	if f.NoSystemd {
		return -1, errors.New("fakesystem: systemd is not running on this host")
	}
	if f.Units == nil {
		f.Units = map[string]*Unit{}
	}
	u := f.Units[unit]
	if u == nil {
		u = &Unit{}
	}
	_, inEtc := f.Files["/etc/systemd/system/"+unit]
	_, inLib := f.Files["/usr/lib/systemd/system/"+unit]
	known := inEtc || inLib
	answer := func(ok bool) int {
		if ok {
			return 0
		}
		return 3
	}
	switch verb {
	case "is-active":
		return answer(u.Active), nil
	case "is-enabled":
		return answer(u.Enabled), nil
	case "is-failed":
		return answer(u.Failed), nil
	case "daemon-reload":
		return 0, f.change("systemctl daemon-reload", func() {})
	}
	op := "systemctl " + verb + " " + unit
	status := 0
	err := f.change(op, func() {
		switch verb {
		case "enable":
			if !known {
				status = 1
				return
			}
			u.Enabled = true
		case "disable":
			u.Enabled = false
		case "start", "restart":
			if !known {
				status = 5
				return
			}
			u.Active, u.Failed = true, false
			u.Starts++
		case "stop":
			u.Active = false
		case "reset-failed":
			u.Failed = false
		default:
			status = 1
		}
		f.Units[unit] = u
	})
	return status, err
}

// Alternatives prints the group as update-alternatives --query does.
func (f *Fake) Alternatives(group string) ([]byte, bool, error) {
	a := f.Alts[group]
	if a == nil {
		return nil, false, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Name: %s\nLink: /usr/bin/%s\nSlaves:\n visudo /usr/sbin/visudo\nStatus: %s\nBest: %s\nValue: %s\n",
		group, group, a.Mode, a.best(), cmp.Or(a.Value, "none"))
	for _, c := range a.Choices {
		fmt.Fprintf(&b, "\nAlternative: %s\nPriority: %d\nSlaves:\n visudo %s\n", c.Path, c.Priority, c.Visudo)
	}
	return []byte(b.String()), true, nil
}

// SetAlternative sets the group to manual mode on path, or back to auto.
// The host's sudo is classic while the group sudo points at sudo.ws.
func (f *Fake) SetAlternative(group, p string) error {
	a := f.Alts[group]
	if a == nil {
		return fmt.Errorf("fakesystem: no alternatives for %s", group)
	}
	if p != "" && !slices.ContainsFunc(a.Choices, func(c AltChoice) bool { return c.Path == p }) {
		return fmt.Errorf("fakesystem: alternative %s for %s not registered", p, group)
	}
	op := "alternatives --set " + group + " " + p
	if p == "" {
		op = "alternatives --auto " + group
	}
	return f.change(op, func() {
		if p == "" {
			a.Mode, a.Value = "auto", a.best()
		} else {
			a.Mode, a.Value = "manual", p
		}
		f.syncSudo()
	})
}

// syncSudo makes Classic follow the group sudo, where there is one.
func (f *Fake) syncSudo() {
	if a := f.Alts["sudo"]; a != nil {
		f.Classic = a.Value == "/usr/bin/sudo.ws"
	}
}

// CheckSudoers answers from SudoersRefused.
func (f *Fake) CheckSudoers(visudo string) ([]byte, bool, error) {
	if msg, ok := f.SudoersRefused[visudo]; ok {
		return []byte(msg + "\n"), false, nil
	}
	return []byte("/etc/sudoers: parsed OK\n"), true, nil
}

// PackageState answers from Packages.
func (f *Fake) PackageState(name string) (string, error) { return f.Packages[name], nil }

// InstallPackage installs a package of Installable.
func (f *Fake) InstallPackage(name string) ([]byte, error) {
	install, ok := f.Installable[name]
	if !ok {
		return []byte("E: Unable to locate package " + name + "\n"), fmt.Errorf("fakesystem: apt-get install %s exited with status 100", name)
	}
	return nil, f.change("apt-get install "+name, func() {
		if f.Packages == nil {
			f.Packages = map[string]string{}
		}
		f.Packages[name] = "ii"
		install(f)
		f.syncSudo()
	})
}

// RemovePackage removes a package, leaving its configuration files unless
// purge.
func (f *Fake) RemovePackage(name string, purge bool) error {
	if f.Packages[name] != "ii" {
		return fmt.Errorf("fakesystem: dpkg: package %s is not installed", name)
	}
	op := "dpkg --remove "
	if purge {
		op = "dpkg --purge "
	}
	return f.change(op+name, func() {
		if purge {
			delete(f.Packages, name)
		} else {
			f.Packages[name] = "rc"
		}
		if u := f.Uninstall[name]; u != nil {
			u(f)
		}
		f.syncSudo()
	})
}

// SELinuxModule reports SELinux and whether SELinuxModules holds name.
func (f *Fake) SELinuxModule(name string) (bool, bool, error) {
	return f.SELinux, f.SELinux && slices.Contains(f.SELinuxModules, name), nil
}

// Relabel records path in Relabeled when SELinux is enabled.
func (f *Fake) Relabel(path string, recursive bool) error {
	if !f.SELinux {
		return nil
	}
	if recursive {
		path = "-R " + path
	}
	f.Relabeled = append(f.Relabeled, path)
	return nil
}
