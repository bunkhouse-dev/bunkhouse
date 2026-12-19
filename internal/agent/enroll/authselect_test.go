package enroll_test

import (
	"encoding/json"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/session"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
)

// The lines of authselect's own templates that matter here, as RHEL 9's
// authselect 1.2 (minimal, sssd) and RHEL 10's 1.5 (local, sssd) ship them.
const (
	minimalNsswitch = `aliases:    files                                       {exclude if "with-custom-aliases"}
group:      files {if "with-altfiles":altfiles }systemd {exclude if "with-custom-group"} {exclude if "with-group-merging"}
group:      files [SUCCESS=merge] {if "with-altfiles":altfiles [SUCCESS=merge] }systemd {exclude if "with-custom-group"} {include if "with-group-merging"}
hosts:      files dns myhostname                        {exclude if "with-custom-hosts"}
initgroups: files                                       {exclude if "with-custom-initgroups"}
passwd:     files {if "with-altfiles":altfiles }systemd {exclude if "with-custom-passwd"}
shadow:     files                                       {exclude if "with-custom-shadow"}
`
	sssd9Nsswitch = `passwd:     {if "with-files-domain":sss }files {if "with-altfiles":altfiles }{if not "with-files-domain":sss }systemd   {exclude if "with-custom-passwd"}
group:      {if "with-files-domain":sss }files {if "with-altfiles":altfiles }{if not "with-files-domain":sss }systemd   {exclude if "with-custom-group"} {exclude if "with-group-merging"}
group:      {if "with-files-domain":sss [SUCCESS=merge] }files [SUCCESS=merge] {if "with-altfiles":altfiles [SUCCESS=merge] }{if not "with-files-domain":sss [SUCCESS=merge] }systemd   {exclude if "with-custom-group"} {include if "with-group-merging"}
netgroup:   sss files           {exclude if "with-custom-netgroup"}
`
	sssd10Nsswitch = `# In order of likelihood of use to accelerate lookup.
passwd:     {if "with-tlog":sss }files {if "with-altfiles":altfiles }{if not "with-tlog":sss }systemd
shadow:     files systemd
group:      {if "with-tlog":sss }files {if "with-altfiles":altfiles }{if not "with-tlog":sss }systemd {exclude if "with-group-merging"}
group:      {if "with-tlog":sss [SUCCESS=merge] }files [SUCCESS=merge] {if "with-altfiles":altfiles [SUCCESS=merge] }{if not "with-tlog":sss [SUCCESS=merge] }systemd [SUCCESS=merge] {include if "with-group-merging"}
netgroup:   files sss
`
	al2023SssdNsswitch = `passwd:     {if "with-files-domain":sss files|files sss} systemd   {exclude if "with-custom-passwd"}
group:      {if "with-files-domain":sss files|files sss} systemd   {exclude if "with-custom-group"}
`
	stackTemplate = `auth        required                                     pam_env.so
auth        sufficient                                   pam_unix.so {if not "without-nullok":nullok}
auth        required                                     pam_deny.so

account     required                                     pam_unix.so

session     optional                                     pam_keyinit.so revoke
session     required                                     pam_limits.so
-session    optional                                     pam_systemd.so
session     [success=1 default=ignore]                   pam_succeed_if.so service in crond quiet use_uid
session     required                                     pam_unix.so
session     optional                                     pam_gnome_keyring.so only_if=login auto_start          {include if "with-pam-gnome-keyring"}
`
	// The files of a Rocky 9 host that authselect has never touched.
	plainNsswitch = "passwd:     sss files systemd\ngroup:      sss files systemd\nnetgroup:   sss files\nhosts:      files dns myhostname\n"
	plainStack    = "auth        required      pam_env.so\nauth        sufficient    pam_unix.so try_first_pass nullok\nsession     required      pam_unix.so\n"
)

func TestAddModuleTemplate(t *testing.T) {
	for _, c := range []struct {
		name, in string
		want     []string
	}{
		{"minimal", minimalNsswitch, []string{
			`group:      files bunkhouse {if "with-altfiles":altfiles }systemd {exclude if "with-custom-group"} {exclude if "with-group-merging"}`,
			`group:      files [SUCCESS=merge] bunkhouse [SUCCESS=merge] {if "with-altfiles":altfiles [SUCCESS=merge] }systemd {exclude if "with-custom-group"} {include if "with-group-merging"}`,
			`initgroups: files [SUCCESS=continue] bunkhouse                                       {exclude if "with-custom-initgroups"}`,
			`passwd:     files bunkhouse {if "with-altfiles":altfiles }systemd {exclude if "with-custom-passwd"}`,
			`shadow:     files                                       {exclude if "with-custom-shadow"}`,
		}},
		{"sssd 9", sssd9Nsswitch, []string{
			`passwd:     {if "with-files-domain":sss }files bunkhouse {if "with-altfiles":altfiles }{if not "with-files-domain":sss }systemd   {exclude if "with-custom-passwd"}`,
			`group:      {if "with-files-domain":sss [SUCCESS=merge] }files [SUCCESS=merge] bunkhouse [SUCCESS=merge] {if "with-altfiles":altfiles [SUCCESS=merge] }{if not "with-files-domain":sss [SUCCESS=merge] }systemd   {exclude if "with-custom-group"} {include if "with-group-merging"}`,
			`netgroup:   sss files           {exclude if "with-custom-netgroup"}`,
		}},
		{"sssd, Amazon Linux 2023", al2023SssdNsswitch, []string{
			`passwd:     {if "with-files-domain":sss files bunkhouse|files bunkhouse sss} systemd   {exclude if "with-custom-passwd"}`,
			`group:      {if "with-files-domain":sss files bunkhouse|files bunkhouse sss} systemd   {exclude if "with-custom-group"}`,
		}},
		{"sssd 10", sssd10Nsswitch, []string{
			`passwd:     {if "with-tlog":sss }files bunkhouse {if "with-altfiles":altfiles }{if not "with-tlog":sss }systemd`,
			`group:      {if "with-tlog":sss }files bunkhouse {if "with-altfiles":altfiles }{if not "with-tlog":sss }systemd {exclude if "with-group-merging"}`,
			`shadow:     files systemd`,
		}},
	} {
		got, changed, err := enroll.AddModuleTemplate([]byte(c.in))
		if err != nil || !changed {
			t.Fatalf("%s: %v %v", c.name, changed, err)
		}
		for _, w := range c.want {
			if !slices.Contains(strings.Split(string(got), "\n"), w) {
				t.Errorf("%s: no line\n%s\nin\n%s", c.name, w, got)
			}
		}
		if again, changed, err := enroll.AddModuleTemplate(got); err != nil || changed || string(again) != string(got) {
			t.Errorf("%s again: %v %v", c.name, changed, err)
		}
	}
	for _, c := range []struct{ in, want string }{
		{"passwd: sss\ngroup: files\n", "the passwd line does not list files"},
		{"passwd: files [NOTFOUND=return] sss\ngroup: files\n", "has the action [NOTFOUND=return] after files"},
		{"passwd: files\ngroup: files [SUCCESS=continue] sss\n", "has the action [SUCCESS=continue] after files"},
		{"passwd: files\ngroup: files\ninitgroups: files [SUCCESS=continue] sss\n", "has the action [SUCCESS=continue] after files"},
		{"passwd: files sss bunkhouse\ngroup: files\n", "lists bunkhouse, and not only directly after files"},
		{"passwd: files {if \"with-x\":bunkhouse }\ngroup: files\n", "names bunkhouse inside"},
		{"passwd: files\n", "no group line"},
		{"passwd: files {if \"with-x\":sss\ngroup: files\n", "{ that is not closed"},
		{"passwd: {if \"with-x\":sss files|sss} systemd\ngroup: files\n", "the passwd line does not list files"},
		{"passwd: {if \"x\":files|files sss} {if \"y\":files|files}\ngroup: files\n", "lists files in more than one of its directives"},
		{"passwd: {if \"x\":files|files sss} bunkhouse\ngroup: files\n", "lists bunkhouse, and not directly after files"},
	} {
		if _, _, err := enroll.AddModuleTemplate([]byte(c.in)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.in, err, c.want)
		}
	}
}

func TestAddSessionHookTemplate(t *testing.T) {
	hook := enroll.SessionHookLines()
	if len(hook) != 2 || !strings.Contains(hook[0], "pam_succeed_if.so quiet uid >= 10000 uid <= 24999 user ingroup bunkhouse-people") ||
		!strings.HasPrefix(hook[0], "session     [success=ignore default=1]") || !strings.HasSuffix(hook[1], "pam_exec.so quiet /usr/sbin/bunkhoused session-open") {
		t.Fatalf("hook lines %q", hook)
	}
	got, changed, err := enroll.AddSessionHookTemplate([]byte(stackTemplate))
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	lines := strings.Split(string(got), "\n")
	i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "pam_gnome_keyring.so") })
	if i < 0 || lines[i+1] != "# Bunkhouse session hook: dotfiles and secret links of managed accounts" || lines[i+2] != hook[0] || lines[i+3] != hook[1] {
		t.Errorf("stack\n%s", got)
	}
	// The check of the homes mount goes before pam_systemd, so that it
	// runs before logind starts the session.
	homes := enroll.HomesHookLines()
	if len(homes) != 2 || !strings.HasSuffix(homes[1], "pam_exec.so quiet /usr/sbin/bunkhoused session-open --homes") || homes[0] != hook[0] {
		t.Fatalf("homes lines %q", homes)
	}
	j := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "pam_systemd.so") })
	if j < 3 || lines[j-2] != homes[0] || lines[j-1] != homes[1] || !strings.HasPrefix(lines[j-3], "# Bunkhouse homes check") {
		t.Errorf("stack\n%s", got)
	}
	without := slices.Delete(slices.Clone(lines), j-3, j)
	if want := stackTemplate[:strings.Index(stackTemplate, "session     optional                                     pam_gnome")]; !strings.HasPrefix(strings.Join(without, "\n"), want) {
		t.Errorf("other lines changed:\n%s", got)
	}
	if again, changed, err := enroll.AddSessionHookTemplate(got); err != nil || changed || string(again) != string(got) {
		t.Errorf("again: %v %v", changed, err)
	}
	for _, c := range []struct{ in, want string }{
		{"auth required pam_unix.so\n", "no session line"},
		{"session optional pam_exec.so quiet /usr/sbin/bunkhoused session-open\n", "not as enrollment puts it"},
		{string(got) + hook[1] + "\n", "there twice"},
		{string(got) + homes[1] + "\n", "there twice"},
		{strings.Replace(string(got), homes[0], "", 1), "not as enrollment puts it"},
	} {
		if _, _, err := enroll.AddSessionHookTemplate([]byte(c.in)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.in, err, c.want)
		}
	}
}

// fakeAuthselect does what authselect does to the files, in short: it
// renders a profile's templates with its features into /etc/authselect and
// the files that link there, keeps named backups, and restores them.
type fakeAuthselect struct {
	f        *fakesystem.Fake
	selected bool
	profile  string
	features []string
	backups  map[string]map[string][]byte // a nil file was not there
	// checkFails says the files were changed by hand; noOptOut is
	// authselect 1.2, which has no opt-out.
	checkFails, noOptOut, missing bool
	calls                         []string
}

// The files authselect writes, beside its own directory.
var authselectFiles = map[string]string{
	"/etc/nsswitch.conf":       "nsswitch.conf",
	"/etc/pam.d/system-auth":   "system-auth",
	"/etc/pam.d/password-auth": "password-auth",
}

func (a *fakeAuthselect) run(args ...string) ([]byte, int, error) {
	a.calls = append(a.calls, strings.Join(args, " "))
	if a.missing {
		return nil, 0, exec.ErrNotFound
	}
	switch args[0] {
	case "current":
		if !a.selected {
			return []byte("No existing configuration detected.\n"), 2, nil
		}
		return []byte(strings.Join(append([]string{a.profile}, a.features...), " ") + "\n"), 0, nil
	case "check":
		if !a.selected {
			return []byte("System was not configured with authselect.\n"), 2, nil
		}
		if a.checkFails {
			return []byte("[error] File [/etc/nsswitch.conf] was modified outside authselect.\n"), 1, nil
		}
		return []byte("Current configuration is valid.\n"), 0, nil
	case "create-profile":
		dir := "/etc/authselect/custom/" + args[1]
		if _, ok := a.f.Dirs[dir]; ok {
			return []byte("[error] Profile exists\n"), 1, nil
		}
		base := a.profileDir(args[3])
		a.f.Dirs[dir] = 0o755
		for p, b := range a.f.Files {
			if name, ok := strings.CutPrefix(p, base+"/"); ok {
				a.f.Files[dir+"/"+name] = slices.Clone(b)
			}
		}
		return nil, 0, nil
	case "select":
		var feats []string
		force, backup := false, ""
		for _, x := range args[2:] {
			switch {
			case x == "--force":
				force = true
			case strings.HasPrefix(x, "--backup="):
				backup = strings.TrimPrefix(x, "--backup=")
			default:
				feats = append(feats, x)
			}
		}
		if !a.selected && !force {
			return []byte("[error] File [/etc/nsswitch.conf] exists but it needs to be overwritten!\n"), 1, nil
		}
		if a.selected && a.checkFails && !force {
			return []byte("[error] Unexpected changes to the configuration were detected.\n"), 1, nil
		}
		if backup != "" {
			snap := map[string][]byte{}
			for p := range authselectFiles {
				snap[p] = a.f.Files[p]
			}
			snap[enroll.AuthselectConf] = a.f.Files[enroll.AuthselectConf]
			a.backups[backup] = snap
		}
		dir := a.profileDir(args[1])
		for p, name := range authselectFiles {
			out := render(string(a.f.Files[dir+"/"+name]), feats)
			a.f.Files[p] = []byte(out)
			a.f.Files["/etc/authselect/"+name] = []byte(out)
		}
		a.f.Files[enroll.AuthselectConf] = []byte(args[1] + "\n" + strings.Join(feats, "\n") + "\n")
		for _, d := range []string{"/etc/dconf", "/etc/dconf/db", "/etc/dconf/db/distro.d", "/etc/dconf/db/distro.d/locks"} {
			a.f.Dirs[d] = 0o755
		}
		a.selected, a.profile, a.features = true, args[1], feats
		return nil, 0, nil
	case "backup-restore":
		snap, ok := a.backups[args[1]]
		if !ok {
			return []byte("[error] No such backup\n"), 1, nil
		}
		for p, b := range snap {
			if b == nil {
				delete(a.f.Files, p)
			} else {
				a.f.Files[p] = slices.Clone(b)
			}
		}
		if conf, ok := a.f.Files[enroll.AuthselectConf]; ok {
			f := strings.Fields(string(conf))
			a.selected, a.profile, a.features = true, f[0], f[1:]
		} else {
			a.selected, a.profile, a.features = false, "", nil
		}
		return nil, 0, nil
	case "backup-list":
		return []byte(strings.Join(slices.Sorted(maps.Keys(a.backups)), "\n") + "\n"), 0, nil
	case "backup-remove":
		delete(a.backups, args[1])
		return nil, 0, nil
	case "opt-out":
		if a.noOptOut {
			return []byte("Unknown command opt-out\n"), 1, nil
		}
		delete(a.f.Files, enroll.AuthselectConf)
		a.selected, a.profile, a.features = false, "", nil
		return nil, 0, nil
	}
	return []byte("unknown command\n"), 1, nil
}

func (a *fakeAuthselect) profileDir(id string) string {
	if name, ok := strings.CutPrefix(id, "custom/"); ok {
		return "/etc/authselect/custom/" + name
	}
	return "/usr/share/authselect/default/" + id
}

// render does what authselect does with a template's directives.
func render(tmpl string, features []string) string {
	on := func(f string) bool { return slices.Contains(features, f) }
	var out []string
	for _, line := range strings.Split(tmpl, "\n") {
		keep := true
		for {
			i := strings.IndexByte(line, '{')
			if i < 0 {
				break
			}
			j := strings.IndexByte(line[i:], '}') + i
			d := line[i+1 : j]
			repl := ""
			switch {
			case strings.HasPrefix(d, "exclude if "):
				keep = keep && !on(strings.Trim(strings.TrimPrefix(d, "exclude if "), `"`))
			case strings.HasPrefix(d, "include if "):
				keep = keep && on(strings.Trim(strings.TrimPrefix(d, "include if "), `"`))
			case strings.HasPrefix(d, "if not "):
				f, text, _ := strings.Cut(strings.TrimPrefix(d, "if not "), ":")
				if !on(strings.Trim(f, `"`)) {
					repl = text
				}
			case strings.HasPrefix(d, "if "):
				f, text, _ := strings.Cut(strings.TrimPrefix(d, "if "), ":")
				if on(strings.Trim(f, `"`)) {
					repl = text
				}
			}
			line = line[:i] + repl + line[j+1:]
		}
		if keep {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// rhelWorld is a Rocky host: base is the profile authselect ships (minimal
// on 9, local on 10), and nsswitch its template.
func rhelWorld(t *testing.T, base, nsswitch string) (*world, *fakeAuthselect) {
	w := newWorld(t)
	f := w.fake
	f.Files["/etc/os-release"] = []byte("NAME=\"Rocky Linux\"\nVERSION_ID=\"9.8\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nPRETTY_NAME=\"Rocky Linux 9.8 (Blue Onyx)\"\n")
	delete(f.Dirs, "/usr/share/pam-configs")
	f.Files["/usr/lib64/libnss_bunkhouse.so.2"] = []byte("a program")
	f.Modes["/usr/lib64/libnss_bunkhouse.so.2"] = 0o755
	f.Files[enroll.NsswitchPath] = []byte(plainNsswitch)
	for _, s := range []string{"system-auth", "password-auth"} {
		f.Files["/etc/pam.d/"+s] = []byte(plainStack)
	}
	for _, p := range []string{base, "sssd"} {
		dir := "/usr/share/authselect/default/" + p
		f.Dirs[dir] = 0o755
		f.Files[dir+"/nsswitch.conf"] = []byte(nsswitch)
		if p == "sssd" {
			f.Files[dir+"/nsswitch.conf"] = []byte(sssd10Nsswitch)
		}
		f.Files[dir+"/system-auth"] = []byte(stackTemplate)
		f.Files[dir+"/password-auth"] = []byte(stackTemplate)
		f.Files[dir+"/README"] = []byte("a profile\n")
	}
	a := &fakeAuthselect{f: f, backups: map[string]map[string][]byte{}}
	return w, a
}

func (w *world) options() enroll.Options {
	return enroll.Options{Anchor: w.anchor, Bundle: w.bundle, Retry: 15 * time.Second, Kind: verify.Delegated}
}

func (w *world) rhelEnroller(a *fakeAuthselect) *enroll.Enroller {
	e := w.enroller()
	e.PAMAuthUpdate = nil
	e.Authselect = a.run
	return e
}

// authselectState is what authselect manages on the host: the files it
// links to its own, the profile it selects, the profiles of its own and
// the directories it makes. What it generates into /etc/authselect is
// left out: authselect keeps it after a restore, unused.
func authselectState(f *fakesystem.Fake) map[string]string {
	out := map[string]string{}
	for p := range authselectFiles {
		out[p] = string(f.Files[p])
	}
	if b, ok := f.Files[enroll.AuthselectConf]; ok {
		out[enroll.AuthselectConf] = string(b)
	}
	for p, b := range f.Files {
		if strings.HasPrefix(p, "/etc/authselect/custom/") {
			out[p] = string(b)
		}
	}
	for p := range f.Dirs {
		if strings.HasPrefix(p, "/etc/dconf") || strings.HasPrefix(p, "/etc/authselect/custom") {
			out[p+"/"] = "dir"
		}
	}
	return out
}

// record reads enrollment's record of authselect.
func record(t *testing.T, f *fakesystem.Fake) map[string]any {
	t.Helper()
	var r map[string]any
	if err := json.Unmarshal(f.Files[enroll.AuthselectRecordPath], &r); err != nil {
		t.Fatalf("%v: %s", err, f.Files[enroll.AuthselectRecordPath])
	}
	return r
}

// No profile selected, as on a Rocky 9 host as installed: custom/bunkhouse
// is made from minimal and selected with --force and a backup, and
// unenrolling restores the backup and leaves the files as they were.
func TestEnrollAuthselectNoProfile(t *testing.T) {
	w, a := rhelWorld(t, "minimal", minimalNsswitch)
	a.noOptOut = true
	w.fake.Files[session.ZshProfilePathRHEL] = []byte("# /etc/zprofile\n")
	before := authselectState(w.fake)

	if _, err := w.rhelEnroller(a).Enroll(t.Context(), w.options()); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	f := w.fake
	r := record(t, f)
	backup, _ := r["backup"].(string)
	if !strings.HasPrefix(backup, "bunkhouse-") || r["base"] != "minimal" || r["profile"] != nil || len(r["made"].([]any)) != 4 {
		t.Errorf("record %v", r)
	}
	wantCalls := []string{"current --raw", "current --raw", "create-profile bunkhouse --base-on minimal", "current --raw", "select custom/bunkhouse --force --backup=" + backup}
	if !slices.Equal(a.calls, wantCalls) {
		t.Errorf("calls %q", a.calls)
	}
	ns := string(f.Files[enroll.NsswitchPath])
	for _, l := range []string{"passwd:     files bunkhouse systemd ", "group:      files bunkhouse systemd ", "initgroups: files [SUCCESS=continue] bunkhouse "} {
		if !strings.Contains(ns, l) {
			t.Errorf("nsswitch.conf has no %q:\n%s", l, ns)
		}
	}
	for _, s := range []string{"system-auth", "password-auth"} {
		if !strings.Contains(string(f.Files["/etc/pam.d/"+s]), "pam_exec.so quiet /usr/sbin/bunkhoused session-open") {
			t.Errorf("%s has no hook:\n%s", s, f.Files["/etc/pam.d/"+s])
		}
	}
	if _, ok := f.Files[session.ProfilePath]; !ok {
		t.Error("no profile script")
	}
	if _, ok := f.Files[session.PAMConfigPath]; ok {
		t.Error("a pam-auth-update profile on the RHEL family")
	}
	if got := string(f.Files[session.ZshProfilePathRHEL]); got != "# /etc/zprofile\n"+session.ZshLine+"\n" {
		t.Errorf("zprofile %q", got)
	}

	// Enrolling again changes nothing of authselect's.
	a.calls = nil
	if _, err := w.rhelEnroller(a).Enroll(t.Context(), w.options()); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(a.calls, func(c string) bool { return !strings.HasPrefix(c, "current") }) {
		t.Errorf("again: %q", a.calls)
	}

	a.calls = nil
	if err := w.rhelEnroller(a).Unenroll(); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if want := []string{"current --raw", "backup-restore " + backup, "current --raw", "backup-list --raw", "backup-remove " + backup}; !slices.Equal(a.calls, want) {
		t.Errorf("unenroll calls %q", a.calls)
	}
	if after := authselectState(f); !maps.Equal(after, before) {
		t.Errorf("after unenrolling\n%q\nbefore\n%q", after, before)
	}
	if _, ok := f.Files[enroll.AuthselectRecordPath]; ok {
		t.Error("the record is left")
	}
	if got := string(f.Files[session.ZshProfilePathRHEL]); got != "# /etc/zprofile\n" {
		t.Errorf("zprofile after %q", got)
	}
	if len(a.backups) != 0 {
		t.Errorf("backups left: %v", slices.Collect(maps.Keys(a.backups)))
	}
}

// authselect 1.5 may keep authselect.conf after restoring; opt-out goes
// back to no profile, and without opt-out the file is removed.
func TestUnenrollAuthselectOptOut(t *testing.T) {
	for _, noOptOut := range []bool{false, true} {
		w, a := rhelWorld(t, "local", minimalNsswitch)
		a.noOptOut = noOptOut
		before := authselectState(w.fake)
		if _, err := w.rhelEnroller(a).Enroll(t.Context(), w.options()); err != nil {
			t.Fatal(err)
		}
		// The backup as 1.5 can leave it: the files back, the profile
		// still named.
		for name := range a.backups {
			a.backups[name][enroll.AuthselectConf] = []byte("local\n")
		}
		a.calls = nil
		if err := w.rhelEnroller(a).Unenroll(); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(a.calls, "opt-out") {
			t.Errorf("calls %q", a.calls)
		}
		if after := authselectState(w.fake); !maps.Equal(after, before) {
			t.Errorf("no opt-out %v: after\n%q\nbefore\n%q", noOptOut, after, before)
		}
	}
}

// A profile selected and valid: custom/bunkhouse is made from it, with its
// features, and unenrolling selects it again with them.
func TestEnrollAuthselectProfile(t *testing.T) {
	w, a := rhelWorld(t, "local", minimalNsswitch)
	features := []string{"with-mkhomedir", "with-group-merging"}
	if out, status, _ := a.run(append([]string{"select", "sssd"}, append(features, "--force")...)...); status != 0 {
		t.Fatal(string(out))
	}
	f := w.fake
	before := authselectState(f)
	a.calls = nil

	if _, err := w.rhelEnroller(a).Enroll(t.Context(), w.options()); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if want := "select custom/bunkhouse with-mkhomedir with-group-merging"; !slices.Contains(a.calls, want) || !slices.Contains(a.calls, "create-profile bunkhouse --base-on sssd") {
		t.Errorf("calls %q", a.calls)
	}
	if r := record(t, f); r["profile"] != "sssd" || len(r["features"].([]any)) != 2 || r["backup"] != nil || r["base"] != "sssd" {
		t.Errorf("record %v", r)
	}
	ns := string(f.Files[enroll.NsswitchPath])
	for _, l := range []string{"passwd:     files bunkhouse sss systemd", "group:      files [SUCCESS=merge] bunkhouse [SUCCESS=merge] sss [SUCCESS=merge] systemd [SUCCESS=merge] "} {
		if !strings.Contains(ns, l) {
			t.Errorf("nsswitch.conf has no %q:\n%s", l, ns)
		}
	}

	a.calls = nil
	if err := w.rhelEnroller(a).Unenroll(); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if want := []string{"current --raw", "select sssd with-mkhomedir with-group-merging --force"}; !slices.Equal(a.calls, want) {
		t.Errorf("unenroll calls %q", a.calls)
	}
	if after := authselectState(f); !maps.Equal(after, before) {
		t.Errorf("after unenrolling\n%q\nbefore\n%q", after, before)
	}
}

// What enrollment refuses before it changes anything.
func TestEnrollAuthselectRefuses(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(w *world, a *fakeAuthselect)
		want  string
	}{
		{"changed by hand", func(w *world, a *fakeAuthselect) {
			a.run("select", "sssd", "with-mkhomedir", "--force")
			a.checkFails = true
		}, "authselect check says the files of the profile sssd have been changed by hand, and selecting a profile would overwrite them. Keep what you need, then run authselect apply-changes, or authselect select sssd with-mkhomedir --force, and enroll again"},
		{"no authselect", func(w *world, a *fakeAuthselect) { a.missing = true }, "install it with dnf install authselect"},
		{"a leftover profile", func(w *world, a *fakeAuthselect) { w.fake.Dirs[enroll.AuthselectProfileDir] = 0o755 },
			"this host has the authselect profile custom/bunkhouse, and no record that enrollment made it"},
		{"no base", func(w *world, a *fakeAuthselect) {
			for p := range w.fake.Files {
				if strings.HasPrefix(p, "/usr/share/authselect/default/local/") {
					delete(w.fake.Files, p)
				}
			}
			delete(w.fake.Dirs, "/usr/share/authselect/default/local")
		}, "authselect has none of the profiles local and minimal"},
	} {
		w, a := rhelWorld(t, "local", minimalNsswitch)
		c.setup(w, a)
		a.calls = nil
		before := maps.Clone(w.fake.Files)
		w.fake.Ops = nil
		_, err := w.rhelEnroller(a).Enroll(t.Context(), w.options())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if len(changes(w.fake.Ops)) != 0 || !maps.EqualFunc(before, w.fake.Files, func(a, b []byte) bool { return string(a) == string(b) }) {
			t.Errorf("%s: changed %q", c.name, w.fake.Ops)
		}
		if slices.ContainsFunc(a.calls, func(c string) bool { return !strings.HasPrefix(c, "current") && c != "check" }) {
			t.Errorf("%s: ran %q", c.name, a.calls)
		}
	}
}

// A feature that leaves the profile's passwd line out: what authselect
// writes does not list the module, and enrollment puts the host back.
func TestEnrollAuthselectRollsBack(t *testing.T) {
	w, a := rhelWorld(t, "minimal", minimalNsswitch)
	a.run("select", "minimal", "with-custom-passwd", "--force")
	f := w.fake
	before := authselectState(f)
	a.calls = nil
	_, err := w.rhelEnroller(a).Enroll(t.Context(), w.options())
	if err == nil || !strings.Contains(err.Error(), "authselect wrote /etc/nsswitch.conf from custom/bunkhouse without the lookup module where C4 puts it: no passwd line") {
		t.Fatalf("%v", err)
	}
	if !slices.Contains(a.calls, "select minimal with-custom-passwd --force") {
		t.Errorf("calls %q", a.calls)
	}
	if after := authselectState(f); !maps.Equal(after, before) {
		t.Errorf("after\n%q\nbefore\n%q", after, before)
	}
	if _, ok := f.Files[enroll.AuthselectRecordPath]; ok {
		t.Error("the record is left")
	}
}

// Unenrolling a host whose profile someone changed after enrollment leaves
// that profile, and still removes custom/bunkhouse and the record.
func TestUnenrollAuthselectChanged(t *testing.T) {
	w, a := rhelWorld(t, "minimal", minimalNsswitch)
	if _, err := w.rhelEnroller(a).Enroll(t.Context(), w.options()); err != nil {
		t.Fatal(err)
	}
	a.run("select", "sssd", "--force")
	a.calls = nil
	if err := w.rhelEnroller(a).Unenroll(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.out.String(), "authselect selects sssd, not custom/bunkhouse, so it is left as it is.") || slices.ContainsFunc(a.calls, func(c string) bool { return strings.HasPrefix(c, "select") || strings.HasPrefix(c, "backup-restore") }) {
		t.Errorf("calls %q\n%s", a.calls, w.out.String())
	}
	for p := range w.fake.Files {
		if strings.HasPrefix(p, enroll.AuthselectProfileDir) || p == enroll.AuthselectRecordPath {
			t.Errorf("left %s", p)
		}
	}
}
