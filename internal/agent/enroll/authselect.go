package enroll

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/session"
	"bunkhouse.io/internal/agent/system"
)

// On the RHEL family authselect owns /etc/nsswitch.conf and the PAM stacks
// system-auth and password-auth: it writes them from a profile, and a hand
// edit is overwritten the next time it writes. Enrollment therefore makes a
// profile of its own, custom/bunkhouse, from the one the host uses, lists
// the lookup module in its nsswitch.conf as C4 says, adds the session hook
// to its two session stacks, and selects it. What the host had before is
// recorded in AuthselectRecordPath, written before the first change, and
// unenrollment selects that again.
//
// A host is in one of three states, which `authselect current` and
// `authselect check` tell apart:
//
//   - a profile is selected and its files are as authselect wrote them:
//     custom/bunkhouse is made from that profile and selected with the
//     same features, and unenrollment selects the profile and the features
//     again;
//   - no profile is selected, because the files are the system's own:
//     custom/bunkhouse is made from local, or minimal where there is no
//     local, and selected with --force and a named backup of the files,
//     which unenrollment restores, leaving authselect unused again;
//   - a profile is selected and its files have been changed by hand:
//     enrollment is refused, as selecting would overwrite the changes.
const (
	// AuthselectProfile is enrollment's profile, and AuthselectSelected
	// its ID, as authselect select and current name it.
	AuthselectProfile  = "bunkhouse"
	AuthselectSelected = "custom/" + AuthselectProfile

	// AuthselectProfileDir is where authselect keeps the profile.
	AuthselectProfileDir = "/etc/authselect/custom/" + AuthselectProfile

	// AuthselectRecordPath is enrollment's record of what the host had.
	AuthselectRecordPath = ConfigDir + "/authselect.json"

	// AuthselectDir holds what authselect generates from the selected
	// profile; /etc/nsswitch.conf and the stacks in /etc/pam.d are links
	// to the files there. AuthselectConf says which profile is selected.
	AuthselectDir  = "/etc/authselect"
	AuthselectConf = AuthselectDir + "/authselect.conf"

	// authselectDefaults holds the profiles authselect ships.
	authselectDefaults = "/usr/share/authselect/default"

	// authselectNoConfig is the status of authselect current and check
	// when no profile is selected.
	authselectNoConfig = 2
)

// authselectStacks are the PAM stacks that get the session hook:
// system-auth, which su, login and sudo -i use, and password-auth, which
// sshd uses.
var authselectStacks = []string{"system-auth", "password-auth"}

// authselectBases are the profiles a host without one is given, in order of
// preference: local on authselect 1.5 and later, minimal before.
var authselectBases = []string{"local", "minimal"}

// dconfDirs are the directories authselect 1.2 makes when it selects a
// profile, for the dconf settings of a desktop. A host without a desktop
// has none of them, and unenrollment removes those it made, when empty.
var dconfDirs = []string{"/etc/dconf", "/etc/dconf/db", "/etc/dconf/db/distro.d", "/etc/dconf/db/distro.d/locks"}

// authselectRecord is what AuthselectRecordPath holds.
type authselectRecord struct {
	// Profile and Features are the profile the host had selected, and its
	// features, which unenrollment selects again. Profile is empty when
	// the host had none.
	Profile  string   `json:"profile,omitempty"`
	Features []string `json:"features,omitempty"`

	// Backup is the name of authselect's backup of the files, taken when
	// custom/bunkhouse was selected on a host that had no profile; it is
	// restored on unenrollment.
	Backup string `json:"backup,omitempty"`

	// Base is the profile custom/bunkhouse was made from.
	Base string `json:"base"`

	// Made are the directories of dconfDirs the host did not have before.
	Made []string `json:"made,omitempty"`
}

// authselectState is what authselect current says.
type authselectState struct {
	selected bool
	profile  string
	features []string
}

// ExecAuthselect runs the host's authselect, with its messages among what
// it prints: the Authselect of production.
func ExecAuthselect(args ...string) ([]byte, int, error) {
	return system.Exec("sh", append([]string{"-c", `exec authselect "$@" 2>&1`, "authselect"}, args...)...)
}

// runAuthselect runs authselect with args and returns what it printed and
// its exit status.
func (e *Enroller) runAuthselect(args ...string) ([]byte, int, error) {
	if e.Authselect == nil {
		return nil, 0, errors.New("the enroller has no way to run authselect")
	}
	out, status, err := e.Authselect(args...)
	if err != nil {
		return nil, 0, fmt.Errorf("authselect %s: %w", strings.Join(args, " "), err)
	}
	return out, status, nil
}

// mustAuthselect runs authselect with args and fails unless it succeeds.
func (e *Enroller) mustAuthselect(args ...string) ([]byte, error) {
	out, status, err := e.runAuthselect(args...)
	if err != nil {
		return nil, err
	}
	if status != 0 {
		return nil, fmt.Errorf("authselect %s exited with status %d: %s", strings.Join(args, " "), status, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (e *Enroller) authselectCurrent() (authselectState, error) {
	out, status, err := e.runAuthselect("current", "--raw")
	if err != nil {
		return authselectState{}, err
	}
	switch status {
	case 0:
		f := strings.Fields(string(out))
		if len(f) == 0 {
			return authselectState{}, errors.New("authselect current --raw printed nothing")
		}
		return authselectState{selected: true, profile: f[0], features: f[1:]}, nil
	case authselectNoConfig:
		return authselectState{}, nil
	}
	return authselectState{}, fmt.Errorf("authselect current exited with status %d: %s", status, strings.TrimSpace(string(out)))
}

func (e *Enroller) readAuthselectRecord() (*authselectRecord, error) {
	b, err := e.Host.ReadFile(AuthselectRecordPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var r authselectRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", AuthselectRecordPath, err)
	}
	if r.Base == "" || (r.Profile == "") == (r.Backup == "") {
		return nil, fmt.Errorf("%s names neither a profile nor a backup to go back to", AuthselectRecordPath)
	}
	return &r, nil
}

func (e *Enroller) exists(p string) (bool, error) {
	_, err := e.Host.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// checkAuthselect refuses a host whose authselect enrollment cannot take
// over, and changes nothing. A host that has the record is part way
// through, or enrolled, and is not checked again.
func (e *Enroller) checkAuthselect() error {
	if r, err := e.readAuthselectRecord(); err != nil || r != nil {
		return err
	}
	if e.Authselect == nil {
		return errors.New("the enroller has no way to run authselect")
	}
	cur, err := e.authselectCurrent()
	if err != nil {
		return fmt.Errorf("%w; install it with dnf install authselect, then enroll again", err)
	}
	if dir, err := e.exists(AuthselectProfileDir); err != nil {
		return err
	} else if dir {
		return fmt.Errorf("this host has the authselect profile %s, and no record that enrollment made it (%s); remove %s if it is a leftover, then enroll again", AuthselectSelected, AuthselectRecordPath, AuthselectProfileDir)
	}
	if !cur.selected {
		_, err := e.authselectBase()
		return err
	}
	_, status, err := e.runAuthselect("check")
	if err != nil {
		return err
	}
	if status != 0 {
		with := strings.Join(append([]string{cur.profile}, cur.features...), " ")
		return fmt.Errorf("authselect check says the files of the profile %s have been changed by hand, and selecting a profile would overwrite them. Keep what you need, then run authselect apply-changes, or authselect select %s --force, and enroll again", cur.profile, with)
	}
	return nil
}

// authselectBase returns the profile to make custom/bunkhouse from on a
// host that has none selected.
func (e *Enroller) authselectBase() (string, error) {
	for _, b := range authselectBases {
		if ok, err := e.exists(path.Join(authselectDefaults, b)); err != nil {
			return "", err
		} else if ok {
			return b, nil
		}
	}
	return "", fmt.Errorf("authselect has none of the profiles %s in %s", strings.Join(authselectBases, " and "), authselectDefaults)
}

// setUpAuthselect lists the lookup module and adds the session hook
// through authselect, as the package comment says. Each step looks before
// it changes anything, so a run after a crash finishes the first. If what
// authselect writes does not list the module as C4 says, the host is put
// back and enrollment stops.
func (e *Enroller) setUpAuthselect() error {
	r, err := e.readAuthselectRecord()
	if err != nil {
		return err
	}
	if r == nil {
		if r, err = e.newAuthselectRecord(); err != nil {
			return err
		}
	}
	if dir, err := e.exists(AuthselectProfileDir); err != nil {
		return err
	} else if !dir {
		if _, err := e.mustAuthselect("create-profile", AuthselectProfile, "--base-on", r.Base); err != nil {
			return err
		}
	}
	if err := e.editProfile(); err != nil {
		return err
	}
	cur, err := e.authselectCurrent()
	if err != nil {
		return err
	}
	// Between the record and here only enrollment changes the profile:
	// another one selected meanwhile is not the host the record describes.
	if cur.selected && cur.profile != AuthselectSelected && cur.profile != r.Profile {
		return fmt.Errorf("authselect selects %s, and enrollment recorded %s; run bunkhoused unenroll, then enroll again", cur.profile, cmpOr(r.Profile, "no profile"))
	}
	if !cur.selected && r.Backup == "" {
		return fmt.Errorf("authselect selects no profile, and enrollment recorded %s; run bunkhoused unenroll, then enroll again", r.Profile)
	}
	if !cur.selected || cur.profile != AuthselectSelected || !slices.Equal(cur.features, r.Features) {
		args := append([]string{"select", AuthselectSelected}, r.Features...)
		if !cur.selected {
			args = append(args, "--force", "--backup="+r.Backup)
		}
		if _, err := e.mustAuthselect(args...); err != nil {
			return err
		}
	}
	if err := e.checkGenerated(); err != nil {
		if undo := e.restoreAuthselect(); undo != nil {
			return fmt.Errorf("%w; putting authselect back failed too: %v", err, undo)
		}
		return err
	}
	if r.Backup != "" {
		e.say("Selected the authselect profile %s, made from %s, which lists the lookup module and runs the session hook; the files as they were are in authselect's backup %s.", AuthselectSelected, r.Base, r.Backup)
	} else {
		e.say("Selected the authselect profile %s, made from %s, which lists the lookup module and runs the session hook; unenrolling selects %s again.", AuthselectSelected, r.Base, strings.Join(append([]string{r.Profile}, r.Features...), " "))
	}
	return nil
}

// newAuthselectRecord records what the host has, before the first change.
func (e *Enroller) newAuthselectRecord() (*authselectRecord, error) {
	cur, err := e.authselectCurrent()
	if err != nil {
		return nil, err
	}
	r := &authselectRecord{}
	if cur.selected {
		if cur.profile == AuthselectSelected {
			return nil, fmt.Errorf("authselect has %s selected, and there is no record of the profile before it (%s)", AuthselectSelected, AuthselectRecordPath)
		}
		r.Profile, r.Features, r.Base = cur.profile, cur.features, cur.profile
	} else {
		if r.Base, err = e.authselectBase(); err != nil {
			return nil, err
		}
		r.Backup = "bunkhouse-" + e.now().UTC().Format("20060102-150405")
	}
	for _, d := range dconfDirs {
		if ok, err := e.exists(d); err != nil {
			return nil, err
		} else if !ok {
			r.Made = append(r.Made, d)
		}
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := e.ensureDir(ConfigDir, 0o755); err != nil {
		return nil, err
	}
	if err := e.Host.WriteFile(AuthselectRecordPath, append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	return r, nil
}

// editProfile lists the module in the profile's nsswitch.conf and adds
// the session hook to its stacks, where they are not there yet.
func (e *Enroller) editProfile() error {
	edits := []struct {
		name string
		edit func([]byte) ([]byte, bool, error)
	}{{"nsswitch.conf", AddModuleTemplate}}
	for _, s := range authselectStacks {
		edits = append(edits, struct {
			name string
			edit func([]byte) ([]byte, bool, error)
		}{s, AddSessionHookTemplate})
	}
	for _, x := range edits {
		p := path.Join(AuthselectProfileDir, x.name)
		info, err := e.Host.Stat(p)
		if err != nil {
			return err
		}
		if !info.Mode.IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		b, err := e.Host.ReadFile(p)
		if err != nil {
			return err
		}
		next, changed, err := x.edit(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if changed {
			if err := e.Host.WriteFile(p, next, info.Mode.Perm()); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkGenerated checks what authselect wrote from custom/bunkhouse: the
// module listed as C4 says and the session hook in both stacks. A feature
// such as with-custom-passwd can leave the profile's lines out.
func (e *Enroller) checkGenerated() error {
	b, err := e.Host.ReadFile(path.Join(AuthselectDir, "nsswitch.conf"))
	if err != nil {
		return err
	}
	if err := checkModuleListed(b); err != nil {
		return fmt.Errorf("authselect wrote %s from %s without the lookup module where C4 puts it: %w", NsswitchPath, AuthselectSelected, err)
	}
	for _, s := range authselectStacks {
		b, err := e.Host.ReadFile(path.Join(AuthselectDir, s))
		if err != nil {
			return err
		}
		if _, changed, err := AddSessionHookTemplate(b); err != nil || changed {
			return fmt.Errorf("authselect wrote /etc/pam.d/%s from %s without the session hook", s, AuthselectSelected)
		}
	}
	return nil
}

// restoreAuthselect puts back what the record says the host had, removes
// custom/bunkhouse and the record, and checks that nsswitch.conf no longer
// lists the module. A host without the record was not set up through
// authselect, and is left as it is.
func (e *Enroller) restoreAuthselect() error {
	r, err := e.readAuthselectRecord()
	if err != nil || r == nil {
		return err
	}
	cur, err := e.authselectCurrent()
	if err != nil {
		return err
	}
	switch {
	case cur.selected && cur.profile == AuthselectSelected && r.Backup != "":
		if _, err := e.mustAuthselect("backup-restore", r.Backup); err != nil {
			return err
		}
		// authselect 1.2 leaves no profile selected after restoring; 1.5
		// may keep authselect.conf, and opt-out removes it.
		if after, err := e.authselectCurrent(); err != nil {
			return err
		} else if after.selected {
			if _, status, err := e.runAuthselect("opt-out"); err != nil {
				return err
			} else if status != 0 {
				if err := e.removeIfThere(AuthselectConf); err != nil {
					return err
				}
			}
		}
		e.say("Restored authselect's backup %s of the files as they were before enrollment; authselect selects no profile, as before.", r.Backup)
	case cur.selected && cur.profile == AuthselectSelected:
		// --force, since the files are those of custom/bunkhouse, which
		// goes; authselect keeps a backup of them as it selects.
		if _, err := e.mustAuthselect(append(append([]string{"select", r.Profile}, r.Features...), "--force")...); err != nil {
			return err
		}
		e.say("Selected the authselect profile %s again, as it was before enrollment.", strings.Join(append([]string{r.Profile}, r.Features...), " "))
	case cur.selected:
		e.say("authselect selects %s, not %s, so it is left as it is.", cur.profile, AuthselectSelected)
	case r.Profile != "":
		e.say("authselect selects no profile, not %s, so it is left as it is.", AuthselectSelected)
	}
	if r.Backup != "" {
		out, err := e.mustAuthselect("backup-list", "--raw")
		if err != nil {
			return err
		}
		if slices.Contains(strings.Fields(string(out)), r.Backup) {
			if _, err := e.mustAuthselect("backup-remove", r.Backup); err != nil {
				return err
			}
		}
	}
	if err := e.removeTree(AuthselectProfileDir); err != nil {
		return err
	}
	for _, d := range slices.Backward(r.Made) {
		names, err := e.Host.ListDir(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if len(names) == 0 {
			if err := e.Host.Remove(d); err != nil {
				return err
			}
		}
	}
	b, err := e.Host.ReadFile(NsswitchPath)
	if err != nil {
		return err
	}
	if listed, err := moduleListed(b); err != nil {
		return err
	} else if listed {
		return fmt.Errorf("%s still lists %s after authselect was put back; take it out by hand, then unenroll again", NsswitchPath, Module)
	}
	return e.Host.Remove(AuthselectRecordPath)
}

// tmplToken is one part of a line of an authselect template: a service, a
// bracketed action, or a {...} directive, which authselect replaces.
type tmplToken struct {
	text       string
	start, end int
	action     bool
	directive  bool
}

// tokenizeTemplate splits the services part of a template line, which
// starts at offset in the line. A directive may hold spaces and actions,
// and a service may follow it with no space: {if "with-x":sss }files.
func tokenizeTemplate(s string, offset int) ([]tmplToken, error) {
	var out []tmplToken
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '[' || c == '{':
			closer := map[byte]byte{'[': ']', '{': '}'}[c]
			j := strings.IndexByte(s[i:], closer)
			if j < 0 {
				return nil, fmt.Errorf("%c that is not closed", c)
			}
			out = append(out, tmplToken{text: s[i : i+j+1], start: offset + i, end: offset + i + j + 1, action: c == '[', directive: c == '{'})
			i += j + 1
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\r[{", rune(s[j])) {
				j++
			}
			out = append(out, tmplToken{text: s[i:j], start: offset + i, end: offset + j})
			i = j
		}
	}
	return out, nil
}

// mergeAction is what a profile with with-group-merging puts after each
// service of its second group line; the module gets it too there.
const mergeAction = "[SUCCESS=merge]"

// tmplLine is one line of a template for a database C4 changes.
type tmplLine struct {
	index  int
	db     string
	tokens []tmplToken
}

// templateLines finds the lines of the databases C4 changes. A profile may
// have a database twice, one line of each pair left out by a feature: the
// group line with and without with-group-merging.
func templateLines(lines []string) ([]tmplLine, error) {
	var out []tmplLine
	for i, line := range lines {
		body, _, _ := strings.Cut(line, "#")
		name, rest, ok := strings.Cut(body, ":")
		db := strings.ToLower(strings.TrimSpace(name))
		if _, known := moduleAfter(db); !ok || !known {
			continue
		}
		tokens, err := tokenizeTemplate(rest, len(name)+1)
		if err != nil {
			return nil, fmt.Errorf("the %s line: %w", db, err)
		}
		out = append(out, tmplLine{index: i, db: db, tokens: tokens})
	}
	return out, nil
}

// moduleAfter returns what C4 puts after files on a database's line, and
// whether C4 changes that line.
func moduleAfter(db string) ([]string, bool) {
	for _, m := range moduleLines {
		if m.db == db {
			return m.after, true
		}
	}
	return nil, false
}

// placeAfterFiles reports where among tokens, a line's or those of one
// alternative of a directive, the module goes: after files, and after the
// action that follows it on a merging group line. It returns what goes
// there and whether it is there already, and refuses tokens it cannot
// change as C4 says.
func placeAfterFiles(db string, tokens []tmplToken) (at int, insert []string, present bool, err error) {
	after, _ := moduleAfter(db)
	files, modules := -1, 0
	for i, t := range tokens {
		switch {
		case t.directive && strings.Contains(t.text, Module):
			return 0, nil, false, fmt.Errorf("the %s line names %s inside %s", db, Module, t.text)
		case t.action || t.directive:
		case t.text == "files":
			if files >= 0 {
				return 0, nil, false, fmt.Errorf("the %s line lists files twice", db)
			}
			files = i
		case t.text == Module:
			modules++
		}
	}
	if files < 0 {
		return 0, nil, false, fmt.Errorf("the %s line does not list files, so there is no place for %s directly after it", db, Module)
	}
	at = files
	insert = after
	if next := files + 1; next < len(tokens) && tokens[next].action {
		action := tokens[next].text
		switch {
		case db == "group" && sameAction(action, mergeAction):
			at, insert = next, []string{Module, mergeAction}
		case strings.HasPrefix(after[0], "[") && sameAction(action, after[0]) &&
			next+1 < len(tokens) && tokens[next+1].text == Module:
			// The action C4 puts before the module, with the module.
		default:
			return 0, nil, false, fmt.Errorf("the %s line has the action %s after files, and adding %s there would change what it does", db, action, Module)
		}
	}
	present = len(tokens) > at+len(insert)
	for k, want := range insert {
		if !present {
			break
		}
		t := tokens[at+1+k]
		if strings.HasPrefix(want, "[") {
			present = t.action && sameAction(t.text, want)
		} else {
			present = !t.action && !t.directive && t.text == want
		}
	}
	switch {
	case present && modules == 1:
		return at, insert, true, nil
	case modules > 0:
		return 0, nil, false, fmt.Errorf("the %s line lists %s, and not only directly after files as C4 places it", db, Module)
	}
	return at, insert, false, nil
}

// lineEdit returns the change that lists the module on a line: the bytes
// from from to to replaced with repl, or present when the module is there.
// files is usually a service of the line itself. Amazon Linux 2023's sssd
// profile has it only inside a directive with two alternatives, {if
// "with-files-domain":sss files|files sss}; then the module goes after files
// in each alternative.
func lineEdit(l tmplLine) (from, to int, repl string, present bool, err error) {
	top := slices.ContainsFunc(l.tokens, func(t tmplToken) bool { return !t.action && !t.directive && t.text == "files" })
	if top {
		at, insert, present, err := placeAfterFiles(l.db, l.tokens)
		if err != nil || present {
			return 0, 0, "", present, err
		}
		end := l.tokens[at].end
		return end, end, " " + strings.Join(insert, " "), false, nil
	}
	var choice *tmplToken
	for i, t := range l.tokens {
		switch {
		case !t.action && !t.directive && t.text == Module:
			return 0, 0, "", false, fmt.Errorf("the %s line lists %s, and not directly after files as C4 places it", l.db, Module)
		case t.directive && alternativesWithFiles(t.text):
			if choice != nil {
				return 0, 0, "", false, fmt.Errorf("the %s line lists files in more than one of its directives", l.db)
			}
			choice = &l.tokens[i]
		case t.directive && strings.Contains(t.text, Module):
			return 0, 0, "", false, fmt.Errorf("the %s line names %s inside %s", l.db, Module, t.text)
		}
	}
	if choice == nil {
		return 0, 0, "", false, fmt.Errorf("the %s line does not list files, so there is no place for %s directly after it", l.db, Module)
	}
	head, body, _ := strings.Cut(choice.text[1:len(choice.text)-1], ":")
	alts := strings.Split(body, "|")
	present = true
	for k, alt := range alts {
		tokens, err := tokenizeTemplate(alt, 0)
		if err != nil {
			return 0, 0, "", false, err
		}
		at, insert, there, err := placeAfterFiles(l.db, tokens)
		if err != nil {
			return 0, 0, "", false, err
		}
		if !there {
			present = false
			end := tokens[at].end
			alts[k] = alt[:end] + " " + strings.Join(insert, " ") + alt[end:]
		}
	}
	if present {
		return 0, 0, "", true, nil
	}
	return choice.start, choice.end, "{" + head + ":" + strings.Join(alts, "|") + "}", false, nil
}

// alternativesWithFiles reports whether a directive is an {if ...:A|B}
// whose every alternative lists files.
func alternativesWithFiles(d string) bool {
	head, body, ok := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(d, "{"), "}"), ":")
	if !ok || !strings.HasPrefix(head, "if ") || !strings.Contains(body, "|") {
		return false
	}
	for alt := range strings.SplitSeq(body, "|") {
		if !slices.Contains(strings.Fields(alt), "files") {
			return false
		}
	}
	return true
}

// AddModuleTemplate returns an authselect nsswitch.conf template with the
// module listed as C4 says on every passwd, group and initgroups line, and
// whether that changed it. On a group line whose files has [SUCCESS=merge]
// after it, the module goes after that action and gets the same action, so
// that merging goes on through it. Every other byte stays as it was.
func AddModuleTemplate(content []byte) ([]byte, bool, error) {
	lines := strings.Split(string(content), "\n")
	found, err := templateLines(lines)
	if err != nil {
		return nil, false, err
	}
	for _, m := range moduleLines {
		if m.required && !slices.ContainsFunc(found, func(l tmplLine) bool { return l.db == m.db }) {
			return nil, false, fmt.Errorf("no %s line", m.db)
		}
	}
	changed := false
	for _, l := range found {
		from, to, repl, present, err := lineEdit(l)
		if err != nil {
			return nil, false, err
		}
		if present {
			continue
		}
		line := lines[l.index]
		lines[l.index] = line[:from] + repl + line[to:]
		changed = true
	}
	return []byte(strings.Join(lines, "\n")), changed, nil
}

// checkModuleListed checks a generated nsswitch.conf: the module is where
// C4 puts it on the passwd and group lines, and on an initgroups line.
func checkModuleListed(content []byte) error {
	_, changed, err := AddModuleTemplate(content)
	if err != nil {
		return err
	}
	if changed {
		return errors.New("a line does not list it")
	}
	return nil
}

// moduleListed reports whether nsswitch.conf names the module on a line C4
// changes.
func moduleListed(content []byte) (bool, error) {
	found, err := templateLines(strings.Split(string(content), "\n"))
	if err != nil {
		return false, err
	}
	for _, l := range found {
		for _, t := range l.tokens {
			if t.text == Module || t.directive && strings.Contains(t.text, Module) {
				return true, nil
			}
		}
	}
	return false, nil
}

// SessionHookLines are the session hook's lines as a PAM stack has them:
// the session lines of the pam-auth-update profile session.PAMConfig, so
// that both families run the same hook with the same condition, and
// HomesHookLines those of its check of the homes mount,
// session.HomesPAMConfig.
func SessionHookLines() []string { return hookLines(session.PAMConfig) }

// HomesHookLines: see SessionHookLines.
func HomesHookLines() []string { return hookLines(session.HomesPAMConfig) }

func hookLines(config []byte) []string {
	var out []string
	in := false
	for line := range strings.SplitSeq(string(config), "\n") {
		switch {
		case line == "Session:":
			in = true
		case in && strings.HasPrefix(line, "\t"):
			control, rest, _ := strings.Cut(strings.TrimPrefix(line, "\t"), "\t")
			out = append(out, fmt.Sprintf("%-12s%-45s%s", "session", control, rest))
		default:
			in = false
		}
	}
	return out
}

// The comments that mark the hook's lines in a stack.
const (
	sessionHookComment = "# Bunkhouse session hook: dotfiles and secret links of managed accounts"
	homesHookComment   = "# Bunkhouse homes check: before pam_systemd, so a login keeps its session while the shared homes server is down"
)

// AddSessionHookTemplate returns an authselect PAM stack template with the
// session hook's lines after its last session line, as pam-auth-update
// places an additional session module of priority 0, and the lines of its
// check of the homes mount before pam_systemd, as pam-auth-update places
// one of priority 1; and whether that changed it. Each pair's first line
// skips the second for an account that is not managed, so the two stay
// together.
func AddSessionHookTemplate(content []byte) ([]byte, bool, error) {
	lines := strings.Split(string(content), "\n")
	homes, addedHomes, err := addHook(lines, HomesHookLines(), homesHookComment, true)
	if err != nil {
		return nil, false, err
	}
	all, addedSession, err := addHook(homes, SessionHookLines(), sessionHookComment, false)
	if err != nil {
		return nil, false, err
	}
	if !addedHomes && !addedSession {
		return content, false, nil
	}
	return []byte(strings.Join(all, "\n")), true, nil
}

// addHook adds the pair hook to lines, with comment, after the last session
// line, or with beforeSystemd before the session line of pam_systemd where
// there is one. A pair that is there already is checked and kept.
func addHook(lines, hook []string, comment string, beforeSystemd bool) ([]string, bool, error) {
	if len(hook) != 2 {
		return nil, false, fmt.Errorf("a hook has %d lines, and its first skips exactly one", len(hook))
	}
	args, _ := agentArgs(strings.Fields(hook[1]))
	last, at, systemd := -1, -1, -1
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "session" || f[0] == "-session") {
			last = i
			if systemd < 0 && slices.Contains(f, "pam_systemd.so") {
				systemd = i
			}
		}
		if a, ok := agentArgs(f); ok && slices.Equal(a, args) {
			if at >= 0 {
				return nil, false, fmt.Errorf("the line that runs %s %s is there twice", AgentPath, strings.Join(args, " "))
			}
			at = i
		}
	}
	if at >= 0 {
		if at < 1 || strings.Join(strings.Fields(lines[at-1]), " ") != strings.Join(strings.Fields(hook[0]), " ") ||
			strings.Join(strings.Fields(lines[at]), " ") != strings.Join(strings.Fields(hook[1]), " ") {
			return nil, false, fmt.Errorf("the line that runs %s %s is there, and not as enrollment puts it", AgentPath, strings.Join(args, " "))
		}
		return lines, false, nil
	}
	if last < 0 {
		return nil, false, errors.New("no session line")
	}
	where := last + 1
	if beforeSystemd && systemd >= 0 {
		where = systemd
	}
	add := append([]string{comment}, hook...)
	return slices.Insert(slices.Clone(lines), where, add...), true, nil
}

// agentArgs returns the arguments after AgentPath on a line of a PAM stack,
// split into fields, and whether the line runs it.
func agentArgs(fields []string) ([]string, bool) {
	i := slices.Index(fields, AgentPath)
	if i < 0 {
		return nil, false
	}
	return fields[i+1:], true
}
