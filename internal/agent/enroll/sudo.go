package enroll

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"bunkhouse.io/internal/osrelease"
)

// C3: "Sudo rules are written only while the host's active sudo is classic
// sudo." On Ubuntu 26.04 the command sudo is sudo-rs, which cannot enforce
// a rule's NOTAFTER, and classic sudo is installed beside it as sudo.ws, or
// can be, from the package sudo. The alternatives group sudo chooses
// between them. Enrollment switches that group to classic sudo, records
// what it changed in SudoSwitchPath, and unenrollment puts it back.
const (
	// SudoGroup is the alternatives group of the command sudo, and
	// ClassicSudo the alternative that is classic sudo.
	SudoGroup   = "sudo"
	ClassicSudo = "/usr/bin/sudo.ws"

	// SudoPackage is the package of classic sudo.
	SudoPackage = "sudo"

	// SudoSwitchPath is enrollment's record of the switch.
	SudoSwitchPath = ConfigDir + "/classic-sudo.json"
)

// sudoSwitch is what SudoSwitchPath holds: the group sudo as it was before
// enrollment, and whether enrollment installed classic sudo.
type sudoSwitch struct {
	// Mode is "auto" or "manual", and Value the alternative a manual
	// group pointed at.
	Mode  string `json:"mode"`
	Value string `json:"value,omitempty"`

	// Installed says that enrollment installed SudoPackage, and
	// PackageBefore is dpkg's status of it before. Unenrolling purges the
	// package unless it was "rc", removed with its configuration files
	// left, as it then leaves it again.
	Installed     bool   `json:"installed,omitempty"`
	PackageBefore string `json:"package_before,omitempty"`
}

// alternatives is what update-alternatives --query says of a group: its
// mode, the alternative it points at, and the visudo of each alternative.
type alternatives struct {
	mode, value string
	visudo      map[string]string
}

func parseAlternatives(out []byte) (alternatives, error) {
	a := alternatives{visudo: map[string]string{}}
	current := ""
	for line := range strings.SplitSeq(string(out), "\n") {
		key, value, _ := strings.Cut(line, ": ")
		switch {
		case key == "Status":
			a.mode = value
		case key == "Value":
			a.value = value
		case key == "Alternative":
			current = value
			a.visudo[current] = ""
		case current != "" && strings.HasPrefix(line, " visudo "):
			a.visudo[current] = strings.TrimPrefix(line, " visudo ")
		}
	}
	if a.mode != "auto" && a.mode != "manual" {
		return alternatives{}, fmt.Errorf("update-alternatives --query %s: no Status line", SudoGroup)
	}
	return a, nil
}

func (e *Enroller) sudoAlternatives() (alternatives, bool, error) {
	out, found, err := e.Host.Alternatives(SudoGroup)
	if err != nil || !found {
		return alternatives{}, found, err
	}
	a, err := parseAlternatives(out)
	return a, err == nil, err
}

func (e *Enroller) readSudoSwitch() (*sudoSwitch, error) {
	b, err := e.Host.ReadFile(SudoSwitchPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s sudoSwitch
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", SudoSwitchPath, err)
	}
	return &s, nil
}

func (e *Enroller) writeSudoSwitch(s sudoSwitch) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return e.writeIfChanged(SudoSwitchPath, append(b, '\n'), 0o644)
}

// classicSudo makes classic sudo the host's sudo where the alternatives
// group sudo chooses another, installing it first if the host's package
// sources have it. It switches only once classic sudo has passed the
// host's sudo rules (visudo -c) and grants every local account that the
// current sudo grants anything something too, so that no local admin
// loses sudo. Where it cannot switch it says why and changes nothing, and
// enrollment goes on: the agent then writes no sudo rules.
func (e *Enroller) classicSudo(p *plan) error {
	if classic, err := e.Host.SudoIsClassic(); err != nil || classic {
		return err
	}
	// The RHEL family's sudo is classic sudo, with no other sudo to
	// choose between: a host where it is not is one without sudo.
	if e.family == osrelease.RHEL {
		e.say("This host has no sudo, so the agent writes no sudo rules. Install it with dnf install sudo, and the agent starts writing them.")
		return nil
	}
	alts, found, err := e.sudoAlternatives()
	if err != nil {
		return err
	}
	if !found || alts.value == ClassicSudo {
		e.say("This host's sudo is not classic sudo, and update-alternatives does not choose it, so it is left as it is. The agent writes sudo rules only under classic sudo, which enforces their expiry (NOTAFTER): install the package %s so that the command sudo is classic sudo, and the agent starts writing them.", SudoPackage)
		return nil
	}
	refuse := func(format string, args ...any) {
		e.say("This host's sudo is %s, which cannot enforce the expiry (NOTAFTER) of the agent's sudo rules, and it is left as it is: "+format+
			" Until the command sudo is classic sudo, the agent writes no sudo rules; enrolling again tries the switch again.", append([]any{alts.value}, args...)...)
	}

	prev, err := e.readSudoSwitch()
	if err != nil {
		return err
	}
	rec := sudoSwitch{Mode: alts.mode}
	if alts.mode == "manual" {
		rec.Value = alts.value
	}
	if prev != nil {
		// The group as it was before the first enrollment is kept.
		rec = *prev
	}
	_, installed := alts.visudo[ClassicSudo]
	before := ""
	if !installed {
		if before, err = e.Host.PackageState(SudoPackage); err != nil {
			return err
		}
		if before == "ii" {
			refuse("the package %s is installed and does not offer %s as an alternative.", SudoPackage, ClassicSudo)
			return nil
		}
		rec.Installed, rec.PackageBefore = true, before
	}
	// The record is written before the change, so that unenrolling after
	// a crash puts back whatever was done.
	if err := e.writeSudoSwitch(rec); err != nil {
		return err
	}
	// undo puts back what this run changed, when it does not switch.
	undo := func() error {
		if !installed {
			if st, err := e.Host.PackageState(SudoPackage); err != nil {
				return err
			} else if st == "ii" {
				if err := e.Host.RemovePackage(SudoPackage, before != "rc"); err != nil {
					return err
				}
			}
		}
		if prev != nil {
			return e.writeSudoSwitch(*prev)
		}
		return e.Host.Remove(SudoSwitchPath)
	}

	if !installed {
		if out, err := e.Host.InstallPackage(SudoPackage); err != nil {
			refuse("classic sudo is not installed, and installing the package %s from this host's package sources failed (%s). Install it, and enroll again.",
				SudoPackage, lastLine(out, err))
			return undo()
		}
		e.say("Installed the package %s, classic sudo.", SudoPackage)
		if alts, _, err = e.sudoAlternatives(); err != nil {
			return errors.Join(err, undo())
		}
	}
	visudo := alts.visudo[ClassicSudo]
	if visudo == "" {
		refuse("update-alternatives names no visudo for %s.", ClassicSudo)
		return undo()
	}
	out, ok, err := e.Host.CheckSudoers(visudo)
	if err != nil {
		return errors.Join(err, undo())
	}
	if !ok {
		refuse("classic sudo refuses the host's sudo rules (%s -c: %s). Fix them, and enroll again.", visudo, firstProblem(out))
		return undo()
	}
	lose, err := e.wouldLoseSudo(p.local)
	if err != nil {
		return errors.Join(err, undo())
	}
	if len(lose) > 0 {
		refuse("classic sudo would grant nothing to %s, whom it grants something now.", strings.Join(lose, ", "))
		return undo()
	}
	if err := e.Host.SetAlternative(SudoGroup, ClassicSudo); err != nil {
		return err
	}
	if classic, err := e.Host.SudoIsClassic(); err != nil {
		return err
	} else if !classic {
		return fmt.Errorf("update-alternatives --set %s %s did not make the command sudo classic sudo", SudoGroup, ClassicSudo)
	}
	e.say("This host's sudo was %s, which cannot enforce the expiry (NOTAFTER) of the agent's sudo rules. Switched the command sudo to classic sudo, %s, with update-alternatives, after checking that it reads the host's sudo rules (%s -c) and grants every local account what it had. bunkhoused unenroll switches it back.",
		alts.value, ClassicSudo, visudo)
	return nil
}

// wouldLoseSudo returns the local accounts that the current sudo grants
// something and classic sudo grants nothing, by `sudo -l -U`, and those
// it cannot ask about.
func (e *Enroller) wouldLoseSudo(local []string) ([]string, error) {
	var lose []string
	for _, name := range local {
		now, _, _, err := e.Host.SudoList("sudo", name)
		if err != nil {
			lose = append(lose, name+" (not asked: "+err.Error()+")")
			continue
		}
		if !mayRun(now, name) {
			continue
		}
		classic, _, installed, err := e.Host.SudoList("sudo.ws", name)
		if err != nil {
			return nil, err
		}
		if !installed || !mayRun(classic, name) {
			lose = append(lose, name)
		}
	}
	return lose, nil
}

// mayRun reports whether `sudo -l -U name` listed rules: classic sudo and
// sudo-rs both start the list with this line.
func mayRun(out []byte, name string) bool {
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.HasPrefix(line, "User "+name+" may run the following commands on ") {
			return true
		}
	}
	return false
}

// firstProblem is the first line of visudo's answer that is not "parsed
// OK".
func firstProblem(out []byte) string {
	for line := range strings.SplitSeq(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasSuffix(line, "parsed OK") {
			return line
		}
	}
	return "no reason given"
}

func lastLine(out []byte, err error) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if l := lines[len(lines)-1]; l != "" {
		return l
	}
	return err.Error()
}

// restoreSudo puts the group sudo back as it was before enrollment, and
// removes classic sudo if enrollment installed it, unless the group has
// been changed since. The agent's sudo rules are gone by then, so sudo-rs
// does not meet a rule it cannot read.
func (e *Enroller) restoreSudo() error {
	rec, err := e.readSudoSwitch()
	if err != nil || rec == nil {
		return err
	}
	alts, found, err := e.sudoAlternatives()
	if err != nil {
		return err
	}
	back := found
	switch {
	case !found:
	case alts.mode == rec.Mode && (rec.Mode == "auto" || alts.value == rec.Value):
		// As it was: a crash came before the switch, or after this step.
	case alts.mode == "manual" && alts.value == ClassicSudo:
		to := ""
		if _, ok := alts.visudo[rec.Value]; rec.Mode == "manual" && ok {
			to = rec.Value
		}
		if err := e.Host.SetAlternative(SudoGroup, to); err != nil {
			return err
		}
		e.say("Switched the command sudo back to %s, as it was before enrollment.", cmpOr(to, "the alternative update-alternatives chooses itself"))
	default:
		back = false
		e.say("The command sudo has been switched to %s since enrollment, so it is left as it is.", alts.value)
	}
	if rec.Installed && back {
		st, err := e.Host.PackageState(SudoPackage)
		if err != nil {
			return err
		}
		if classic, err := e.Host.SudoIsClassic(); err != nil {
			return err
		} else if st == "ii" && !classic {
			if err := e.Host.RemovePackage(SudoPackage, rec.PackageBefore != "rc"); err != nil {
				e.say("Could not remove the package %s, which enrollment installed, so it is left: %v", SudoPackage, err)
			} else {
				e.say("Removed the package %s, which enrollment installed.", SudoPackage)
			}
		}
	}
	return e.Host.Remove(SudoSwitchPath)
}
