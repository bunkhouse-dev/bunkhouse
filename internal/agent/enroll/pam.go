package enroll

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/session"
	"bunkhouse.io/internal/osrelease"
)

// commonSession is the session stack that pam-auth-update writes.
const commonSession = "/etc/pam.d/common-session"

// hookProfiles are the pam-auth-update profiles of the session hook and
// of its check of the homes mount.
var hookProfiles = []struct {
	name, path string
	content    []byte
}{
	{session.PAMProfile, session.PAMConfigPath, session.PAMConfig},
	{session.HomesPAMProfile, session.HomesPAMConfigPath, session.HomesPAMConfig},
}

// installSessionHook sets up the session hook (internal/agent/session): its
// two pam-auth-update profiles, enabled, and /etc/profile.d/bunkhouse.sh.
// Each is made only if the host does not have it already. A host without
// pam-auth-update's profile directory gets none and is told why: the hook
// never decides access, so enrollment goes on. On the RHEL family
// setUpAuthselect has put the PAM lines in, and this adds the profile
// script and zsh's line.
func (e *Enroller) installSessionHook() error {
	if e.family == osrelease.RHEL {
		return e.installProfileScript()
	}
	if e.PAMAuthUpdate == nil {
		return errors.New("the enroller has no way to run pam-auth-update")
	}
	if _, err := e.Host.Stat(path.Dir(session.PAMConfigPath)); errors.Is(err, fs.ErrNotExist) {
		e.say("This host has no %s, so the session hook is not set up: logins work, and dotfiles and secret links are not installed at login.", path.Dir(session.PAMConfigPath))
		return nil
	} else if err != nil {
		return err
	}
	if err := e.installProfileScript(); err != nil {
		return err
	}
	var enable []string
	stack, _ := e.Host.ReadFile(commonSession)
	for _, p := range hookProfiles {
		if err := e.writeIfChanged(p.path, p.content, 0o644); err != nil {
			return err
		}
		lines := hookLines(p.content)
		want, _ := agentArgs(strings.Fields(lines[len(lines)-1]))
		if !runsAgent(stack, want) {
			enable = append(enable, p.name)
		}
	}
	if len(enable) == 0 {
		return nil
	}
	// S2: "Remove it with pam-auth-update --package --remove, since
	// 22.04 has no --disable"; enabling is --enable.
	status, err := e.PAMAuthUpdate(append([]string{"--package", "--enable"}, enable...)...)
	if err != nil {
		return fmt.Errorf("pam-auth-update: %w", err)
	}
	if status != 0 {
		return fmt.Errorf("pam-auth-update --package --enable %s exited with status %d", strings.Join(enable, " "), status)
	}
	e.say("Enabled the session hook (%s), which installs dotfiles and secret links when a managed account logs in, and keeps a login's session while a shared homes server is down.", strings.Join(enable, ", "))
	return nil
}

// runsAgent reports whether a line of the PAM stack runs AgentPath with
// args.
func runsAgent(stack []byte, args []string) bool {
	for line := range strings.SplitSeq(string(stack), "\n") {
		if a, ok := agentArgs(strings.Fields(line)); ok && slices.Equal(a, args) {
			return true
		}
	}
	return false
}

// installProfileScript installs /etc/profile.d/bunkhouse.sh and the line
// that has zsh login shells read it.
func (e *Enroller) installProfileScript() error {
	if _, err := e.Host.Stat(path.Dir(session.ProfilePath)); errors.Is(err, fs.ErrNotExist) {
		if err := e.Host.MakeDir(path.Dir(session.ProfilePath), 0o755); err != nil {
			return err
		}
	}
	if err := e.writeIfChanged(session.ProfilePath, session.ProfileScript, 0o644); err != nil {
		return err
	}
	return e.zshLine(AddZshLine, "Added a line to %s so that zsh login shells read %s.")
}

// removeSessionHook takes the session hook out of the session stack and
// removes its files. On the RHEL family the stacks go back with authselect
// (removeModule).
func (e *Enroller) removeSessionHook() error {
	var remove []string
	for _, p := range hookProfiles {
		if _, err := e.Host.Stat(p.path); err == nil {
			remove = append(remove, p.name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if len(remove) > 0 {
		if e.PAMAuthUpdate == nil {
			return errors.New("the enroller has no way to run pam-auth-update")
		}
		status, err := e.PAMAuthUpdate(append([]string{"--package", "--remove"}, remove...)...)
		if err != nil {
			return fmt.Errorf("pam-auth-update: %w", err)
		}
		if status != 0 {
			return fmt.Errorf("pam-auth-update --package --remove %s exited with status %d", strings.Join(remove, " "), status)
		}
		for _, p := range hookProfiles {
			if err := e.removeIfThere(p.path); err != nil {
				return err
			}
		}
	}
	if err := e.zshLine(RemoveZshLine, "Took the line that reads %[2]s out of %[1]s."); err != nil {
		return err
	}
	return e.removeIfThere(session.ProfilePath)
}

// zshLine adds session.ZshLine to zsh's login profile, or takes it out,
// with edit (AddZshLine or RemoveZshLine), and says so with said, where
// zsh is installed (session.ZshProfile): zsh does not read /etc/profile.d. A host without the
// file has no zsh, and is left as it is; enrolling again after installing
// zsh adds the line.
func (e *Enroller) zshLine(edit func([]byte) ([]byte, bool), said string) error {
	zprofile := session.ZshProfile(e.family)
	info, err := e.Host.Stat(zprofile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if !info.Mode.IsRegular() {
		return fmt.Errorf("%s is not a regular file", zprofile)
	}
	b, err := e.Host.ReadFile(zprofile)
	if err != nil {
		return err
	}
	next, changed := edit(b)
	if !changed {
		return nil
	}
	if err := e.Host.WriteFile(zprofile, next, info.Mode.Perm()); err != nil {
		return err
	}
	e.say(said, zprofile, session.ProfilePath)
	return nil
}
