package session

import (
	_ "embed"

	"bunkhouse.io/internal/osrelease"
)

// PAMConfig is the pam-auth-update profile that runs the hook: in the
// session stack, optional, for accounts with a normal account's UID that
// are in bunkhouse-people (C1: "Session hook: yes" for normal accounts,
// "never" for admin accounts). pam_exec's quiet keeps its failures off the
// terminal, and without its stdout option nothing the hook writes reaches
// the session, so scp and sftp keep working.
//
//go:embed bunkhouse-session.pam-config
var PAMConfig []byte

// PAMProfile is the profile's name, and PAMConfigPath where it is
// installed.
const (
	PAMProfile    = "bunkhouse-session"
	PAMConfigPath = "/usr/share/pam-configs/" + PAMProfile
)

// HomesPAMConfig is the pam-auth-update profile of the hook's check of the
// homes mount, session-open --homes, for the same accounts. Its priority,
// 1, puts it before pam_systemd, whose profile has priority 0, so that the
// check runs before logind starts the session; it is interactive only, as
// pam_systemd is. The hook itself stays after pam_systemd, so that what it
// starts runs in the session, under the account's limits.
//
//go:embed bunkhouse-homes.pam-config
var HomesPAMConfig []byte

// HomesPAMProfile is that profile's name, and HomesPAMConfigPath where it
// is installed.
const (
	HomesPAMProfile    = "bunkhouse-homes"
	HomesPAMConfigPath = "/usr/share/pam-configs/" + HomesPAMProfile
)

// ProfileScript is /etc/profile.d/bunkhouse.sh, read by every login shell.
// For a normal account (UID 10000 to 24999) it exports the variables of
// /run/bunkhouse/accounts/<me>.env whose secret files the account can read,
// each at most 128 KiB and without a NUL byte, its value the file's content
// without trailing newlines (reading 6 of PLAN.md: env_var only in login
// shells). In an interactive shell of a normal or admin account it prints
// the notices: a managed dotfile changed under an edit, an admin dotfile
// kept aside, a shared home whose server does not answer.
//
//go:embed profile.sh
var ProfileScript []byte

// ProfilePath is where ProfileScript is installed.
const ProfilePath = "/etc/profile.d/bunkhouse.sh"

// ZshProfilePath is the file every zsh login shell reads on Debian and
// Ubuntu, and ZshProfilePathRHEL the same file on the RHEL family. zsh does
// not read /etc/profile.d, so enrollment adds ZshLine to it where zsh is
// installed, and unenrollment takes the line out again.
const (
	ZshProfilePath     = "/etc/zsh/zprofile"
	ZshProfilePathRHEL = "/etc/zprofile"
)

// ZshProfile returns the zsh login profile of a family of systems.
func ZshProfile(family osrelease.Family) string {
	if family == osrelease.RHEL {
		return ZshProfilePathRHEL
	}
	return ZshProfilePath
}

// ZshLine runs ProfileScript in a zsh login shell, in sh emulation, so that
// zsh users get the same secret variables and notices as sh and bash users.
const ZshLine = "[ -r " + ProfilePath + " ] && emulate sh -c '. " + ProfilePath + "' # Bunkhouse: secret variables and notices, as in sh and bash"
