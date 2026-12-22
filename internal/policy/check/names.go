package check

import (
	"slices"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
)

// The patterns of C1, "Names", the refused local groups and the reserved
// prefixes are in internal/names. The reserved names are here, because only
// `bunkhouse check` holds a name to them.

// adminSuffix is the ending kept for admin accounts.
const adminSuffix = names.AdminSuffix

// reservedNames stands in for C1's data file of reserved names, which has a
// version and is published with each release, and is not written yet. It
// holds the names C1 lists and the static users and groups of Debian's
// base-passwd, with the users and groups that the base installs of Debian
// and Ubuntu add. When the data file exists it replaces this list.
var reservedNames = []string{
	// The names C1 lists.
	"root", "daemon", "adm", "sudo", "wheel", "admin", "docker", "lxd",
	"libvirt", "disk", "shadow", "users", "staff", "nobody", "nogroup",
	// base-passwd.
	"bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp",
	"proxy", "www-data", "backup", "list", "irc", "gnats", "tty", "kmem",
	"dialout", "fax", "voice", "cdrom", "floppy", "tape", "audio", "dip",
	"operator", "src", "utmp", "video", "sasl", "plugdev",
	// Added by the base installs.
	"_apt", "_ssh", "crontab", "input", "kvm", "landscape", "messagebus",
	"netdev", "polkitd", "render", "sgx", "sshd", "syslog", "tcpdump", "tss",
	"uuidd",
}

// reserved reports whether a managed name is reserved: one of the names or
// starting with one of the prefixes.
func reserved(name string) bool {
	return slices.Contains(reservedNames, name) || names.ReservedPrefix(name) != ""
}

// ReservedName reports whether name is reserved: one of the reserved names
// or starting with a reserved prefix. No managed account or group ever has
// it.
func ReservedName(name string) bool { return reserved(name) }

// derivedNameTaken says why <username>-admin is not free, or returns "". C1,
// "The derived name must be free": a username is refused "if
// <username>-admin is a reserved name, is a refused local group, or starts
// with a reserved prefix."
func derivedNameTaken(username string) string {
	derived := username + adminSuffix
	switch {
	case names.RefusedLocalGroup(derived):
		return "is a refused local group"
	case slices.Contains(reservedNames, derived):
		return "is a reserved name"
	}
	if p := names.ReservedPrefix(derived); p != "" {
		return "starts with the reserved prefix " + p
	}
	return ""
}

// addons are the add-ons that Bunkhouse ships. C1, "machines/<tag>.yaml":
// "Bunkhouse ships postgres-roles and mysql-roles". Another name is a
// follow-up, not an error: a team may install its own.
var addons = []string{"postgres-roles", "mysql-roles"}

// UsernameProblem says why name cannot be a new username by the rules that
// need no other name: its pattern, the -admin ending, the reserved names,
// the names Windows keeps for devices, and "The derived name must be free".
// It returns "" for a usable name.
func UsernameProblem(name string) string {
	switch {
	case names.Username(name) != nil:
		return "does not match ^[a-z][a-z0-9_-]{0,25}$ or ends in -admin"
	case reserved(name):
		return "is reserved"
	case load.WindowsDevice(name):
		return "is a name Windows keeps for a device, so its key file could not be checked out there"
	}
	if why := derivedNameTaken(name); why != "" {
		return "has the admin account name " + name + adminSuffix + ", which " + why
	}
	return ""
}

// GroupNameProblem says why name cannot be a new managed group's name by
// the rules that need no other name, or returns "".
func GroupNameProblem(name string) string {
	switch {
	case names.Group(name) != nil:
		return "does not match ^[a-z][a-z0-9_-]{0,31}$ or ends in -admin"
	case reserved(name):
		return "is reserved"
	}
	return ""
}
