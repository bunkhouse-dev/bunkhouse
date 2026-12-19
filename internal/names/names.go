// Package names checks the form of the names a policy holds: the pattern and
// the length that C1 gives each kind of name
// (docs/contracts/C1-policy-repo.md, "Names").
//
// There is one function for each row of that table. Each returns nil for a
// name of the right form, and otherwise an error that says which part of the
// rule the name breaks. The error does not repeat the name, so a caller that
// puts it in a message quotes the name itself.
//
// Besides the form, RefusedLocalGroup holds C1's list of refused local
// groups, which C2 has hosts check in a snapshot's allowed_local_groups, and
// ReservedPrefix the prefixes that start no managed name, which C2 has hosts
// check in an outer payload. C1's other rules about names are not here: the
// reserved names and the rule that the name derived from a username must be
// free. Those are for `bunkhouse check`, and what a host checks about names
// is in C2 and C3.
//
// This is the one implementation of these rules for every Go program but
// the SSH key lookup, whose fence keeps it to internal/authkeys: that copy
// is held to this one by its tests.
//
// The package uses the standard library only, and no regular expressions, so
// that any program may link it.
package names

import (
	"errors"
	"fmt"
	"strings"
)

// AdminSuffix ends the name of every admin account, and of nothing else that
// is managed. C1, Names: "The -admin ending is kept for admin accounts. It is
// refused in usernames and in the names of managed groups, and nowhere else."
const AdminSuffix = "-admin"

// Username checks the name of a person or a service account. C1:
// "^[a-z][a-z0-9_-]{0,25}$, does not end in -admin".
//
// The name of an admin in admins.yaml follows the same rule: C1, "follows the
// username pattern; it is a label".
func Username(s string) error {
	if err := UsernamePattern(s); err != nil {
		return err
	}
	if strings.HasSuffix(s, AdminSuffix) {
		return errors.New("a username does not end in -admin")
	}
	return nil
}

// UsernamePattern checks a name against the username pattern of C1 and its
// length, "^[a-z][a-z0-9_-]{0,25}$", and no more: Username adds the rule
// about the -admin ending.
func UsernamePattern(s string) error {
	return check(s, "a username", 26, false, true)
}

// AdminName checks the name of an admin, as admins.yaml, an admins record
// and the admin of a signature entry hold it. C1: "follows the username
// pattern; it is a label". It is the pattern and its length, and no more: C1
// refuses the -admin ending "in usernames and in the names of managed groups,
// and nowhere else", and an admin's name is neither.
func AdminName(s string) error {
	return check(s, "an admin name", 26, false, true)
}

// AdminAccount checks the name of an admin account. C1: "a person's username
// followed by -admin". What is in front of the ending must itself pass
// Username, so the name has at most 32 characters.
func AdminAccount(s string) error {
	owner, found := strings.CutSuffix(s, AdminSuffix)
	if !found {
		return errors.New("an admin account name ends in -admin")
	}
	if err := Username(owner); err != nil {
		return fmt.Errorf("an admin account name is a username followed by -admin: %w", err)
	}
	return nil
}

// Group checks the name of a managed group. C1: "^[a-z][a-z0-9_-]{0,31}$, and
// does not end in -admin".
func Group(s string) error {
	if err := GroupPattern(s); err != nil {
		return err
	}
	if strings.HasSuffix(s, AdminSuffix) {
		return errors.New("a group name does not end in -admin")
	}
	return nil
}

// GroupPattern checks a name against the group name pattern of C1 and its
// length, "^[a-z][a-z0-9_-]{0,31}$", and no more: Group adds the rule about
// the -admin ending.
func GroupPattern(s string) error {
	return check(s, "a group name", 32, false, true)
}

// TagHostSecret checks the name of a tag, of a host or of a secret, which
// share one row of the table. C1: "^[a-z][a-z0-9-]{0,62}$". Such a name may
// end in -admin.
func TagHostSecret(s string) error {
	return check(s, "a tag, host or secret name", 63, false, false)
}

// Addon checks the name of an add-on. C1, Names: "Add-on name |
// ^[a-z][a-z0-9-]{0,62}$", the pattern of a tag name.
func Addon(s string) error {
	return check(s, "an add-on name", 63, false, false)
}

// TagRef checks a reference to a tag, as a host's tags hold it: "tag:" and
// a tag name (C1, "machines/enrolled.yaml").
func TagRef(s string) error {
	name, ok := strings.CutPrefix(s, "tag:")
	if !ok {
		return errors.New(`a tag reference starts with "tag:"`)
	}
	if err := TagHostSecret(name); err != nil {
		return fmt.Errorf("a tag reference is tag: and a tag name: %w", err)
	}
	return nil
}

// LocalGroup checks the name of a local group, as local_groups and
// allowed_local_groups hold it. C1: "^[a-z_][a-z0-9_-]{0,31}$". It may end
// in -admin, because it names a group that already exists on the machine.
func LocalGroup(s string) error {
	return check(s, "a local group name", 32, true, true)
}

// refusedLocalGroups are the local groups that give root, or close to it, on
// a default install. C1, Names: "root, sudo, admin, wheel, disk, kmem,
// shadow, staff, docker, lxd, incus-admin and libvirt. None may appear in a
// protected tag's allowed_local_groups."
var refusedLocalGroups = [...]string{
	"root", "sudo", "admin", "wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "incus-admin", "libvirt",
}

// RefusedLocalGroup reports whether s is one of the refused local groups of
// C1. The list "is a floor that catches the well-known cases", and a group
// that is not on it is not thereby harmless.
func RefusedLocalGroup(s string) bool {
	for _, refused := range refusedLocalGroups {
		if s == refused {
			return true
		}
	}
	return false
}

// reservedPrefixes start no account or group name that Bunkhouse manages.
// C1, "Names and IDs": no managed name may "start with systemd- or
// bunkhouse-". C2, Outer bundle: "No account or group name starts with
// bunkhouse- or systemd-. Hosts check this themselves."
var reservedPrefixes = [...]string{"systemd-", "bunkhouse-"}

// ReservedPrefix returns the reserved prefix that s starts with, or "".
func ReservedPrefix(s string) string {
	for _, p := range reservedPrefixes {
		if strings.HasPrefix(s, p) {
			return p
		}
	}
	return ""
}

// BundleKey checks the name of a bundle key, which C2 calls a bundle key id.
// C1: "^[a-z][a-z0-9-]{0,31}$".
func BundleKey(s string) error {
	return check(s, "a bundle key name", 32, false, false)
}

// check applies a pattern of the one shape all the names have: a first
// character, then up to most-1 more. The first is a small letter, or an
// underscore where underscoreFirst allows it. The others are small letters,
// digits and hyphens, and underscores where underscoreRest allows them. kind
// names the kind of name in the error, with its article.
func check(s, kind string, most int, underscoreFirst, underscoreRest bool) error {
	if len(s) < 1 || len(s) > most {
		return fmt.Errorf("%s has 1 to %d characters", kind, most)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z':
		case c == '_' && (underscoreFirst || i > 0 && underscoreRest):
		case i > 0 && ('0' <= c && c <= '9' || c == '-'):
		case i == 0:
			return fmt.Errorf("%s starts with %s", kind, firstSet(underscoreFirst))
		default:
			return fmt.Errorf("%s holds only %s", kind, restSet(underscoreRest))
		}
	}
	return nil
}

func firstSet(underscore bool) string {
	if underscore {
		return "a small letter or an underscore"
	}
	return "a small letter"
}

func restSet(underscore bool) string {
	if underscore {
		return "small letters, digits, hyphens and underscores"
	}
	return "small letters, digits and hyphens"
}
