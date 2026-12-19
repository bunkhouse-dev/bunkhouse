// Package name holds the name patterns of C1, "Names", that the login-path
// files and the key lookup check.
//
// They are the rules of internal/names, which the key lookup's fence keeps
// it from linking (internal/fence). They live here, inside internal/authkeys,
// where only the login-path code can import them, and a test holds them to
// internal/names.
//
// The patterns are checked by hand rather than with regexp, so that the key
// lookup, which sshd runs on every login, does not link or compile a regular
// expression.
package name

import "strings"

// adminSuffix ends every admin account name and no other account name (C1,
// "Names": "The -admin ending is kept for admin accounts").
const adminSuffix = "-admin"

// lowerStart reports whether s starts with a lowercase letter and every other
// byte is a lowercase letter, a digit, '_' or '-', with at most maxRest bytes
// after the first: the pattern ^[a-z][a-z0-9_-]{0,maxRest}$.
func lowerStart(s string, maxRest int) bool {
	if len(s) == 0 || len(s) > 1+maxRest {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Username reports whether s follows the username pattern of C1, "Names":
// ^[a-z][a-z0-9_-]{0,25}$ and not ending in -admin. Whether its derived name
// is free is a rule for `bunkhouse check`, not for a host (C2, "Value rules").
func Username(s string) bool {
	return lowerStart(s, 25) && !strings.HasSuffix(s, adminSuffix)
}

// AdminAccount reports whether s is an admin account name: a username
// followed by -admin (C1, "Names").
func AdminAccount(s string) bool {
	base, found := strings.CutSuffix(s, adminSuffix)
	return found && Username(base)
}

// Account reports whether s is an account name: a username or an admin
// account name (C4, "Terms").
func Account(s string) bool {
	return Username(s) || AdminAccount(s)
}

// ManagedGroup reports whether s follows the pattern of a managed group name
// in C1, "Names": ^[a-z][a-z0-9_-]{0,31}$ and not ending in -admin.
// bunkhouse-people follows it too.
func ManagedGroup(s string) bool {
	return lowerStart(s, 31) && !strings.HasSuffix(s, adminSuffix)
}

// Group reports whether s may name a group in the table: a managed group, or
// the private group of an account, which has the account's name (C4, "The
// table").
func Group(s string) bool {
	return ManagedGroup(s) || Account(s)
}
