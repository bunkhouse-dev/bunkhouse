package outer

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"bunkhouse.io/internal/names"
)

// The name rules of C1, "Names", that the outer payload uses, applied with
// internal/names, and the string rules of C2, "Value rules". The messages
// are the payload's own.

func lower(c byte) bool { return 'a' <= c && c <= 'z' }
func digit(c byte) bool { return '0' <= c && c <= '9' }

// match reports whether s is 1 to max bytes, the first of which passes first
// and the rest rest.
func match(s string, max int, first, rest func(byte) bool) bool {
	if len(s) < 1 || len(s) > max || !first(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !rest(s[i]) {
			return false
		}
	}
	return true
}

// checkUsername applies the rules for the username of a normal account. C1,
// Names: "^[a-z][a-z0-9_-]{0,25}$, does not end in -admin". C3, R2: a name
// ending in -admin comes only from the snapshot, and a bundle that breaks
// this is rejected. The derived-name rule of C1 is for bunkhouse check.
func checkUsername(s string) error {
	if names.UsernamePattern(s) != nil {
		return fmt.Errorf("%s is not a username: a small letter, then up to 25 small letters, digits, underscores and hyphens", quote(s))
	}
	return checkManagedName(s)
}

// checkGroupName applies the rules for the name of a managed group. C1,
// Names: "^[a-z][a-z0-9_-]{0,31}$, and does not end in -admin".
func checkGroupName(s string) error {
	if names.GroupPattern(s) != nil {
		return fmt.Errorf("%s is not a group name: a small letter, then up to 31 small letters, digits, underscores and hyphens", quote(s))
	}
	return checkManagedName(s)
}

// checkManagedName applies the two rules that usernames and managed group
// names share in the outer payload: no -admin ending (C1, Names; C3, R2) and
// no reserved prefix (C2, Outer bundle: "No account or group name starts
// with bunkhouse- or systemd-. Hosts check this themselves.").
func checkManagedName(s string) error {
	if strings.HasSuffix(s, names.AdminSuffix) {
		return fmt.Errorf("%s ends in -admin, which only an admin account of the snapshot may (R2)", quote(s))
	}
	if prefix := names.ReservedPrefix(s); prefix != "" {
		return fmt.Errorf("%s starts with %s, which no account or group name may", quote(s), prefix)
	}
	return nil
}

// checkLocalGroupName applies the rule for a local group name. C1, Names:
// "^[a-z_][a-z0-9_-]{0,31}$". It may end in -admin (C2, Outer bundle).
//
// C2 is silent on the reserved prefixes for local groups. A local group named
// bunkhouse-... could only be one of Bunkhouse's own groups, such as
// bunkhouse-people, so it is refused. systemd-... is allowed, because groups
// such as systemd-journal exist on the machine and the host's own checks (R3)
// stand before anyone is added.
func checkLocalGroupName(s string) error {
	if names.LocalGroup(s) != nil {
		return fmt.Errorf("%s is not a local group name: a small letter or underscore, then up to 31 small letters, digits, underscores and hyphens", quote(s))
	}
	if strings.HasPrefix(s, "bunkhouse-") {
		return fmt.Errorf("%s starts with bunkhouse-, which names a group of Bunkhouse's own", quote(s))
	}
	return nil
}

// checkTagOrSecretName applies the rule for a tag or secret name. C1, Names:
// "^[a-z][a-z0-9-]{0,62}$".
func checkTagOrSecretName(what, s string) error {
	if names.TagHostSecret(s) != nil {
		return fmt.Errorf("%s is not a %s name: a small letter, then up to 62 small letters, digits and hyphens", quote(s), what)
	}
	return nil
}

// checkOrgID applies the rule for an org id. C2: it "matches
// ^org-[a-z0-9]{10}$".
func checkOrgID(s string) error {
	rest, ok := strings.CutPrefix(s, "org-")
	if !ok || len(rest) != 10 || !match(rest, 10, alnum, alnum) {
		return fmt.Errorf("%s is not an org id: org- and 10 small letters and digits", quote(s))
	}
	return nil
}

func alnum(c byte) bool { return lower(c) || digit(c) }

// checkSourceID applies the rule for a source id. C2: it "is 1 to 128
// characters and matches ^[A-Za-z0-9._:-]+$".
func checkSourceID(s string) error {
	ok := func(c byte) bool {
		return lower(c) || 'A' <= c && c <= 'Z' || digit(c) || c == '.' || c == '_' || c == ':' || c == '-'
	}
	if !match(s, 128, ok, ok) {
		return fmt.Errorf("%s is not a source id: 1 to 128 letters, digits, dots, underscores, colons and hyphens", quote(s))
	}
	return nil
}

// checkApprovalID applies the rule for an approval id. C2: it "matches
// ^apr-[0-9a-hjkmnp-tv-z]{26}$", the alphabet of Crockford's base32.
func checkApprovalID(s string) error {
	rest, ok := strings.CutPrefix(s, "apr-")
	crockford := func(c byte) bool {
		return digit(c) || lower(c) && c != 'i' && c != 'l' && c != 'o' && c != 'u'
	}
	if !ok || len(rest) != 26 || !match(rest, 26, crockford, crockford) {
		return fmt.Errorf("%s is not an approval id: apr- and 26 characters of Crockford's base32 in small letters", quote(s))
	}
	return nil
}

// checkShell applies the rule for a shell. C1, people/extras.yaml: "shell
// matches ^/[A-Za-z0-9._/-]{1,63}$".
func checkShell(s string) error {
	rest := func(c byte) bool {
		return lower(c) || 'A' <= c && c <= 'Z' || digit(c) || c == '.' || c == '_' || c == '/' || c == '-'
	}
	if !match(s, 64, func(c byte) bool { return c == '/' }, rest) || len(s) < 2 {
		return fmt.Errorf("%s is not a shell: / and 1 to 63 letters, digits, dots, underscores, slashes and hyphens", quote(s))
	}
	return nil
}

// checkRepoURL applies the rule for a repo URL. C1, people/extras.yaml:
// "repo is an https:// URL of at most 200 characters".
//
// C1 does not say what makes a string a URL. The stricter reading is taken:
// printable ASCII with no space, a scheme of exactly https, a host, and no
// user information, which would carry a credential into a payload that may
// sit on a public URL.
func checkRepoURL(s string) error {
	if len(s) > 200 {
		return fmt.Errorf("a repo URL has at most 200 characters, and this has %d", len(s))
	}
	if !strings.HasPrefix(s, "https://") {
		return errors.New("a repo URL starts with https://")
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return fmt.Errorf("a repo URL is printable ASCII with no space, and byte %d is 0x%02x", i, s[i])
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("a repo URL parses as a URL: %v", err)
	}
	if u.Scheme != "https" || u.Host == "" || u.Opaque != "" {
		return errors.New("a repo URL is https:// and a host")
	}
	if u.User != nil {
		return errors.New("a repo URL carries no user name or password")
	}
	return nil
}

// checkDotfilePath applies the rule for a dotfile's path. C2, Outer bundle:
// "path is relative, of 1 to 8 segments matching ^[A-Za-z0-9._-]{1,64}$,
// none equal to . or ..".
//
// The segments are counted before the path is split, so that a long path of
// slashes is refused without a string for each of them.
func checkDotfilePath(s string) error {
	if n := strings.Count(s, "/") + 1; n > 8 {
		return fmt.Errorf("%s has %d segments, and a dotfile's path has 1 to 8", quote(s), n)
	}
	ok := func(c byte) bool {
		return lower(c) || 'A' <= c && c <= 'Z' || digit(c) || c == '.' || c == '_' || c == '-'
	}
	for _, segment := range strings.Split(s, "/") {
		if !match(segment, 64, ok, ok) || segment == "." || segment == ".." {
			return fmt.Errorf("%s is not a relative path of segments of 1 to 64 letters, digits, dots, underscores and hyphens, none of them . or .. (%s)", quote(s), quote(segment))
		}
	}
	return nil
}

// checkGecos applies the rest of the gecos rule, once the decoder has held
// the string to the characters any string may hold. C2: gecos "is 1 to 128
// bytes of UTF-8 with no :".
func checkGecos(s string) error {
	if len(s) < 1 || len(s) > 128 {
		return fmt.Errorf("a gecos has 1 to 128 bytes, and this has %d", len(s))
	}
	if strings.Contains(s, ":") {
		return errors.New("a gecos holds no colon")
	}
	return nil
}
