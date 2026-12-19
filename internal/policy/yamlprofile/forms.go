package yamlprofile

import (
	"regexp"
	"strings"
)

// The forms of the unquoted values of C1's table, "YAML profile". Parse uses
// them to refuse an unquoted scalar that has no row, and the conversions use
// them for the row of their field.

// digits reports whether s is one or more of the digits 0 to 9.
func digits(s string) bool {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// integerShape reports whether s matches ^(0|[1-9][0-9]*)$, the form of the
// Integer row. The limit is not part of the form.
func integerShape(s string) bool {
	return digits(s) && (len(s) == 1 || s[0] != '0')
}

// timestampForm is the one form of a timestamp, as a layout for the time
// package. C1, "Conventions": "Timestamps are RFC 3339 in UTC with a Z, to
// the second: 2026-12-17T09:30:00Z."
const timestampForm = "2006-01-02T15:04:05Z"

// timestampShape reports whether s has the shape of timestampForm: a digit
// wherever the form has one, and the form's own character everywhere else.
// Whether the date and time exist is not part of the shape.
func timestampShape(s string) bool {
	if len(s) != len(timestampForm) {
		return false
	}
	for i := 0; i < len(timestampForm); i++ {
		if c := timestampForm[i]; '0' <= c && c <= '9' {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		} else if s[i] != c {
			return false
		}
	}
	return true
}

// durationUnit returns the length in seconds of the unit of s if s matches
// ^[1-9][0-9]{0,5}[mhd]$, and 0 if it does not.
func durationUnit(s string) int64 {
	if len(s) < 2 || len(s) > 7 || s[0] == '0' || !digits(s[:len(s)-1]) {
		return 0
	}
	return map[byte]int64{'m': 60, 'h': 60 * 60, 'd': 24 * 60 * 60}[s[len(s)-1]]
}

// sizeUnit returns the number of bytes in the unit of s if s matches
// ^[1-9][0-9]{0,5}[KMGT]$, and 0 if it does not.
func sizeUnit(s string) int64 {
	if len(s) < 2 || len(s) > 7 || s[0] == '0' || !digits(s[:len(s)-1]) {
		return 0
	}
	return map[byte]int64{'K': 1 << 10, 'M': 1 << 20, 'G': 1 << 30, 'T': 1 << 40}[s[len(s)-1]]
}

// decimalShape reports whether s matches ^(0|[1-9][0-9]{0,5})(\.[0-9]{1,2})?$,
// the quoted form of the Decimal row.
func decimalShape(s string) bool {
	whole, frac, point := strings.Cut(s, ".")
	if !integerShape(whole) || len(whole) > 6 {
		return false
	}
	return !point || len(frac) >= 1 && len(frac) <= 2 && digits(frac)
}

// reservedWord reports whether s is one of the words that the String row
// keeps out of an unquoted string: "null, true, false, yes, no, on, off, y or
// n in any letter case".
func reservedWord(s string) bool {
	switch strings.ToLower(s) {
	case "null", "true", "false", "yes", "no", "on", "off", "y", "n":
		return true
	}
	return false
}

// yamlFloat matches what YAML 1.2 reads as a floating-point number, among
// the texts an unquoted scalar of this package can have. C1, "YAML profile":
// floats are not allowed.
var yamlFloat = regexp.MustCompile(`^(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$|^\.(inf|Inf|INF|nan|NaN|NAN)$`)

// plainForm checks an unquoted scalar as Parse reads it. Its text must be
// the unquoted form of a row of C1's table: an integer, true or false, a
// timestamp, a duration, a size, or an unquoted string. Whether the value is in
// range, and which row applies, is left to the conversion of the field.
//
// So no unquoted scalar of a parsed file is something the table has no row
// for: a null, a float, a boolean other than true and false, or a number in
// another base. Those are refused here, by name.
func plainForm(n *Node) *Error {
	t := n.Text
	switch {
	case integerShape(t), t == "true", t == "false", timestampShape(t), durationUnit(t) != 0, sizeUnit(t) != 0:
		return nil
	case unquotedString(t) && !reservedWord(t):
		return nil
	case strings.ToLower(t) == "null":
		return n.errorf(ErrNull, "found the unquoted word %s, which YAML reads as a null: an empty list is written [] and an empty mapping {}, and a string with this text is written in quotes", quote(t))
	case reservedWord(t):
		return n.errorf(ErrUnquoted, "found the unquoted word %s, which YAML readers take for a boolean: a boolean is written true or false, in lowercase, and a string with this text is written in quotes", quote(t))
	case digits(t):
		return n.errorf(ErrUnquoted, "found %s, a number with a leading zero, which YAML readers may take for octal: an integer has no leading zero, and a string with this text is written in quotes", quote(t))
	case yamlFloat.MatchString(t):
		return n.errorf(ErrFloat, "found %s, which YAML reads as a floating-point number: a policy file holds no floats, and a string with this text is written in quotes", quote(t))
	}
	return n.errorf(ErrUnquoted, `found the unquoted value %s: without quotes a value is an integer, true or false, a timestamp, a duration, a size, or a string that starts with a letter, "/" or "_"; write it in quotes`, quote(t))
}

// unquotedString reports whether s matches ^[A-Za-z/_][A-Za-z0-9_./:@-]*$.
func unquotedString(s string) bool {
	if s == "" || '0' <= s[0] && s[0] <= '9' || s[0] == '.' || s[0] == ':' || s[0] == '@' || s[0] == '-' {
		return false
	}
	for _, c := range []byte(s) {
		if !unquotedChar(c) {
			return false
		}
	}
	return true
}
