package yamlprofile

import (
	"strings"
	"time"
)

// The conversions below turn a scalar into the value of a field. Each carries
// out one row of the table in C1, "YAML profile", and accepts exactly what
// that row says: "The loader does not let the YAML library decide types. It
// reads each scalar as its source text plus whether it was quoted, then
// converts by the type of the field".
//
// Each returns an *Error at the node's place: ErrNotScalar for a mapping or a
// sequence, and otherwise the Err value of its own type.

// MaxInteger is the largest integer a policy file may hold, 2^53 - 1.
const MaxInteger = 1<<53 - 1

// Integer converts a scalar to an integer. The row: "unquoted,
// ^(0|[1-9][0-9]*)$, at most 2^53 - 1".
func Integer(n *Node) (int64, error) {
	v, err := integer(n)
	if err != nil {
		return 0, err
	}
	return v, nil
}

// integer is Integer with the error as an *Error.
func integer(n *Node) (int64, *Error) {
	switch {
	case n.Kind != Scalar:
		return 0, notScalar(n, "an integer")
	case n.Style != Unquoted:
		return 0, n.errorf(ErrInteger, "found the quoted value %s where an integer should be: an integer is written without quotes", quote(n.Text))
	case !integerShape(n.Text):
		return 0, n.errorf(ErrInteger, "found %s where an integer should be: an integer is written in digits, with no sign, no fraction and no leading zero", quote(n.Text))
	}
	// Sixteen digits cannot overflow an int64, and MaxInteger has sixteen.
	var v int64
	if len(n.Text) <= 16 {
		for _, c := range []byte(n.Text) {
			v = v*10 + int64(c-'0')
		}
	}
	if len(n.Text) > 16 || v > MaxInteger {
		return 0, n.errorf(ErrInteger, "the integer %s is over the limit of %d (2^53 - 1)", quote(n.Text), int64(MaxInteger))
	}
	return v, nil
}

// Boolean converts a scalar to a boolean. The row: "unquoted true or false".
func Boolean(n *Node) (bool, error) {
	switch {
	case n.Kind != Scalar:
		return false, notScalar(n, "a boolean")
	case n.Style != Unquoted:
		return false, n.errorf(ErrBoolean, "found the quoted value %s where a boolean should be: a boolean is written without quotes", quote(n.Text))
	case n.Text != "true" && n.Text != "false":
		return false, n.errorf(ErrBoolean, "found %s where a boolean should be: a boolean is written true or false, in lowercase", quote(n.Text))
	}
	return n.Text == "true", nil
}

// Timestamp converts a scalar to a time, in UTC. The row: "quoted or
// unquoted, in the forms above".
//
// The form is exact: four digits of year, a capital T and a capital Z, no
// fraction of a second and no other offset. The date and the time must exist,
// and the time package decides that; it has no second 60.
func Timestamp(n *Node) (time.Time, error) {
	if n.Kind != Scalar {
		return time.Time{}, notScalar(n, "a timestamp")
	}
	// time.Parse alone would also read a fraction of a second, so the
	// shape is checked first.
	if !timestampShape(n.Text) {
		return time.Time{}, n.errorf(ErrTimestamp, "found %s where a timestamp should be: a timestamp is written like 2026-12-17T09:30:00Z, in UTC with a Z and to the second", quote(n.Text))
	}
	t, err := time.Parse(timestampForm, n.Text)
	if err != nil {
		return time.Time{}, n.errorf(ErrTimestamp, "the timestamp %s is not a date and time that exists", quote(n.Text))
	}
	return t, nil
}

// Duration converts a scalar to a duration and returns it in seconds. The
// row: "quoted or unquoted, in the forms above", and the form, from C1,
// "Conventions": "Durations match ^[1-9][0-9]{0,5}[mhd]$: a whole number and
// one unit, m for minutes, h for hours or d for days."
//
// The result is in seconds because the largest duration, 999999d, is more
// than a time.Duration holds.
func Duration(n *Node) (int64, error) {
	if n.Kind != Scalar {
		return 0, notScalar(n, "a duration")
	}
	unit := durationUnit(n.Text)
	if unit == 0 {
		return 0, n.errorf(ErrDuration, "found %s where a duration should be: a duration is a whole number from 1 to 999999 and one unit, m, h or d, as in 30m, 24h and 7d", quote(n.Text))
	}
	var count int64
	for _, c := range []byte(n.Text[:len(n.Text)-1]) {
		count = count*10 + int64(c-'0')
	}
	return count * unit, nil
}

// Size converts a scalar to a number of bytes. The row: "quoted or
// unquoted, ^[1-9][0-9]{0,5}[KMGT]$: a whole number and one unit, K, M, G or
// T, which are 1024, 1024^2, 1024^3 and 1024^4 bytes".
func Size(n *Node) (int64, error) {
	if n.Kind != Scalar {
		return 0, notScalar(n, "a size")
	}
	unit := sizeUnit(n.Text)
	if unit == 0 {
		return 0, n.errorf(ErrSize, "found %s where a size should be: a size is a whole number from 1 to 999999 and one unit, K, M, G or T, as in 512M and 64G", quote(n.Text))
	}
	var count int64
	for _, c := range []byte(n.Text[:len(n.Text)-1]) {
		count = count*10 + int64(c-'0')
	}
	return count * unit, nil
}

// Decimal converts a scalar to a number in hundredths. The row: "unquoted
// in the form of the Integer row; or quoted,
// ^(0|[1-9][0-9]{0,5})(\.[0-9]{1,2})?$". A policy file holds no floats, so
// a fraction is written in quotes: "0.5" is 50.
func Decimal(n *Node) (int64, error) {
	if n.Kind != Scalar {
		return 0, notScalar(n, "a decimal")
	}
	if n.Style == Unquoted {
		v, err := integer(n)
		if err != nil || v > 999999 {
			return 0, n.errorf(ErrDecimal, "found %s where a number should be: a whole number from 0 to 999999 is written as it is, and a fraction in quotes with one or two digits after the point, as in \"0.5\"", quote(n.Text))
		}
		return v * 100, nil
	}
	if !decimalShape(n.Text) {
		return 0, n.errorf(ErrDecimal, "found %s where a number should be: a number is a whole number from 0 to 999999, and in quotes may have one or two digits after the point, as in \"0.5\" and \"1.25\"", quote(n.Text))
	}
	whole, frac, _ := strings.Cut(n.Text, ".")
	var v int64
	for _, c := range []byte(whole) {
		v = v*10 + int64(c-'0')
	}
	frac = (frac + "00")[:2]
	return v*100 + int64(frac[0]-'0')*10 + int64(frac[1]-'0'), nil
}

// String converts a scalar to a string or a reference. The row:
// "double-quoted or single-quoted; or unquoted if it matches
// ^[A-Za-z/_][A-Za-z0-9_./:@-]*$ and is not null, true, false, yes, no, on,
// off, y or n in any letter case".
//
// The value is printable ASCII, U+0020 to U+007E. C1, "Conventions": "Except
// for display names (name), every value is printable ASCII." Use Text for a
// display name.
func String(n *Node) (string, error) {
	s, err := Text(n)
	if err != nil {
		return "", err
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return "", n.errorf(ErrString, "the value %s holds the character U+%04X: every value but a display name is printable ASCII", quote(s), r)
		}
	}
	return s, nil
}

// Text converts a scalar to a string that may hold characters outside ASCII:
// a display name. It accepts what the String row accepts, quoted or
// unquoted. The characters a display name may not hold are refused for the
// whole file by Parse; the length of a name and its other rules are the
// caller's.
func Text(n *Node) (string, error) {
	switch {
	case n.Kind != Scalar:
		return "", notScalar(n, "a string")
	case n.Style != Unquoted:
		return n.Text, nil
	case !unquotedString(n.Text):
		return "", n.errorf(ErrString, `found the unquoted value %s where a string should be: without quotes a string starts with a letter, "/" or "_" and holds only letters, digits and "_", ".", "/", ":", "@", "-"; write it in quotes`, quote(n.Text))
	}
	if reservedWord(n.Text) {
		return "", n.errorf(ErrString, "found the unquoted word %s where a string should be: YAML readers take it for a null or a boolean; write it in quotes", quote(n.Text))
	}
	return n.Text, nil
}

// notScalar is the error for a mapping or a sequence where a scalar should
// be. want names the scalar, with its article.
func notScalar(n *Node, want string) *Error {
	found := "a sequence"
	if n.Kind == Mapping {
		found = "a mapping"
	}
	return n.errorf(ErrNotScalar, "found %s where %s should be", found, want)
}
