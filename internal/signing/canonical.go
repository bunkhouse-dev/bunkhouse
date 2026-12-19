package signing

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Canonical returns the canonical bytes of v: RFC 8785 as the value rules of
// C2 narrow it. A signer signs these bytes, and a scope is the hash of them.
//
//   - Members are sorted by name. Names are printable ASCII, so the order of
//     their bytes is the order RFC 8785 asks for.
//   - There is no whitespace.
//   - An integer is written in plain decimal.
//   - A string is written as its own UTF-8 bytes between quotes, and the only
//     escapes are \" and \\. No string holds a control character, so none of
//     the other escapes of RFC 8785 is ever needed.
//   - A null is written null. Where one is allowed is for the caller to
//     decide: Canonical writes whatever tree it is given.
//
// It is an error for v to break a value rule that holds for every value: an
// integer outside 0 to MaxInt, a string that is not UTF-8 or that holds a
// character no string may hold, a member name that is not printable ASCII, a
// name twice in one object, nesting deeper than MaxDepth, or more than
// MaxValues values. Canonical does not change v.
//
// Canonical does not know which payload v is for, so it allows what the
// widest payload allows: a null anywhere, and strings outside ASCII. A signer
// finds out whether the bytes are a payload of its kind by decoding them
// under that kind's Rules.
func Canonical(v Value) ([]byte, error) {
	left := MaxValues
	return appendCanonical(nil, v, 0, &left)
}

// appendCanonical appends the canonical bytes of v, which is inside depth
// objects and arrays. left is how many values may still be written, and v is
// one of them.
func appendCanonical(b []byte, v Value, depth int, left *int) ([]byte, error) {
	if *left == 0 {
		return nil, fmt.Errorf("more than %d values", MaxValues)
	}
	*left--
	switch v := v.(type) {
	case Null:
		return append(b, "null"...), nil
	case Bool:
		return strconv.AppendBool(b, bool(v)), nil
	case Int:
		if err := checkInt(v); err != nil {
			return nil, err
		}
		return strconv.AppendInt(b, int64(v), 10), nil
	case String:
		if err := checkString(string(v), false); err != nil {
			return nil, err
		}
		return appendString(b, string(v)), nil
	case Array:
		if depth >= MaxDepth {
			return nil, fmt.Errorf("nested deeper than %d", MaxDepth)
		}
		b = append(b, '[')
		for i, element := range v {
			if i > 0 {
				b = append(b, ',')
			}
			var err error
			if b, err = appendCanonical(b, element, depth+1, left); err != nil {
				return nil, fmt.Errorf("element %d: %w", i, err)
			}
		}
		return append(b, ']'), nil
	case Object:
		if depth >= MaxDepth {
			return nil, fmt.Errorf("nested deeper than %d", MaxDepth)
		}
		byName := func(x, y Member) int { return strings.Compare(x.Name, y.Name) }
		if !slices.IsSortedFunc(v, byName) {
			v = slices.Clone(v)
			slices.SortStableFunc(v, byName)
		}
		b = append(b, '{')
		for i, m := range v {
			if i > 0 {
				if m.Name == v[i-1].Name {
					return nil, fmt.Errorf("member %s appears twice", quote(m.Name))
				}
				b = append(b, ',')
			}
			if err := checkString(m.Name, true); err != nil {
				return nil, fmt.Errorf("the name of member %s: %w", quote(m.Name), err)
			}
			b = appendString(b, m.Name)
			b = append(b, ':')
			var err error
			if b, err = appendCanonical(b, m.Value, depth+1, left); err != nil {
				return nil, fmt.Errorf("member %s: %w", quote(m.Name), err)
			}
		}
		return append(b, '}'), nil
	case nil:
		return nil, errors.New("no value")
	}
	return nil, fmt.Errorf("%T is not one of the kinds of Value", v)
}

// appendString appends s between quotes, escaping the quote and the backslash.
func appendString(b []byte, s string) []byte {
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' {
			b = append(b, '\\')
		}
		b = append(b, s[i])
	}
	return append(b, '"')
}

// checkInt applies the range of an integer.
func checkInt(n Int) error {
	if n < 0 || n > MaxInt {
		return fmt.Errorf("integer %d is outside 0 to 2^53 - 1", int64(n))
	}
	return nil
}

// checkString applies checkRune to every character of s, and requires s to be
// UTF-8.
func checkString(s string, asciiOnly bool) error {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return fmt.Errorf("string is not UTF-8 at byte %d", i)
		}
		if why := checkRune(r, asciiOnly); why != "" {
			return fmt.Errorf("string holds %s", why)
		}
		i += size
	}
	return nil
}
