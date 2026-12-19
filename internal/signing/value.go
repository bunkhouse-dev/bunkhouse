package signing

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// A Value is one value of the kinds the value rules of C2 allow: an object, an
// array, a string, a boolean or an integer, and a null in the few places C2
// names. There are no floats.
//
// The concrete types are Object, Array, String, Bool, Int and Null, and
// nothing else is a Value. Decode returns only values that obey the value
// rules. A value built in Go can break them, for example with an Int out of
// range or an Object that holds one name twice, and Canonical refuses to write
// such a value.
type Value interface {
	// kind names the type in error messages, with its article. It is
	// unexported so that the types below are the only values.
	kind() string
}

// The kinds of Value.
type (
	// Null is a null. C2 allows one in two places: prev in the first
	// snapshot, and group and gid in the scope object of a root-only secret.
	Null struct{}

	// Bool is true or false.
	Bool bool

	// Int is an integer from 0 to MaxInt.
	Int int64

	// String is a string. Its bytes are UTF-8 and it holds no character that
	// C2 allows in no string (see Rules.Unicode).
	String string

	// Array is a list of values, in order.
	Array []Value

	// Object is a list of members. From Decode they are in the order the
	// payload gave them, and no name appears twice.
	Object []Member
)

// Member is one member of an Object.
type Member struct {
	Name  string
	Value Value
}

func (Null) kind() string   { return "a null" }
func (Bool) kind() string   { return "a boolean" }
func (Int) kind() string    { return "an integer" }
func (String) kind() string { return "a string" }
func (Array) kind() string  { return "an array" }
func (Object) kind() string { return "an object" }

// MaxInt is the largest integer a payload may hold, 2^53 - 1. C2, Value rules:
// "An integer is 0 to 2^53 - 1".
const MaxInt = 1<<53 - 1

// MaxDepth is how deep a payload may nest. Strings, integers, booleans and
// nulls do not add a level. C2, Limits: "Nesting depth of any payload: 8. The
// payload object is depth 1, and each object or array inside another is one
// deeper".
const MaxDepth = 8

// MaxValues is how many values a payload may hold. Every object, array,
// string, integer, boolean and null is one value, and the payload's own object
// is the first. A member name is not a value. C2, Limits: "Values in any
// payload: 4,194,304. Each object, array, string, integer, boolean and null
// counts once". The limit is there because the size limits alone do not bound
// the memory a decoded payload takes.
const MaxValues = 4 << 20

// Values returns how many values v holds, v itself included, as Decode and
// Canonical count them against MaxValues.
func Values(v Value) int {
	n := 1
	switch v := v.(type) {
	case Array:
		for _, e := range v {
			n += Values(e)
		}
	case Object:
		for _, m := range v {
			n += Values(m.Value)
		}
	}
	return n
}

// Get returns the value of the member called name. The second result is false
// when o has no such member.
func (o Object) Get(name string) (Value, bool) {
	for _, m := range o {
		if m.Name == name {
			return m.Value, true
		}
	}
	return nil, false
}

// CheckMembers checks that o has exactly the members a table of C2 lists:
// every name in required, any of the names in optional, and nothing else. C2,
// Value rules: "An unknown member, a missing required member and a member that
// appears twice are all errors."
//
// The error names the first maxProblems problems, each name cut short, and
// counts the rest: o may come from bytes no signature has been checked over
// yet, such as bundle.json, and its names are as long and as many as those
// bytes make them.
func (o Object) CheckMembers(required, optional []string) error {
	var problems []string
	more := 0
	problem := func(format, name string) {
		if len(problems) < maxProblems {
			problems = append(problems, fmt.Sprintf(format, quote(name)))
		} else {
			more++
		}
	}
	seen := make(map[string]bool, len(o))
	for _, m := range o {
		switch {
		case seen[m.Name]:
			problem("member %s appears twice", m.Name)
		case !slices.Contains(required, m.Name) && !slices.Contains(optional, m.Name):
			problem("unknown member %s", m.Name)
		}
		seen[m.Name] = true
	}
	for _, name := range required {
		if !seen[name] {
			problem("missing member %s", name)
		}
	}
	if more > 0 {
		problems = append(problems, fmt.Sprintf("and %d more", more))
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// maxProblems is how many problems an error of CheckMembers names.
const maxProblems = 4

// checkRune says whether a string may hold r. The result is "" when it may,
// and otherwise the reason it may not.
//
// With asciiOnly the string is held to printable ASCII, 0x20 to 0x7E. C2,
// Value rules: "Everything admins sign is printable ASCII. In the outer
// payload the only member that may hold other characters is gecos."
//
// Without it the string is held to the characters of the gecos rule, which is
// the widest any string has: "no control character (U+0000 to U+001F, U+007F
// to U+009F), neither of the separators U+2028 and U+2029, and no character
// that changes the direction of text (U+202A to U+202E, U+2066 to U+2069)".
// The rest of the gecos rule, its length and its colon, belongs to the member
// and is not checked here.
func checkRune(r rune, asciiOnly bool) string {
	switch {
	case r < 0x20, 0x7f <= r && r <= 0x9f:
		return fmt.Sprintf("the control character U+%04X", r)
	case r == 0x2028, r == 0x2029:
		return fmt.Sprintf("the separator U+%04X", r)
	case 0x202a <= r && r <= 0x202e, 0x2066 <= r && r <= 0x2069:
		return fmt.Sprintf("U+%04X, which changes the direction of text", r)
	case asciiOnly && r > 0x7e:
		return fmt.Sprintf("U+%04X, which is not printable ASCII", r)
	}
	return ""
}
