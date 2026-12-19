package signing

import (
	"bytes"
	"errors"
	"fmt"
	"hash/maphash"
	"slices"
	"strings"
	"unicode/utf8"
)

// Rules says how one kind of payload is decoded: the size limit that C2 gives
// it, and which of the exceptions in the value rules apply to it. The zero
// value allows no exception and decodes nothing, because MaxBytes must be set.
type Rules struct {
	// MaxBytes is the size limit for this kind of payload, from the table
	// under "Limits" in C2. It is checked before anything is parsed.
	MaxBytes int

	// NullMembers names the members of the payload's own object that may be
	// null. A null anywhere else is an error. C2 has one such member: prev,
	// in the first snapshot.
	NullMembers []string

	// Unicode lets the payload's strings hold characters outside printable
	// ASCII, as far as the gecos rule goes: any UTF-8 except the control
	// characters U+0000 to U+001F and U+007F to U+009F, the separators
	// U+2028 and U+2029, and the characters that change the direction of
	// text, U+202A to U+202E and U+2066 to U+2069. Set it for the outer
	// payload and for nothing else;
	// the caller then holds every member but gecos to printable ASCII. Member
	// names are printable ASCII whatever this says.
	Unicode bool

	// Canonical requires the bytes to be in canonical form (see Canonical):
	// no whitespace, members sorted by name, and no escape other than \" and
	// \\. A host does not set it. C2, Value rules: "It does not check that a
	// payload is in canonical form".
	Canonical bool

	// maxValues, when it is not 0, takes the place of MaxValues. It is for
	// bundle.json, which is not a payload and may hold far fewer values.
	maxValues int
}

// Decode parses a payload under the value rules of C2 and returns its object.
// Any payload that breaks a rule is an error, and the error says which rule
// and at which byte, counting from 0.
//
// What it enforces:
//
//   - the size limit in r, before parsing;
//   - one JSON object in UTF-8, with no byte order mark, nothing before it and
//     nothing after it;
//   - objects, arrays, strings, booleans and integers only, with a null only
//     where r allows one;
//   - integers from 0 to 2^53 - 1 in plain decimal: no sign, fraction, exponent
//     or leading zero;
//   - no member name twice in one object, comparing names after their escapes
//     are undone;
//   - the characters a string may hold (see Rules.Unicode);
//   - nesting no deeper than MaxDepth;
//   - no more than MaxValues values. Decode stops at the first value past the
//     limit, before it reads or keeps anything of that value.
//
// What it leaves to the caller is everything that depends on the kind of
// payload: which members an object has (Object.CheckMembers), the rule for
// each string, and the order of each array.
//
// A payload need not be in canonical form unless r says so. Whitespace between
// tokens, members in any order and every JSON escape are accepted, because a
// host checks the signature over the bytes it was given.
func Decode(payload []byte, r Rules) (Object, error) {
	if r.MaxBytes <= 0 {
		return nil, errors.New("no size limit was given for the payload")
	}
	if len(payload) > r.MaxBytes {
		return nil, fmt.Errorf("%d bytes is over the limit of %d", len(payload), r.MaxBytes)
	}
	if bytes.HasPrefix(payload, []byte("\xef\xbb\xbf")) {
		return nil, errors.New("byte 0: starts with a byte order mark")
	}
	if len(payload) == 0 || payload[0] != '{' {
		return nil, errors.New("byte 0: does not start with {: a payload is one JSON object, with nothing before it")
	}
	d := decoder{b: payload, r: &r, max: MaxValues}
	if r.maxValues > 0 {
		d.max = r.maxValues
	}
	d.left = d.max
	d.sizes = sizes(payload, d.max)
	v, err := d.value(0, false)
	if err != nil {
		return nil, err
	}
	if d.i != len(payload) {
		return nil, d.errAt(d.i, "%d bytes after the object: a payload has nothing after it", len(payload)-d.i)
	}
	return v.(Object), nil
}

// decoder is the state of one Decode. It is a recursive descent parser, and
// MaxDepth bounds its recursion.
type decoder struct {
	b    []byte
	i    int // the next byte to read
	r    *Rules
	max  int // how many values the payload may hold
	left int // how many of them are still to come

	// sizes are the large objects and arrays, by where they start, as the
	// first pass counted them, and next is the first one not yet reached.
	sizes []size
	next  int
}

func (d *decoder) errAt(offset int, format string, args ...any) error {
	return fmt.Errorf("byte %d: %s", offset, fmt.Sprintf(format, args...))
}

// peek returns the next byte, or 0 at the end of the input. No token starts
// with a zero byte, so a caller that does not expect the end reports it as an
// unexpected byte through unexpected.
func (d *decoder) peek() byte {
	if d.i < len(d.b) {
		return d.b[d.i]
	}
	return 0
}

// unexpected reports the next byte, or the end of the input, where something
// else was wanted.
func (d *decoder) unexpected(wanted string) error {
	if d.i >= len(d.b) {
		return d.errAt(d.i, "the payload ends where %s should be", wanted)
	}
	if c := d.b[d.i]; 0x20 < c && c < 0x7f {
		return d.errAt(d.i, "found %q where %s should be", c, wanted)
	}
	return d.errAt(d.i, "found the byte 0x%02x where %s should be", d.b[d.i], wanted)
}

// space skips whitespace between tokens.
func (d *decoder) space() error {
	start := d.i
	for d.i < len(d.b) {
		c := d.b[d.i]
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			break
		}
		d.i++
	}
	if d.r.Canonical && d.i > start {
		return d.errAt(start, "whitespace, and canonical form has none")
	}
	return nil
}

// value reads one value. depth is the depth of the object or array it is in,
// and 0 for the payload's own object. nullOK says whether a null is allowed
// here.
func (d *decoder) value(depth int, nullOK bool) (Value, error) {
	if d.left == 0 {
		return nil, d.errAt(d.i, "more than %d values", d.max)
	}
	d.left--
	switch c := d.peek(); {
	case c == '{':
		return d.object(depth + 1)
	case c == '[':
		return d.array(depth + 1)
	case c == '"':
		s, err := d.str(!d.r.Unicode)
		if err != nil {
			return nil, err
		}
		return String(s), nil
	case c == 't':
		if err := d.literal("true"); err != nil {
			return nil, err
		}
		return Bool(true), nil
	case c == 'f':
		if err := d.literal("false"); err != nil {
			return nil, err
		}
		return Bool(false), nil
	case c == 'n':
		start := d.i
		if err := d.literal("null"); err != nil {
			return nil, err
		}
		if !nullOK {
			return nil, d.errAt(start, "null, which is not allowed here")
		}
		return Null{}, nil
	case '0' <= c && c <= '9':
		return d.integer()
	case c == '-' || c == '+':
		return nil, d.errAt(d.i, "integer with a sign: an integer is 0 to 2^53 - 1, written with no sign")
	}
	return nil, d.unexpected("a value")
}

// literal reads the word, which is true, false or null.
func (d *decoder) literal(word string) error {
	if !bytes.HasPrefix(d.b[d.i:], []byte(word)) {
		return d.errAt(d.i, "not a value: only true, false and null are written without quotes")
	}
	d.i += len(word)
	return nil
}

// integer reads an integer, which starts at d.i with a digit.
func (d *decoder) integer() (Value, error) {
	start := d.i
	for d.i < len(d.b) && '0' <= d.b[d.i] && d.b[d.i] <= '9' {
		d.i++
	}
	digits := d.b[start:d.i]
	switch d.peek() {
	case '.':
		return nil, d.errAt(start, "number with a fraction: there are no floats")
	case 'e', 'E':
		return nil, d.errAt(start, "number with an exponent: an integer is written in plain decimal")
	}
	if len(digits) > 1 && digits[0] == '0' {
		return nil, d.errAt(start, "integer with a leading zero")
	}
	// 2^53 - 1 has 16 digits, so 16 digits cannot overflow an int64.
	if len(digits) > 16 {
		return nil, d.errAt(start, "integer is outside 0 to 2^53 - 1")
	}
	var n Int
	for _, c := range digits {
		n = n*10 + Int(c-'0')
	}
	if n > MaxInt {
		return nil, d.errAt(start, "integer is outside 0 to 2^53 - 1")
	}
	return n, nil
}

// str reads a string, which starts at d.i with its opening quote, and returns
// what it holds once its escapes are undone. Every character is held to
// checkRune.
func (d *decoder) str(asciiOnly bool) (string, error) {
	open := d.i
	d.i++

	// Nearly every string is printable ASCII with no escape, and is its own
	// bytes.
	j := d.i
	for j < len(d.b) && d.b[j] != '"' && d.b[j] != '\\' && 0x20 <= d.b[j] && d.b[j] <= 0x7e {
		j++
	}
	if j < len(d.b) && d.b[j] == '"' {
		s := string(d.b[d.i:j])
		d.i = j + 1
		return s, nil
	}

	// A string with an escape or a character outside printable ASCII is
	// built up, in room for what is left of it as written, which undoing
	// the escapes only shortens. The Builder's String takes its bytes
	// without a copy.
	end := j
	for end < len(d.b) && d.b[end] != '"' {
		if d.b[end] == '\\' {
			end++
		}
		end++
	}
	var buf strings.Builder
	buf.Grow(min(end, len(d.b)) - d.i)
	buf.Write(d.b[d.i:j])
	d.i = j
	for d.i < len(d.b) {
		at := d.i
		c := d.b[d.i]
		var r rune
		switch {
		case c == '"':
			d.i++
			return buf.String(), nil
		case c == '\\':
			var err error
			if r, err = d.escape(); err != nil {
				return "", err
			}
		case c < utf8.RuneSelf:
			r = rune(c)
			d.i++
		default:
			var size int
			r, size = utf8.DecodeRune(d.b[d.i:])
			if r == utf8.RuneError && size == 1 {
				return "", d.errAt(at, "string is not UTF-8")
			}
			d.i += size
		}
		if why := checkRune(r, asciiOnly); why != "" {
			return "", d.errAt(at, "string holds %s", why)
		}
		buf.WriteRune(r)
	}
	return "", d.errAt(open, "string has no closing quote")
}

// escape reads one escape, which starts at d.i with its backslash, and returns
// the character it stands for. A character above U+FFFF is written as two \u
// escapes, a surrogate pair, and half a pair is an error because it stands for
// no character.
func (d *decoder) escape() (rune, error) {
	start := d.i
	d.i++
	c := d.peek()
	d.i++
	var r rune
	switch c {
	case '"', '\\':
		return rune(c), nil
	case '/':
		r = '/'
	case 'b':
		r = '\b'
	case 'f':
		r = '\f'
	case 'n':
		r = '\n'
	case 'r':
		r = '\r'
	case 't':
		r = '\t'
	case 'u':
		var err error
		if r, err = d.hex4(start); err != nil {
			return 0, err
		}
		switch {
		case 0xdc00 <= r && r <= 0xdfff:
			return 0, d.errAt(start, "escape is the second half of a surrogate pair with no first half")
		case 0xd800 <= r && r <= 0xdbff:
			if !bytes.HasPrefix(d.b[d.i:], []byte(`\u`)) {
				return 0, d.errAt(start, "escape is the first half of a surrogate pair with no second half")
			}
			d.i += 2
			low, err := d.hex4(start)
			if err != nil {
				return 0, err
			}
			if low < 0xdc00 || low > 0xdfff {
				return 0, d.errAt(start, "escape is the first half of a surrogate pair with no second half")
			}
			r = 0x10000 + (r-0xd800)<<10 + (low - 0xdc00)
		}
	default:
		return 0, d.errAt(start, "string has an escape that JSON does not define")
	}
	if d.r.Canonical {
		return 0, d.errAt(start, "escape other than \\\" and \\\\, and canonical form has none")
	}
	return r, nil
}

// hex4 reads the four hex digits of a \u escape that began at start.
func (d *decoder) hex4(start int) (rune, error) {
	if len(d.b)-d.i < 4 {
		return 0, d.errAt(start, "\\u escape without four hex digits")
	}
	var r rune
	for _, c := range d.b[d.i : d.i+4] {
		switch {
		case '0' <= c && c <= '9':
			r = r<<4 | rune(c-'0')
		case 'a' <= c && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case 'A' <= c && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, d.errAt(start, "\\u escape without four hex digits")
		}
	}
	d.i += 4
	return r, nil
}

// object reads an object, which starts at d.i with its brace and is at the
// given depth.
func (d *decoder) object(depth int) (Value, error) {
	if depth > MaxDepth {
		return nil, d.errAt(d.i, "nested deeper than %d", MaxDepth)
	}
	n := d.size(d.i)
	d.i++
	if err := d.space(); err != nil {
		return nil, err
	}
	if d.peek() == '}' {
		d.i++
		return emptyObject, nil
	}
	var obj Object
	if n > 0 {
		obj = make(Object, 0, n)
	}

	// While the names so far are strictly increasing, none has appeared
	// twice. A set is kept only from the first name that is out of order.
	var seen *nameSet
	for {
		at := d.i
		if d.peek() != '"' {
			return nil, d.unexpected("a member name")
		}
		name, err := d.str(true)
		if err != nil {
			return nil, err
		}
		if k := len(obj); seen != nil || (k > 0 && name <= obj[k-1].Name) {
			if seen == nil {
				seen = newNameSet(max(n, k+1))
				for i := range obj {
					seen.add(obj, i)
				}
			}
			if seen.has(obj, name) {
				return nil, d.errAt(at, "member %s appears twice", quote(name))
			}
			if d.r.Canonical {
				return nil, d.errAt(at, "member %s is out of order, and canonical form sorts members by name", quote(name))
			}
		}

		if err := d.space(); err != nil {
			return nil, err
		}
		if d.peek() != ':' {
			return nil, d.unexpected("a colon")
		}
		d.i++
		if err := d.space(); err != nil {
			return nil, err
		}
		v, err := d.value(depth, depth == 1 && slices.Contains(d.r.NullMembers, name))
		if err != nil {
			return nil, err
		}
		obj = append(obj, Member{Name: name, Value: v})
		if seen != nil {
			seen.add(obj, len(obj)-1)
		}

		if err := d.space(); err != nil {
			return nil, err
		}
		switch d.peek() {
		case '}':
			d.i++
			return obj, nil
		case ',':
			d.i++
			if err := d.space(); err != nil {
				return nil, err
			}
		default:
			return nil, d.unexpected("a comma or the end of the object")
		}
	}
}

// array reads an array, which starts at d.i with its bracket and is at the
// given depth.
func (d *decoder) array(depth int) (Value, error) {
	if depth > MaxDepth {
		return nil, d.errAt(d.i, "nested deeper than %d", MaxDepth)
	}
	n := d.size(d.i)
	d.i++
	if err := d.space(); err != nil {
		return nil, err
	}
	if d.peek() == ']' {
		d.i++
		return emptyArray, nil
	}
	var arr Array
	if n > 0 {
		arr = make(Array, 0, n)
	}
	for {
		v, err := d.value(depth, false)
		if err != nil {
			return nil, err
		}
		arr = append(arr, v)

		if err := d.space(); err != nil {
			return nil, err
		}
		switch d.peek() {
		case ']':
			d.i++
			return arr, nil
		case ',':
			d.i++
			if err := d.space(); err != nil {
				return nil, err
			}
		default:
			return nil, d.unexpected("a comma or the end of the array")
		}
	}
}

// emptyObject and emptyArray are the value of every empty object and array
// that Decode returns. Each is boxed once, so that an empty one in a payload
// costs only its place in the object or array that holds it. Nothing can
// change them: a Value holds a copy of the slice, and the slice has no room.
var (
	emptyObject Value = Object{}
	emptyArray  Value = Array{}
)

// size is the number of members or elements of an object or array, and the
// byte where it starts.
type size struct {
	at, n int
}

// minSize is the size from which sizes keeps a count. Below it, growing a
// slice as it fills costs little.
const minSize = 16

// sizes is the first pass of Decode: it counts the members of each object
// and the elements of each array that has at least minSize, so that the
// second pass makes each slice once, at its size. Without it, a slice that
// grows to millions of elements holds an old copy and a new one at once.
//
// It checks nothing and decides nothing: what it returns is a hint. On
// anything it does not expect, it stops and returns what it has, and the
// second pass, which checks everything, reports the problem. It stops too
// once it has counted more than max elements, which is more than a payload
// may hold, so that what it keeps stays small.
func sizes(b []byte, max int) []size {
	type open struct {
		at, commas int
		any        bool
	}
	var out []size
	var stack []open
	total := 0
	for i := 0; i < len(b); i++ {
		switch c := b[i]; c {
		case ' ', '\t', '\n', '\r', ':':
		case '{', '[':
			if len(stack) > 0 {
				stack[len(stack)-1].any = true
			}
			if len(stack) > MaxDepth {
				return sorted(out)
			}
			stack = append(stack, open{at: i})
		case '}', ']':
			if len(stack) == 0 {
				return sorted(out)
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if !top.any {
				continue
			}
			n := top.commas + 1
			if total += n; total > max {
				return sorted(out)
			}
			if n >= minSize {
				out = append(out, size{at: top.at, n: n})
			}
		case ',':
			if len(stack) == 0 {
				return sorted(out)
			}
			stack[len(stack)-1].commas++
		case '"':
			// A string: to the next quote that no backslash escapes.
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			if len(stack) > 0 {
				stack[len(stack)-1].any = true
			}
		default:
			// An integer or a word: to the next byte that ends a token.
			for i+1 < len(b) && !endsToken(b[i+1]) {
				i++
			}
			if len(stack) > 0 {
				stack[len(stack)-1].any = true
			}
		}
	}
	return sorted(out)
}

// endsToken reports whether c ends an integer or a word.
func endsToken(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ',', ':', ']', '}':
		return true
	}
	return false
}

// sorted sorts sizes by where they start. sizes finds an object or array
// when it ends, so one inside another comes first.
func sorted(s []size) []size {
	slices.SortFunc(s, func(a, b size) int { return a.at - b.at })
	return s
}

// size returns the count the first pass kept for the object or array that
// starts at byte at, or 0. The second pass meets objects and arrays in the
// order they start, so the counts are looked up in turn.
func (d *decoder) size(at int) int {
	for d.next < len(d.sizes) && d.sizes[d.next].at < at {
		d.next++
	}
	if d.next < len(d.sizes) && d.sizes[d.next].at == at {
		return d.sizes[d.next].n
	}
	return 0
}

// nameSet is the set of member names an object has so far, for an object
// whose names are not in order. It holds each member's place in the object,
// not its name: four bytes a slot, where a map of the names would take
// several times that for every member of an object that may hold millions.
type nameSet struct {
	seed  maphash.Seed
	slots []int32 // a member's place plus one; 0 is an empty slot
	n     int
}

// newNameSet returns a set with room for n names.
func newNameSet(n int) *nameSet {
	s := &nameSet{seed: maphash.MakeSeed()}
	s.slots = make([]int32, slotsFor(n))
	return s
}

// slotsFor is the table size for n names: a power of two, at least twice n.
func slotsFor(n int) int {
	size := 16
	for size < 2*n {
		size *= 2
	}
	return size
}

// has reports whether obj has a member called name among those in the set.
func (s *nameSet) has(obj Object, name string) bool {
	mask := len(s.slots) - 1
	for i := int(maphash.String(s.seed, name)) & mask; s.slots[i] != 0; i = (i + 1) & mask {
		if obj[s.slots[i]-1].Name == name {
			return true
		}
	}
	return false
}

// add puts the member at place i of obj in the set. Its name is not in the
// set yet.
func (s *nameSet) add(obj Object, i int) {
	if 2*(s.n+1) > len(s.slots) {
		old := s.slots
		s.slots = make([]int32, 2*len(old))
		s.n = 0
		for _, v := range old {
			if v != 0 {
				s.insert(obj[v-1].Name, v)
			}
		}
	}
	s.insert(obj[i].Name, int32(i+1))
}

func (s *nameSet) insert(name string, v int32) {
	mask := len(s.slots) - 1
	i := int(maphash.String(s.seed, name)) & mask
	for s.slots[i] != 0 {
		i = (i + 1) & mask
	}
	s.slots[i] = v
	s.n++
}
