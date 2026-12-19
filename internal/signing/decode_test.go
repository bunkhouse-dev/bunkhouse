package signing_test

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// The sentences of C2 that the tests in this package name. Each test case
// carries the one it enforces, so that a failure says which line of the
// contract the code has left.
const (
	ruleOneObject = `Value rules: "A payload is one JSON object in UTF-8. Its first byte is { and its last byte is }: there is no byte order mark, and nothing before or after the object."`
	ruleKinds     = `Value rules: "Values are objects, arrays, strings, booleans and integers."`
	ruleInteger   = `Value rules: "An integer is 0 to 2^53 - 1, written in plain decimal with no sign, fraction, exponent or leading zero."`
	ruleNoFloats  = `Value rules: "No floats."`
	ruleNoNulls   = `Value rules: "No nulls, with one exception: prev in the first snapshot"`
	ruleTwice     = `Value rules: "An unknown member, a missing required member and a member that appears twice are all errors."`
	ruleASCII     = `Value rules: "Everything admins sign is printable ASCII. In the outer payload the only member that may hold other characters is gecos."`
	ruleGecos     = `Value rules, gecos: "no control character (U+0000 to U+001F, U+007F to U+009F), neither of the separators U+2028 and U+2029, and no character that changes the direction of text (U+202A to U+202E, U+2066 to U+2069)"`
	ruleNotCanon  = `Value rules: "It does not check that a payload is in canonical form; it checks the signature over the bytes it was given."`
	ruleLimits    = `Limits: "Checked before decoding or verifying what they cover. Anything over a limit is rejected."`
	ruleDepth     = `Limits: "Nesting depth of any payload: 8. The payload object is depth 1, and each object or array inside another is one deeper"`
	ruleValues    = `Limits: "Values in any payload: 4,194,304. Each object, array, string, integer, boolean and null counts once ... A decoder stops at the first value past the limit."`
)

// The rules a test decodes under.
var (
	// strict is what an admin-signed payload other than a snapshot gets.
	strict = signing.Rules{MaxBytes: 1 << 20}
	// snapshot allows the one null that C2 names.
	snapshot = signing.Rules{MaxBytes: 1 << 20, NullMembers: []string{"prev"}}
	// outer is what the outer payload gets.
	outer = signing.Rules{MaxBytes: 1 << 20, Unicode: true}
)

// decodeCase is one payload and what Decode must make of it.
type decodeCase struct {
	name  string
	rule  string
	rules signing.Rules
	in    string

	// wantErr is part of the error for a payload that must be rejected. When
	// it is empty the payload must decode, to want if that is set.
	wantErr string
	want    signing.Object
}

func runDecodeCases(t *testing.T, cases []decodeCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.rule == "" {
				t.Fatal("the case names no rule of C2")
			}
			got, err := signing.Decode([]byte(tc.in), tc.rules)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("Decode(%q) failed: %v\nrule: %s", tc.in, err, tc.rule)
			case tc.wantErr == "":
				if tc.want != nil && !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("Decode(%q) = %#v, want %#v\nrule: %s", tc.in, got, tc.want, tc.rule)
				}
			case err == nil:
				t.Fatalf("Decode(%q) = %#v, want an error with %q\nrule: %s", tc.in, got, tc.wantErr, tc.rule)
			case !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("Decode(%q) failed with %q, want an error with %q\nrule: %s", tc.in, err, tc.wantErr, tc.rule)
			}
		})
	}
}

func TestDecodeOneObject(t *testing.T) {
	runDecodeCases(t, []decodeCase{
		{name: "empty object", rule: ruleOneObject, rules: strict, in: `{}`, want: signing.Object{}},
		{name: "no bytes", rule: ruleOneObject, rules: strict, in: ``, wantErr: "does not start with {"},
		{name: "array", rule: ruleOneObject, rules: strict, in: `[]`, wantErr: "does not start with {"},
		{name: "string", rule: ruleOneObject, rules: strict, in: `"a"`, wantErr: "does not start with {"},
		{name: "integer", rule: ruleOneObject, rules: strict, in: `1`, wantErr: "does not start with {"},
		{name: "boolean", rule: ruleOneObject, rules: strict, in: `true`, wantErr: "does not start with {"},
		{name: "null", rule: ruleOneObject, rules: snapshot, in: `null`, wantErr: "does not start with {"},
		{name: "byte order mark", rule: ruleOneObject, rules: strict, in: "\xef\xbb\xbf{}", wantErr: "byte order mark"},
		{name: "UTF-16", rule: ruleOneObject, rules: strict, in: "\xff\xfe{\x00}\x00", wantErr: "does not start with {"},
		{name: "UTF-16 without a mark", rule: ruleOneObject, rules: strict, in: "{\x00}\x00", wantErr: "found the byte 0x00"},
		{name: "space before", rule: ruleOneObject, rules: strict, in: ` {}`, wantErr: "nothing before it"},
		{name: "newline after", rule: ruleOneObject, rules: strict, in: "{}\n", wantErr: "1 bytes after the object"},
		{name: "space after", rule: ruleOneObject, rules: strict, in: `{} `, wantErr: "1 bytes after the object"},
		{name: "second object after", rule: ruleOneObject, rules: strict, in: `{}{}`, wantErr: "2 bytes after the object"},
		{name: "zero byte after", rule: ruleOneObject, rules: strict, in: "{}\x00", wantErr: "1 bytes after the object"},
		{name: "cut short", rule: ruleOneObject, rules: strict, in: `{"a":1`, wantErr: "the payload ends where"},
		{name: "only a brace", rule: ruleOneObject, rules: strict, in: `{`, wantErr: "the payload ends where"},

		// Bytes that are not UTF-8, in a string value. The outer rules are
		// the widest, and they still refuse every one.
		{name: "lone 0xff", rule: ruleOneObject, rules: outer, in: "{\"a\":\"\xff\"}", wantErr: "not UTF-8"},
		{name: "sequence cut short", rule: ruleOneObject, rules: outer, in: "{\"a\":\"\xc3\"}", wantErr: "not UTF-8"},
		{name: "stray continuation byte", rule: ruleOneObject, rules: outer, in: "{\"a\":\"\x80\"}", wantErr: "not UTF-8"},
		{name: "overlong slash", rule: ruleOneObject, rules: outer, in: "{\"a\":\"\xc0\xaf\"}", wantErr: "not UTF-8"},
		{name: "surrogate written as UTF-8", rule: ruleOneObject, rules: outer, in: "{\"a\":\"\xed\xa0\x80\"}", wantErr: "not UTF-8"},
		{name: "above U+10FFFF", rule: ruleOneObject, rules: outer, in: "{\"a\":\"\xf4\x90\x80\x80\"}", wantErr: "not UTF-8"},
		{name: "not UTF-8 under the strict rules", rule: ruleOneObject, rules: strict, in: "{\"a\":\"\xff\"}", wantErr: "not UTF-8"},
		{name: "not UTF-8 in a member name", rule: ruleOneObject, rules: outer, in: "{\"\xff\":1}", wantErr: "not UTF-8"},
		{name: "not UTF-8 between tokens", rule: ruleOneObject, rules: outer, in: "{\xff}", wantErr: "found the byte 0xff"},
	})
}

func TestDecodeKinds(t *testing.T) {
	runDecodeCases(t, []decodeCase{
		{
			name: "every kind", rule: ruleKinds, rules: strict,
			in: `{"o":{"x":{}},"a":[[],"s",1,true],"s":"text","t":true,"f":false,"i":7}`,
			want: signing.Object{
				{Name: "o", Value: signing.Object{{Name: "x", Value: signing.Object{}}}},
				{Name: "a", Value: signing.Array{signing.Array{}, signing.String("s"), signing.Int(1), signing.Bool(true)}},
				{Name: "s", Value: signing.String("text")},
				{Name: "t", Value: signing.Bool(true)},
				{Name: "f", Value: signing.Bool(false)},
				{Name: "i", Value: signing.Int(7)},
			},
		},
		{
			name: "members keep the order they came in", rule: ruleKinds, rules: strict,
			in:   `{"b":1,"a":2}`,
			want: signing.Object{{Name: "b", Value: signing.Int(1)}, {Name: "a", Value: signing.Int(2)}},
		},
		{name: "empty string", rule: ruleKinds, rules: strict, in: `{"a":""}`, want: signing.Object{{Name: "a", Value: signing.String("")}}},
		{name: "empty member name", rule: ruleKinds, rules: strict, in: `{"":1}`, want: signing.Object{{Name: "", Value: signing.Int(1)}}},

		// Not JSON at all.
		{name: "true cut short", rule: ruleKinds, rules: strict, in: `{"a":tru}`, wantErr: "not a value"},
		{name: "false cut short", rule: ruleKinds, rules: strict, in: `{"a":fals}`, wantErr: "not a value"},
		{name: "null cut short", rule: ruleKinds, rules: snapshot, in: `{"prev":nul}`, wantErr: "not a value"},
		{name: "a word that starts like true", rule: ruleKinds, rules: strict, in: `{"a":tree}`, wantErr: "not a value"},
		{name: "true run into the next word", rule: ruleKinds, rules: strict, in: `{"a":truefalse}`, wantErr: "where a comma or the end of the object should be"},
		{name: "capital True", rule: ruleKinds, rules: strict, in: `{"a":True}`, wantErr: "where a value should be"},
		{name: "NaN", rule: ruleKinds, rules: strict, in: `{"a":NaN}`, wantErr: "where a value should be"},
		{name: "Infinity", rule: ruleKinds, rules: strict, in: `{"a":Infinity}`, wantErr: "where a value should be"},
		{name: "undefined", rule: ruleKinds, rules: strict, in: `{"a":undefined}`, wantErr: "where a value should be"},
		{name: "single quotes", rule: ruleKinds, rules: strict, in: `{"a":'x'}`, wantErr: "where a value should be"},
		{name: "hex number", rule: ruleKinds, rules: strict, in: `{"a":0x10}`, wantErr: "where a comma or the end of the object should be"},
		{name: "name without quotes", rule: ruleKinds, rules: strict, in: `{a:1}`, wantErr: "where a member name should be"},
		{name: "integer as a name", rule: ruleKinds, rules: strict, in: `{1:1}`, wantErr: "where a member name should be"},
		{name: "no colon", rule: ruleKinds, rules: strict, in: `{"a" 1}`, wantErr: "where a colon should be"},
		{name: "no value", rule: ruleKinds, rules: strict, in: `{"a":}`, wantErr: "where a value should be"},
		{name: "no comma in an object", rule: ruleKinds, rules: strict, in: `{"a":1 "b":2}`, wantErr: "where a comma or the end of the object should be"},
		{name: "no comma in an array", rule: ruleKinds, rules: strict, in: `{"a":[1 2]}`, wantErr: "where a comma or the end of the array should be"},
		{name: "comma after the last member", rule: ruleKinds, rules: strict, in: `{"a":1,}`, wantErr: "where a member name should be"},
		{name: "comma after the last element", rule: ruleKinds, rules: strict, in: `{"a":[1,]}`, wantErr: "where a value should be"},
		{name: "comma alone in an array", rule: ruleKinds, rules: strict, in: `{"a":[,]}`, wantErr: "where a value should be"},
		{name: "comment", rule: ruleKinds, rules: strict, in: `{"a":1/* note */}`, wantErr: "where a comma or the end of the object should be"},
		{name: "array closed as an object", rule: ruleKinds, rules: strict, in: `{"a":[1}}`, wantErr: "where a comma or the end of the array should be"},
		{name: "string never closed", rule: ruleKinds, rules: strict, in: `{"a":"x}`, wantErr: "no closing quote"},
		{name: "string cut short in an escape", rule: ruleKinds, rules: strict, in: `{"a":"x\`, wantErr: "an escape that JSON does not define"},
		{name: "escape JSON does not define", rule: ruleKinds, rules: strict, in: `{"a":"\x41"}`, wantErr: "an escape that JSON does not define"},
		{name: "alert escape", rule: ruleKinds, rules: strict, in: `{"a":"\a"}`, wantErr: "an escape that JSON does not define"},
		{name: "\\u with three digits", rule: ruleKinds, rules: strict, in: `{"a":"\u004"}`, wantErr: "without four hex digits"},
		{name: "\\u with a letter that is not hex", rule: ruleKinds, rules: strict, in: `{"a":"\u00g1"}`, wantErr: "without four hex digits"},
		{name: "\\u at the end", rule: ruleKinds, rules: strict, in: `{"a":"\u00`, wantErr: "without four hex digits"},
	})
}

func TestDecodeIntegers(t *testing.T) {
	one := func(n int64) signing.Object { return signing.Object{{Name: "n", Value: signing.Int(n)}} }
	runDecodeCases(t, []decodeCase{
		{name: "zero", rule: ruleInteger, rules: strict, in: `{"n":0}`, want: one(0)},
		{name: "one", rule: ruleInteger, rules: strict, in: `{"n":1}`, want: one(1)},
		{name: "a time", rule: ruleInteger, rules: strict, in: `{"n":1797499800}`, want: one(1797499800)},
		{name: "largest", rule: ruleInteger, rules: strict, in: `{"n":9007199254740991}`, want: one(9007199254740991)},

		{name: "2^53", rule: ruleInteger, rules: strict, in: `{"n":9007199254740992}`, wantErr: "outside 0 to 2^53 - 1"},
		{name: "sixteen nines", rule: ruleInteger, rules: strict, in: `{"n":9999999999999999}`, wantErr: "outside 0 to 2^53 - 1"},
		{name: "2^63", rule: ruleInteger, rules: strict, in: `{"n":9223372036854775808}`, wantErr: "outside 0 to 2^53 - 1"},
		{name: "2^64", rule: ruleInteger, rules: strict, in: `{"n":18446744073709551616}`, wantErr: "outside 0 to 2^53 - 1"},
		{name: "a thousand digits", rule: ruleInteger, rules: strict, in: `{"n":1` + strings.Repeat("0", 1000) + `}`, wantErr: "outside 0 to 2^53 - 1"},

		{name: "negative", rule: ruleInteger, rules: strict, in: `{"n":-1}`, wantErr: "integer with a sign"},
		{name: "negative zero", rule: ruleInteger, rules: strict, in: `{"n":-0}`, wantErr: "integer with a sign"},
		{name: "plus sign", rule: ruleInteger, rules: strict, in: `{"n":+1}`, wantErr: "integer with a sign"},
		{name: "minus alone", rule: ruleInteger, rules: strict, in: `{"n":-}`, wantErr: "integer with a sign"},

		{name: "leading zero", rule: ruleInteger, rules: strict, in: `{"n":01}`, wantErr: "leading zero"},
		{name: "two zeros", rule: ruleInteger, rules: strict, in: `{"n":00}`, wantErr: "leading zero"},
		{name: "octal look", rule: ruleInteger, rules: strict, in: `{"n":0755}`, wantErr: "leading zero"},

		{name: "float", rule: ruleNoFloats, rules: strict, in: `{"n":1.5}`, wantErr: "fraction"},
		{name: "float that is whole", rule: ruleNoFloats, rules: strict, in: `{"n":1.0}`, wantErr: "fraction"},
		{name: "zero point zero", rule: ruleNoFloats, rules: strict, in: `{"n":0.0}`, wantErr: "fraction"},
		{name: "point with no digits after", rule: ruleNoFloats, rules: strict, in: `{"n":1.}`, wantErr: "fraction"},
		{name: "point with no digits before", rule: ruleNoFloats, rules: strict, in: `{"n":.5}`, wantErr: "where a value should be"},
		{name: "exponent", rule: ruleInteger, rules: strict, in: `{"n":1e3}`, wantErr: "exponent"},
		{name: "capital exponent", rule: ruleInteger, rules: strict, in: `{"n":1E3}`, wantErr: "exponent"},
		{name: "exponent with a plus", rule: ruleInteger, rules: strict, in: `{"n":1e+3}`, wantErr: "exponent"},
		{name: "exponent with a minus", rule: ruleInteger, rules: strict, in: `{"n":1e-3}`, wantErr: "exponent"},
		{name: "zero with an exponent", rule: ruleInteger, rules: strict, in: `{"n":0e0}`, wantErr: "exponent"},
		{name: "fraction and exponent", rule: ruleNoFloats, rules: strict, in: `{"n":1.5e3}`, wantErr: "fraction"},

		{name: "digits then letters", rule: ruleInteger, rules: strict, in: `{"n":12ab}`, wantErr: "where a comma or the end of the object should be"},
		{name: "digit separator", rule: ruleInteger, rules: strict, in: `{"n":1_000}`, wantErr: "where a comma or the end of the object should be"},
		{name: "integer in a string is a string", rule: ruleKinds, rules: strict, in: `{"n":"1"}`, want: signing.Object{{Name: "n", Value: signing.String("1")}}},
	})
}

func TestDecodeNulls(t *testing.T) {
	runDecodeCases(t, []decodeCase{
		{name: "null", rule: ruleNoNulls, rules: strict, in: `{"a":null}`, wantErr: "null, which is not allowed here"},
		{name: "null in an array", rule: ruleNoNulls, rules: strict, in: `{"a":[null]}`, wantErr: "null, which is not allowed here"},
		{name: "null prev where no null is allowed", rule: ruleNoNulls, rules: strict, in: `{"prev":null}`, wantErr: "null, which is not allowed here"},
		{name: "null under the outer rules", rule: ruleNoNulls, rules: outer, in: `{"prev":null}`, wantErr: "null, which is not allowed here"},

		{
			name: "null prev in a snapshot", rule: ruleNoNulls, rules: snapshot, in: `{"policy_serial":1,"prev":null}`,
			want: signing.Object{{Name: "policy_serial", Value: signing.Int(1)}, {Name: "prev", Value: signing.Null{}}},
		},
		{name: "prev that is a hash in a snapshot", rule: ruleNoNulls, rules: snapshot, in: `{"prev":"sha256:41d7"}`},
		{name: "another member null in a snapshot", rule: ruleNoNulls, rules: snapshot, in: `{"prev":null,"signed_at":null}`, wantErr: "null, which is not allowed here"},
		{name: "null prev one level down", rule: ruleNoNulls, rules: snapshot, in: `{"hosts":{"prev":null}}`, wantErr: "null, which is not allowed here"},
		{name: "null prev in an entry of an array", rule: ruleNoNulls, rules: snapshot, in: `{"hosts":[{"prev":null}]}`, wantErr: "null, which is not allowed here"},
		{name: "null inside prev", rule: ruleNoNulls, rules: snapshot, in: `{"prev":[null]}`, wantErr: "null, which is not allowed here"},
		{name: "null as a name is a string", rule: ruleNoNulls, rules: strict, in: `{"null":"null"}`},
	})
}

func TestDecodeMemberTwice(t *testing.T) {
	// An object with many members, to reach the set that takes over from the
	// comparison with the name before.
	var many []string
	for i := 99; i >= 0; i-- {
		many = append(many, fmt.Sprintf(`"m%02d":%d`, i, i))
	}
	manyOnce := `{` + strings.Join(many, ",") + `}`
	manyTwice := `{` + strings.Join(many, ",") + `,"m42":0}`
	// Fifteen members are too few for the first pass to count, so the set
	// starts small and grows as the names come.
	fifteenTwice := `{` + strings.Join(many[86:], ",") + `,"m09":0}`
	// The second of two objects the first pass counted.
	secondTwice := `{"a":` + manyOnce + `,"b":` + manyTwice + `}`

	runDecodeCases(t, []decodeCase{
		{name: "twice in a row", rule: ruleTwice, rules: strict, in: `{"a":1,"a":1}`, wantErr: `member "a" appears twice`},
		{name: "twice with another value", rule: ruleTwice, rules: strict, in: `{"a":1,"a":2}`, wantErr: `member "a" appears twice`},
		{name: "twice with one between", rule: ruleTwice, rules: strict, in: `{"a":1,"b":2,"a":3}`, wantErr: `member "a" appears twice`},
		{name: "twice after names out of order", rule: ruleTwice, rules: strict, in: `{"c":1,"a":2,"b":3,"c":4}`, wantErr: `member "c" appears twice`},
		// Both of the pair come after the first name that is out of order.
		// A planted fault in the set of names seen got past every other case
		// here, and the fuzz test found this one.
		{name: "twice, both after a name out of order", rule: ruleTwice, rules: strict, in: `{"0":0,"":0,"":0}`, wantErr: `member "" appears twice`},
		{name: "twice, with names out of order between", rule: ruleTwice, rules: strict, in: `{"d":1,"c":2,"b":3,"x":4,"a":5,"b":6}`, wantErr: `member "b" appears twice`},
		{name: "twice one level down", rule: ruleTwice, rules: strict, in: `{"x":{"a":1,"a":1}}`, wantErr: `member "a" appears twice`},
		{name: "twice inside an array", rule: ruleTwice, rules: strict, in: `{"x":[{"a":1,"a":1}]}`, wantErr: `member "a" appears twice`},
		{name: "twice, once as an escape", rule: ruleTwice, rules: strict, in: `{"a":1,"\u0061":2}`, wantErr: `member "a" appears twice`},
		{name: "empty name twice", rule: ruleTwice, rules: strict, in: `{"":1,"":2}`, wantErr: `member "" appears twice`},
		{name: "twice among a hundred", rule: ruleTwice, rules: strict, in: manyTwice, wantErr: `member "m42" appears twice`},
		{name: "twice among fifteen", rule: ruleTwice, rules: strict, in: fifteenTwice, wantErr: `member "m09" appears twice`},
		{name: "twice in the second of two large objects", rule: ruleTwice, rules: strict, in: secondTwice, wantErr: `member "m42" appears twice`},
		{name: "a hundred names once each", rule: ruleTwice, rules: strict, in: manyOnce},

		{name: "the same name in two objects", rule: ruleTwice, rules: strict, in: `{"x":{"a":1},"y":{"a":1}}`},
		// No name is matched without regard to case, so these are two names.
		{name: "names that differ in case", rule: ruleTwice, rules: strict, in: `{"a":1,"A":2}`},
		{name: "one name a prefix of the other", rule: ruleTwice, rules: strict, in: `{"ab":1,"a":2}`},
	})
}

func TestDecodeStrings(t *testing.T) {
	str := func(s string) signing.Object { return signing.Object{{Name: "a", Value: signing.String(s)}} }
	runDecodeCases(t, []decodeCase{
		// Printable ASCII, 0x20 to 0x7E, is all that an admin-signed payload
		// may hold.
		{name: "space and tilde", rule: ruleASCII, rules: strict, in: `{"a":" ~"}`, want: str(" ~")},
		{name: "every printable character", rule: ruleASCII, rules: strict, in: `{"a":" !#$%&'()*+,-./0123456789:;<=>?@AZ[]^_` + "`" + `az{|}~"}`},
		{name: "e acute", rule: ruleASCII, rules: strict, in: `{"a":"é"}`, wantErr: "U+00E9, which is not printable ASCII"},
		{name: "e acute as an escape", rule: ruleASCII, rules: strict, in: `{"a":"\u00e9"}`, wantErr: "U+00E9, which is not printable ASCII"},
		{name: "emoji", rule: ruleASCII, rules: strict, in: `{"a":"😀"}`, wantErr: "U+1F600, which is not printable ASCII"},
		{name: "emoji as a surrogate pair", rule: ruleASCII, rules: strict, in: `{"a":"\ud83d\ude00"}`, wantErr: "U+1F600, which is not printable ASCII"},
		{name: "newline in the string", rule: ruleASCII, rules: strict, in: "{\"a\":\"x\ny\"}", wantErr: "the control character U+000A"},
		{name: "newline as an escape", rule: ruleASCII, rules: strict, in: `{"a":"x\ny"}`, wantErr: "the control character U+000A"},
		{name: "tab in the string", rule: ruleASCII, rules: strict, in: "{\"a\":\"\t\"}", wantErr: "the control character U+0009"},
		{name: "tab as an escape", rule: ruleASCII, rules: strict, in: `{"a":"\t"}`, wantErr: "the control character U+0009"},
		{name: "carriage return as an escape", rule: ruleASCII, rules: strict, in: `{"a":"\r"}`, wantErr: "the control character U+000D"},
		{name: "backspace as an escape", rule: ruleASCII, rules: strict, in: `{"a":"\b"}`, wantErr: "the control character U+0008"},
		{name: "form feed as an escape", rule: ruleASCII, rules: strict, in: `{"a":"\f"}`, wantErr: "the control character U+000C"},
		{name: "zero byte in the string", rule: ruleASCII, rules: strict, in: "{\"a\":\"\x00\"}", wantErr: "the control character U+0000"},
		{name: "zero as an escape", rule: ruleASCII, rules: strict, in: `{"a":"\u0000"}`, wantErr: "the control character U+0000"},
		{name: "delete in the string", rule: ruleASCII, rules: strict, in: "{\"a\":\"\x7f\"}", wantErr: "the control character U+007F"},
		{name: "delete as an escape", rule: ruleASCII, rules: strict, in: `{"a":"\u007F"}`, wantErr: "the control character U+007F"},
		{name: "member name that is not ASCII", rule: ruleASCII, rules: strict, in: `{"é":1}`, wantErr: "U+00E9, which is not printable ASCII"},
		{name: "member name with a newline", rule: ruleASCII, rules: strict, in: `{"a\nb":1}`, wantErr: "the control character U+000A"},

		// A host takes the bytes it was given, so an escape that canonical
		// form would not use is still read.
		{name: "escaped quote and backslash", rule: ruleNotCanon, rules: strict, in: `{"a":"\"\\"}`, want: str(`"\`)},
		{name: "escaped slash", rule: ruleNotCanon, rules: strict, in: `{"a":"\/"}`, want: str("/")},
		{name: "letter as an escape", rule: ruleNotCanon, rules: strict, in: `{"a":"\u0041\u006a\u006A"}`, want: str("Ajj")},
		{name: "escape after plain text", rule: ruleNotCanon, rules: strict, in: `{"a":"ab\u0063d"}`, want: str("abcd")},
		{name: "name as an escape", rule: ruleNotCanon, rules: strict, in: `{"\u0061":1}`, want: signing.Object{{Name: "a", Value: signing.Int(1)}}},

		// The outer payload: gecos may hold more, and the widest that any
		// string goes is the character set of the gecos rule.
		{name: "outer: accents", rule: ruleASCII, rules: outer, in: `{"gecos":"Crème brûlée"}`, want: signing.Object{{Name: "gecos", Value: signing.String("Crème brûlée")}}},
		{name: "outer: four-byte character", rule: ruleASCII, rules: outer, in: `{"a":"😀"}`, want: str("😀")},
		{name: "outer: surrogate pair", rule: ruleASCII, rules: outer, in: `{"a":"\ud83d\ude00"}`, want: str("😀")},
		{name: "outer: surrogate pair in capitals", rule: ruleASCII, rules: outer, in: `{"a":"\uD83D\uDE00"}`, want: str("😀")},
		{name: "outer: escape for a letter with an accent", rule: ruleASCII, rules: outer, in: `{"a":"\u00e9"}`, want: str("é")},
		{name: "outer: the replacement character itself", rule: ruleASCII, rules: outer, in: `{"a":"\ufffd` + "\ufffd" + `"}`, want: str("\ufffd\ufffd")},
		{name: "outer: no-break space, just above the controls", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u00a0\"}", want: str("\u00a0")},
		{name: "outer: the character before the separators", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u2027\"}", want: str("\u2027")},
		{name: "outer: the characters around the ones that change direction", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u202f\u2065\u206a\"}", want: str("\u202f\u2065\u206a")},
		// C2 notes: "Zero-width joiners stay allowed, because some scripts
		// need them in names." The marks U+200E and U+200F set no direction
		// for the text after them, and the rule does not list them.
		{name: "outer: zero-width joiner and the direction marks", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u200d\u200e\u200f\"}", want: str("\u200d\u200e\u200f")},
		{name: "outer: member name that is not ASCII", rule: ruleASCII, rules: outer, in: `{"é":1}`, wantErr: "U+00E9, which is not printable ASCII"},
		{name: "outer: member name that is not ASCII, as an escape", rule: ruleASCII, rules: outer, in: `{"\u00e9":1}`, wantErr: "U+00E9, which is not printable ASCII"},

		{name: "outer: newline in the string", rule: ruleGecos, rules: outer, in: "{\"a\":\"x\ny\"}", wantErr: "the control character U+000A"},
		{name: "outer: newline as an escape", rule: ruleGecos, rules: outer, in: `{"a":"x\ny"}`, wantErr: "the control character U+000A"},
		{name: "outer: U+001F", rule: ruleGecos, rules: outer, in: `{"a":"\u001f"}`, wantErr: "the control character U+001F"},
		{name: "outer: delete", rule: ruleGecos, rules: outer, in: "{\"a\":\"\x7f\"}", wantErr: "the control character U+007F"},
		{name: "outer: U+0080", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u0080\"}", wantErr: "the control character U+0080"},
		{name: "outer: U+0085 as an escape", rule: ruleGecos, rules: outer, in: `{"a":"\u0085"}`, wantErr: "the control character U+0085"},
		{name: "outer: U+009F", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u009f\"}", wantErr: "the control character U+009F"},
		{name: "outer: line separator", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u2028\"}", wantErr: "the separator U+2028"},
		{name: "outer: line separator as an escape", rule: ruleGecos, rules: outer, in: `{"a":"\u2028"}`, wantErr: "the separator U+2028"},
		{name: "outer: paragraph separator", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u2029\"}", wantErr: "the separator U+2029"},
		{name: "outer: left-to-right embedding", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u202a\"}", wantErr: "string holds U+202A, which changes the direction of text"},
		{name: "outer: right-to-left override", rule: ruleGecos, rules: outer, in: "{\"a\":\"evil\u202etxt.exe\"}", wantErr: "string holds U+202E, which changes the direction of text"},
		{name: "outer: right-to-left override as an escape", rule: ruleGecos, rules: outer, in: `{"a":"\u202e"}`, wantErr: "string holds U+202E, which changes the direction of text"},
		{name: "outer: left-to-right isolate", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u2066\"}", wantErr: "string holds U+2066, which changes the direction of text"},
		{name: "outer: pop directional isolate", rule: ruleGecos, rules: outer, in: "{\"a\":\"\u2069\"}", wantErr: "string holds U+2069, which changes the direction of text"},
		{name: "a signed payload: right-to-left override", rule: ruleASCII, rules: strict, in: "{\"a\":\"\u202e\"}", wantErr: "string holds U+202E, which changes the direction of text"},

		// Half a surrogate pair stands for no character, so the string is
		// not UTF-8 once it is read.
		{name: "outer: first half alone", rule: ruleOneObject, rules: outer, in: `{"a":"\ud83d"}`, wantErr: "first half of a surrogate pair"},
		{name: "outer: first half then a letter", rule: ruleOneObject, rules: outer, in: `{"a":"\ud83dx"}`, wantErr: "first half of a surrogate pair"},
		{name: "outer: first half then another escape", rule: ruleOneObject, rules: outer, in: `{"a":"\ud83d\u0041"}`, wantErr: "first half of a surrogate pair"},
		{name: "outer: first half twice", rule: ruleOneObject, rules: outer, in: `{"a":"\ud83d\ud83d"}`, wantErr: "first half of a surrogate pair"},
		{name: "outer: second half alone", rule: ruleOneObject, rules: outer, in: `{"a":"\ude00"}`, wantErr: "second half of a surrogate pair"},
		{name: "outer: halves the wrong way round", rule: ruleOneObject, rules: outer, in: `{"a":"\ude00\ud83d"}`, wantErr: "second half of a surrogate pair"},
		{name: "outer: first half then a cut escape", rule: ruleOneObject, rules: outer, in: `{"a":"\ud83d\ude0"}`, wantErr: "without four hex digits"},
	})
}

// nest returns a payload whose deepest object or array is at the given depth.
// The payload's own object is at depth 1, and below it objects and arrays
// take turns.
func nest(depth int) string {
	var open, shut strings.Builder
	for level := 1; level <= depth; level++ {
		if level%2 == 1 {
			open.WriteString(`{"a":`)
			shut.WriteString(`}`)
		} else {
			open.WriteString(`[`)
			shut.WriteString(`]`)
		}
	}
	text := open.String()
	if depth%2 == 1 {
		text = strings.TrimSuffix(text, `"a":`)
	}
	// What was opened last is shut first.
	closing := []byte(shut.String())
	for i, j := 0, len(closing)-1; i < j; i, j = i+1, j-1 {
		closing[i], closing[j] = closing[j], closing[i]
	}
	return text + string(closing)
}

func TestDecodeDepth(t *testing.T) {
	if got, want := nest(1), `{}`; got != want {
		t.Fatalf("nest(1) = %s, want %s", got, want)
	}
	if got, want := nest(4), `{"a":[{"a":[]}]}`; got != want {
		t.Fatalf("nest(4) = %s, want %s", got, want)
	}
	runDecodeCases(t, []decodeCase{
		{name: "depth 1", rule: ruleDepth, rules: strict, in: nest(1)},
		{name: "depth 8", rule: ruleDepth, rules: strict, in: nest(8)},
		{name: "depth 8 of objects", rule: ruleDepth, rules: strict, in: strings.Repeat(`{"a":`, 7) + `{}` + strings.Repeat(`}`, 7)},
		{name: "depth 8 of arrays below the object", rule: ruleDepth, rules: strict, in: `{"a":` + strings.Repeat(`[`, 7) + strings.Repeat(`]`, 7) + `}`},
		// Strings, integers, booleans and nulls do not add a level.
		{name: "a string at the bottom of depth 8", rule: ruleDepth, rules: strict, in: strings.Repeat(`{"a":`, 7) + `{"a":"x","b":7,"c":true}` + strings.Repeat(`}`, 7)},

		{name: "depth 9", rule: ruleDepth, rules: strict, in: nest(9), wantErr: "nested deeper than 8"},
		{name: "depth 9 of objects", rule: ruleDepth, rules: strict, in: strings.Repeat(`{"a":`, 8) + `{}` + strings.Repeat(`}`, 8), wantErr: "nested deeper than 8"},
		{name: "depth 9 of arrays below the object", rule: ruleDepth, rules: strict, in: `{"a":` + strings.Repeat(`[`, 8) + strings.Repeat(`]`, 8) + `}`, wantErr: "nested deeper than 8"},
		{name: "depth 9 that is never closed", rule: ruleDepth, rules: strict, in: `{"a":` + strings.Repeat(`[`, 8), wantErr: "nested deeper than 8"},
		// Deep enough to end the process if the depth were not checked on
		// the way down.
		{name: "ten million brackets", rule: ruleDepth, rules: signing.Rules{MaxBytes: 64 << 20}, in: `{"a":` + strings.Repeat(`[`, 10_000_000), wantErr: "nested deeper than 8"},
	})
}

func TestDecodeValueLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("decodes payloads at the value limit; the job without -short runs it")
	}
	if signing.MaxValues != 4_194_304 {
		t.Fatalf("MaxValues is %d\nrule: %s", signing.MaxValues, ruleValues)
	}
	wide := signing.Rules{MaxBytes: signing.MaxBundleFile, NullMembers: []string{"prev"}}

	// list writes a payload that holds an array of count elements, which
	// repeat the ones given. The payload's object, the null and the array are
	// three values, so the payload holds count + 3.
	list := func(count int, elements ...string) string {
		var b strings.Builder
		b.WriteString(`{"prev":null,"a":[`)
		for i := range count {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(elements[i%len(elements)])
		}
		b.WriteString(`]}`)
		return b.String()
	}
	const fill = signing.MaxValues - 3 // the elements of a payload at the limit

	// Five kinds of value, one of each. The sixth kind is the null.
	kinds := []string{`0`, `"s"`, `true`, `[]`, `{}`}
	full := list(fill, kinds...)
	// more returns full with its array left open and more written after its
	// last element.
	more := func(after string) string { return strings.TrimSuffix(full, `]}`) + after }

	// An object with no member is one value. An object with one member is
	// two, if the name of the member is not a value. 2*pairs + 1 elements
	// that take these in turn hold 3*pairs + 1 values.
	const pairs = fill / 3
	if fill != 3*pairs+1 {
		t.Fatalf("the test needs MaxValues - 3 to be one more than a multiple of 3, and it is %d", fill)
	}
	fullNamed := list(2*pairs+1, `{}`, `{"n":0}`)

	tests := []struct {
		name     string
		in       string
		elements int // in the array, when the payload must decode
		wantErr  bool
		// errFromEnd is where the first value past the limit starts, counted
		// back from the end of the payload.
		errFromEnd int
	}{
		{name: "every kind, at the limit", in: full, elements: fill},
		{name: "every kind, one value past the limit", in: list(fill+1, kinds...), wantErr: true, errFromEnd: len(kinds[fill%len(kinds)] + `]}`)},
		{name: "member names are not values, at the limit", in: fullNamed, elements: 2*pairs + 1},
		{name: "member names are not values, one value past the limit", in: strings.TrimSuffix(fullNamed, `]}`) + `,7]}`, wantErr: true, errFromEnd: len(`7]}`)},
		// Decode stops where the value past the limit starts. It does not
		// read it, so it does not find out that this one is not a value.
		{name: "what is past the limit is not read", in: more(`,@@@@`), wantErr: true, errFromEnd: len(`@@@@`)},
		{name: "a long string past the limit", in: more(`,"` + strings.Repeat("x", 1<<20)), wantErr: true, errFromEnd: 1<<20 + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := signing.Decode([]byte(tt.in), wide)
			if tt.wantErr {
				want := fmt.Sprintf("byte %d: more than 4194304 values", len(tt.in)-tt.errFromEnd)
				if err == nil || err.Error() != want {
					t.Fatalf("Decode of %d bytes: %v, want the error %q\nrule: %s", len(tt.in), err, want, ruleValues)
				}
				return
			}
			if err != nil {
				t.Fatalf("Decode of %d bytes failed: %v\nrule: %s", len(tt.in), err, ruleValues)
			}
			if a, _ := got.Get("a"); len(a.(signing.Array)) != tt.elements {
				t.Fatalf("Decode gave an array of %d elements, want %d", len(a.(signing.Array)), tt.elements)
			}
		})
	}

	// The limit is the same under every set of rules.
	small := list(8, kinds...)
	if _, err := signing.Decode([]byte(small), wide); err != nil {
		t.Fatalf("Decode(%s) failed: %v", small, err)
	}
	// The object and the array are two values, and the limit is on the rest.
	over := `{"a":[` + strings.Repeat(`0,`, signing.MaxValues-2) + `0]}`
	for _, rules := range []signing.Rules{
		{MaxBytes: signing.MaxBundleFile},
		{MaxBytes: signing.MaxBundleFile, Unicode: true},
		{MaxBytes: signing.MaxBundleFile, Canonical: true},
	} {
		if _, err := signing.Decode([]byte(over), rules); err == nil || !strings.Contains(err.Error(), "more than 4194304 values") {
			t.Errorf("Decode of one value past the limit under %+v: %v\nrule: %s", rules, err, ruleValues)
		}
	}
}

// Decode counts the members and elements of large objects and arrays in a
// first pass that checks nothing. What it counts changes how much memory
// Decode takes and nothing else: these payloads, which give that pass
// brackets, commas and quotes inside strings, decode to what they hold, and
// broken ones fail as they would without it.
func TestDecodeFirstPass(t *testing.T) {
	tricky := []string{`"a,b"`, `"]"`, `"}"`, `"[{"`, `"\""`, `"\\"`, `"\\\""`, `"x\"],[\""`, `0`, `true`, `{}`, `[]`, `{"k":"v,]"}`, `["[","]"]`}
	want := []signing.Value{
		signing.String("a,b"), signing.String("]"), signing.String("}"), signing.String("[{"), signing.String(`"`), signing.String(`\`), signing.String(`\"`),
		signing.String(`x"],["`), signing.Int(0), signing.Bool(true), signing.Object{}, signing.Array{},
		signing.Object{{Name: "k", Value: signing.String("v,]")}}, signing.Array{signing.String("["), signing.String("]")},
	}
	for _, space := range []string{"", " \n\t "} {
		var elems []string
		var wantArr signing.Array
		for i := range 40 {
			elems = append(elems, tricky[i%len(tricky)])
			wantArr = append(wantArr, want[i%len(want)])
		}
		var members []string
		var wantObj signing.Object
		for i := range 40 {
			name := fmt.Sprintf("n%02d", 39-i)
			members = append(members, `"`+name+`"`+space+":"+space+tricky[i%len(tricky)])
			wantObj = append(wantObj, signing.Member{Name: name, Value: want[i%len(want)]})
		}
		in := `{"a":[` + strings.Join(elems, ","+space) + `],` + space + `"o":{` + strings.Join(members, ","+space) + `}}`
		got, err := signing.Decode([]byte(in), strict)
		if err != nil {
			t.Fatalf("Decode(%s): %v", in, err)
		}
		if a, _ := got.Get("a"); !reflect.DeepEqual(a, wantArr) {
			t.Errorf("Decode(%s): a is %v, want %v", in, a, wantArr)
		}
		if o, _ := got.Get("o"); !reflect.DeepEqual(o, wantObj) {
			t.Errorf("Decode(%s): o is %v, want %v", in, o, wantObj)
		}
	}

	zeros := strings.TrimSuffix(strings.Repeat("0,", 20), ",")
	runDecodeCases(t, []decodeCase{
		// The first pass counts 20 and finds the array closed by }: it
		// still gives a count, and the second pass reports the brace.
		{name: "an array closed by a brace", rule: ruleOneObject, rules: strict, in: `{"a":[` + zeros + `}}`, wantErr: "byte 45: found '}' where a comma or the end of the array should be"},
		{name: "a string that never ends", rule: ruleOneObject, rules: strict, in: `{"a":[` + zeros + `,"x\"]}`, wantErr: "string has no closing quote"},
		{name: "a comma after the object", rule: ruleOneObject, rules: strict, in: `{"a":[` + zeros + `]},`, wantErr: "1 bytes after the object"},
		{name: "a bracket too many", rule: ruleOneObject, rules: strict, in: `{"a":[` + zeros + `]]}`, wantErr: "where a comma or the end of the object should be"},
		{name: "deeper than the first pass looks", rule: ruleDepth, rules: strict, in: strings.Repeat(`{"a":`, 9) + `[` + zeros + `]` + strings.Repeat(`}`, 9), wantErr: "nested deeper than 8"},
	})
}

// TestDecodeMemory bounds what Decode allocates for the payloads that cost
// it the most per value, near the value limit: an array of objects with one
// member each, and one object with millions of members whose names are out
// of order. Everything Decode allocates is an upper bound on the heap it
// needs at once. These cost about 144 MiB and 179 MiB, most of it the
// decoded values themselves; before Decode made each slice once at its size
// and kept the names it has seen in a small table, the second took 1.2 GiB.
func TestDecodeMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("decodes payloads at the value limit; the job without -short runs it")
	}
	if raceDetector {
		t.Skip("the race detector's own allocations would be counted; the job without -race runs it")
	}
	const limit = 200 << 20
	fill := signing.MaxValues - 3
	var named, wide strings.Builder
	named.WriteString(`{"prev":null,"a":[`)
	for i := range fill / 2 {
		if i > 0 {
			named.WriteByte(',')
		}
		named.WriteString(`{"n":0}`)
	}
	named.WriteString(`]}`)
	wide.WriteString(`{"prev":null,"a":{`)
	for i := range fill {
		if i > 0 {
			wide.WriteByte(',')
		}
		// Each name is i in base 36, its last digit first: out of order.
		wide.WriteByte('"')
		for n := i; ; n /= 36 {
			wide.WriteByte("abcdefghijklmnopqrstuvwxyz0123456789"[n%36])
			if n < 36 {
				break
			}
		}
		wide.WriteString(`":0`)
	}
	wide.WriteString(`}}`)
	rules := signing.Rules{MaxBytes: signing.MaxBundleFile, NullMembers: []string{"prev"}}
	for _, tc := range []struct{ name, in string }{{"objects of one member", named.String()}, {"one wide object", wide.String()}} {
		t.Run(tc.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			got, err := signing.Decode([]byte(tc.in), rules)
			runtime.ReadMemStats(&after)
			if err != nil {
				t.Fatal(err)
			}
			if n := signing.Values(got); n != signing.MaxValues-1 && n != signing.MaxValues {
				t.Fatalf("the payload holds %d values", n)
			}
			// The payload's own bytes are copied once, by the conversion
			// above.
			if alloc := after.TotalAlloc - before.TotalAlloc - uint64(len(tc.in)); alloc > limit {
				t.Errorf("Decode allocated %d MiB, more than %d MiB", alloc>>20, limit>>20)
			}
		})
	}
}

func TestDecodeSize(t *testing.T) {
	payload := `{"a":"` + strings.Repeat("x", 4096-8) + `"}`
	if len(payload) != 4096 {
		t.Fatalf("the payload is %d bytes, want 4096", len(payload))
	}
	runDecodeCases(t, []decodeCase{
		{name: "at the limit", rule: ruleLimits, rules: signing.Rules{MaxBytes: 4096}, in: payload},
		{name: "one byte over", rule: ruleLimits, rules: signing.Rules{MaxBytes: 4095}, in: payload, wantErr: "4096 bytes is over the limit of 4095"},
		// The size is checked first: this one is also not JSON.
		{name: "over the limit and malformed", rule: ruleLimits, rules: signing.Rules{MaxBytes: 4}, in: `{"a":`, wantErr: "5 bytes is over the limit of 4"},
		// The limit has to be named. Rules with none decode nothing.
		{name: "no limit given", rule: ruleLimits, rules: signing.Rules{}, in: `{}`, wantErr: "no size limit was given"},
		{name: "negative limit", rule: ruleLimits, rules: signing.Rules{MaxBytes: -1}, in: `{}`, wantErr: "no size limit was given"},
	})
}

// A host does not require canonical form, so each of these decodes to the
// same object as the canonical bytes do.
func TestDecodeAcceptsOtherForms(t *testing.T) {
	want := signing.Object{
		{Name: "a", Value: signing.Array{signing.Int(1), signing.Int(2)}},
		{Name: "b", Value: signing.Object{{Name: "c", Value: signing.String("/")}}},
	}
	cases := []decodeCase{
		{name: "canonical form", in: `{"a":[1,2],"b":{"c":"/"}}`},
		{name: "spaces", in: `{ "a" : [ 1 , 2 ] , "b" : { "c" : "/" } }`},
		{name: "tabs, newlines and carriage returns", in: "{\n\t\"a\": [1,\r\n\t2],\n\t\"b\": {\"c\": \"/\"}\n}"},
		{name: "escapes", in: `{"\u0061":[1,2],"b":{"c":"\/"}}`},
	}
	for i := range cases {
		cases[i].rule, cases[i].rules, cases[i].want = ruleNotCanon, strict, want
	}
	runDecodeCases(t, cases)

	// Members in another order decode to the same members in that order.
	runDecodeCases(t, []decodeCase{{
		name: "members out of order", rule: ruleNotCanon, rules: strict, in: `{"b":{"c":"/"},"a":[1,2]}`,
		want: signing.Object{want[1], want[0]},
	}})
}

func TestObjectGet(t *testing.T) {
	obj := signing.Object{{Name: "a", Value: signing.Int(1)}, {Name: "b", Value: signing.String("x")}}
	if v, ok := obj.Get("b"); !ok || v != signing.String("x") {
		t.Errorf(`Get("b") = %v, %v`, v, ok)
	}
	if v, ok := obj.Get("B"); ok || v != nil {
		t.Errorf(`Get("B") = %v, %v, want nothing: names are matched exactly`, v, ok)
	}
	if v, ok := signing.Object(nil).Get("a"); ok || v != nil {
		t.Errorf(`Get on an empty object = %v, %v`, v, ok)
	}
}

func TestObjectCheckMembers(t *testing.T) {
	const rule = `Value rules: "An object has exactly the members its table lists. An unknown member, a missing required member and a member that appears twice are all errors."`
	one := signing.Int(1)
	tests := []struct {
		name               string
		obj                signing.Object
		required, optional []string
		wantErr            []string
	}{
		{name: "exactly the required members", obj: signing.Object{{Name: "a", Value: one}, {Name: "b", Value: one}}, required: []string{"b", "a"}},
		{name: "with an optional member", obj: signing.Object{{Name: "a", Value: one}, {Name: "c", Value: one}}, required: []string{"a"}, optional: []string{"c", "d"}},
		{name: "empty object, nothing required", obj: signing.Object{}, optional: []string{"c"}},
		{name: "unknown member", obj: signing.Object{{Name: "a", Value: one}, {Name: "x", Value: one}}, required: []string{"a"}, wantErr: []string{`unknown member "x"`}},
		{name: "name that differs in case", obj: signing.Object{{Name: "A", Value: one}}, required: []string{"a"}, wantErr: []string{`unknown member "A"`, `missing member "a"`}},
		{name: "missing member", obj: signing.Object{{Name: "a", Value: one}}, required: []string{"a", "b"}, wantErr: []string{`missing member "b"`}},
		{name: "member twice", obj: signing.Object{{Name: "a", Value: one}, {Name: "a", Value: one}}, required: []string{"a"}, wantErr: []string{`member "a" appears twice`}},
		{name: "optional member twice", obj: signing.Object{{Name: "c", Value: one}, {Name: "c", Value: one}}, optional: []string{"c"}, wantErr: []string{`member "c" appears twice`}},
		{name: "everything wrong at once", obj: signing.Object{{Name: "x", Value: one}, {Name: "a", Value: one}, {Name: "a", Value: one}}, required: []string{"a", "b"},
			wantErr: []string{`unknown member "x"`, `member "a" appears twice`, `missing member "b"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.obj.CheckMembers(tt.required, tt.optional)
			if len(tt.wantErr) == 0 {
				if err != nil {
					t.Fatalf("CheckMembers failed: %v\nrule: %s", err, rule)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckMembers passed, want an error with %q\nrule: %s", tt.wantErr, rule)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("CheckMembers failed with %q, want it to say %q\nrule: %s", err, want, rule)
				}
			}
		})
	}
}
