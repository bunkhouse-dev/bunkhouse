package signing_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

const (
	ruleCanonical     = `Canonical bytes: "A signer produces payload bytes with RFC 8785. Under the value rules that means: members sorted by name, no whitespace, integers in plain decimal, and " and \ as the only escaped characters. Every other character of a string is written as its own UTF-8 bytes."`
	ruleCanonicalNull = `Canonical bytes: "A null, where one is allowed, is written null."`
	ruleSameBytes     = `Canonical bytes: "Two payloads are the same only if their bytes are identical."`
)

// member is shorthand for the tables below.
func member(name string, v signing.Value) signing.Member {
	return signing.Member{Name: name, Value: v}
}

func TestCanonical(t *testing.T) {
	// An array that holds itself. Only a value built in Go can do that.
	loop := signing.Array{nil}
	loop[0] = loop

	deep := func(levels int) signing.Value {
		var v signing.Value = signing.Array{}
		for i := 1; i < levels; i++ {
			v = signing.Object{member("a", v)}
		}
		return v
	}
	deepArrays := func(levels int) signing.Value {
		v := signing.Array{}
		for i := 1; i < levels; i++ {
			v = signing.Array{v}
		}
		return v
	}
	text := signing.String("x")

	tests := []struct {
		name    string
		rule    string
		in      signing.Value
		want    string
		wantErr string
	}{
		{name: "empty object", rule: ruleCanonical, in: signing.Object{}, want: `{}`},
		{name: "object that is nil", rule: ruleCanonical, in: signing.Object(nil), want: `{}`},
		{name: "empty array", rule: ruleCanonical, in: signing.Object{member("a", signing.Array{})}, want: `{"a":[]}`},
		{name: "array that is nil", rule: ruleCanonical, in: signing.Object{member("a", signing.Array(nil))}, want: `{"a":[]}`},
		{
			name: "every kind, with no whitespace", rule: ruleCanonical,
			in: signing.Object{
				member("a", signing.Array{signing.Int(1), signing.String("two"), signing.Bool(true), signing.Bool(false)}),
				member("b", signing.Object{member("c", signing.Int(3))}),
			},
			want: `{"a":[1,"two",true,false],"b":{"c":3}}`,
		},

		// Members sorted by name, at every level. Arrays keep their order.
		{
			name: "members sorted by name", rule: ruleCanonical,
			in:   signing.Object{member("b", signing.Int(2)), member("c", signing.Int(3)), member("a", signing.Int(1))},
			want: `{"a":1,"b":2,"c":3}`,
		},
		{
			name: "sorted at every level", rule: ruleCanonical,
			in: signing.Object{
				member("z", signing.Array{signing.Object{member("y", signing.Int(1)), member("x", signing.Int(2))}}),
				member("a", signing.Object{member("n", signing.Int(1)), member("m", signing.Int(2))}),
			},
			want: `{"a":{"m":2,"n":1},"z":[{"x":2,"y":1}]}`,
		},
		{
			name: "arrays keep their order", rule: ruleCanonical,
			in:   signing.Object{member("a", signing.Array{signing.String("b"), signing.String("a"), signing.Int(2), signing.Int(1)})},
			want: `{"a":["b","a",2,1]}`,
		},
		{
			// By byte value: digits, then capitals, then underscore, then
			// small letters, and a name before any longer name it starts.
			name: "the order is by byte value", rule: ruleCanonical,
			in: signing.Object{
				member("a", text), member("aa", text), member("ab", text), member("B", text), member("_", text),
				member("10", text), member("1", text), member("9", text), member("", text), member("A", text), member("a_b", text), member("a-b", text),
			},
			want: `{"":"x","1":"x","10":"x","9":"x","A":"x","B":"x","_":"x","a":"x","a-b":"x","a_b":"x","aa":"x","ab":"x"}`,
		},

		// Integers in plain decimal.
		{name: "zero", rule: ruleCanonical, in: signing.Int(0), want: `0`},
		{name: "the largest integer", rule: ruleCanonical, in: signing.Int(signing.MaxInt), want: `9007199254740991`},
		{name: "a large round integer is not given an exponent", rule: ruleCanonical, in: signing.Int(1000000000000000), want: `1000000000000000`},
		{name: "integer above the largest", rule: ruleInteger, in: signing.Int(signing.MaxInt + 1), wantErr: "integer 9007199254740992 is outside 0 to 2^53 - 1"},
		{name: "negative integer", rule: ruleInteger, in: signing.Object{member("n", signing.Int(-1))}, wantErr: `member "n": integer -1 is outside 0 to 2^53 - 1`},

		// The quote and the backslash are the only escapes.
		{name: "quote and backslash", rule: ruleCanonical, in: signing.String(`say "hi" \ bye`), want: `"say \"hi\" \\ bye"`},
		{name: "slash is not escaped", rule: ruleCanonical, in: signing.String(`a/b`), want: `"a/b"`},
		{name: "angle brackets and ampersand are not escaped", rule: ruleCanonical, in: signing.String(`</script>&`), want: `"</script>&"`},
		{name: "quote and backslash in a name", rule: ruleCanonical, in: signing.Object{member(`a"\`, signing.Int(1))}, want: `{"a\"\\":1}`},
		{name: "every printable character", rule: ruleCanonical, in: signing.String(" !#$%&'()*+,-./09:;<=>?@AZ[]^_`az{|}~"), want: "\" !#$%&'()*+,-./09:;<=>?@AZ[]^_`az{|}~\""},
		// Outside ASCII a string is written as its own bytes: no escape and
		// no normalisation. These are A and a combining ring, then one
		// precomposed character, and they stay different.
		{name: "characters outside ASCII are written as they are", rule: ruleCanonical, in: signing.String("Crème 😀"), want: "\"Crème 😀\""},
		{name: "no normalisation", rule: ruleSameBytes, in: signing.Array{signing.String("A\u030a"), signing.String("\u00c5")}, want: "[\"A\u030a\",\"\u00c5\"]"},

		{name: "null", rule: ruleCanonicalNull, in: signing.Object{member("prev", signing.Null{})}, want: `{"prev":null}`},

		// A value that breaks a rule which holds for every value is not
		// written at all.
		{name: "no value", rule: ruleKinds, in: nil, wantErr: "no value"},
		{name: "no value in a member", rule: ruleKinds, in: signing.Object{member("a", nil)}, wantErr: `member "a": no value`},
		{name: "no value in an array", rule: ruleKinds, in: signing.Array{signing.Int(1), nil}, wantErr: "element 1: no value"},
		{name: "pointer to a value", rule: ruleKinds, in: &text, wantErr: "*signing.String is not one of the kinds of Value"},
		{name: "member twice", rule: ruleTwice, in: signing.Object{member("a", signing.Int(1)), member("b", signing.Int(2)), member("a", signing.Int(1))}, wantErr: `member "a" appears twice`},
		{name: "string that is not UTF-8", rule: ruleOneObject, in: signing.String("a\xffb"), wantErr: "string is not UTF-8 at byte 1"},
		{name: "string with a newline", rule: ruleGecos, in: signing.String("a\nb"), wantErr: "string holds the control character U+000A"},
		{name: "string with a zero byte", rule: ruleGecos, in: signing.String("a\x00b"), wantErr: "string holds the control character U+0000"},
		{name: "string with delete", rule: ruleGecos, in: signing.String("\x7f"), wantErr: "string holds the control character U+007F"},
		{name: "string with U+0085", rule: ruleGecos, in: signing.String("\u0085"), wantErr: "string holds the control character U+0085"},
		{name: "string with a line separator", rule: ruleGecos, in: signing.String("\u2028"), wantErr: "string holds the separator U+2028"},
		{name: "string with a right-to-left override", rule: ruleGecos, in: signing.String("a\u202eb"), wantErr: "string holds U+202E, which changes the direction of text"},
		{name: "string with a first strong isolate", rule: ruleGecos, in: signing.String("\u2068"), wantErr: "string holds U+2068, which changes the direction of text"},
		{name: "string with the characters around those", rule: ruleGecos, in: signing.String("\u2029x"), wantErr: "string holds the separator U+2029"},
		{name: "string with a zero-width joiner", rule: ruleGecos, in: signing.String("\u200d\u202f\u2065\u206a"), want: "\"\u200d\u202f\u2065\u206a\""},
		{name: "name that is not ASCII", rule: ruleASCII, in: signing.Object{member("é", signing.Int(1))}, wantErr: "U+00E9, which is not printable ASCII"},
		{name: "name with a newline", rule: ruleASCII, in: signing.Object{member("a\n", signing.Int(1))}, wantErr: "the control character U+000A"},
		{name: "name that is not UTF-8", rule: ruleASCII, in: signing.Object{member("\xff", signing.Int(1))}, wantErr: "string is not UTF-8"},
		{name: "error deep inside", rule: ruleInteger, in: signing.Object{member("a", signing.Array{signing.Int(0), signing.Object{member("b", signing.Int(-5))}})}, wantErr: `member "a": element 1: member "b": integer -5 is outside`},

		{name: "depth 8", rule: ruleDepth, in: deep(8), want: strings.Repeat(`{"a":`, 7) + `[]` + strings.Repeat(`}`, 7)},
		{name: "depth 9", rule: ruleDepth, in: deep(9), wantErr: "nested deeper than 8"},
		{name: "depth 8 of arrays", rule: ruleDepth, in: deepArrays(8), want: strings.Repeat(`[`, 8) + strings.Repeat(`]`, 8)},
		{name: "depth 9 of arrays", rule: ruleDepth, in: deepArrays(9), wantErr: "nested deeper than 8"},
		{name: "an object at depth 9", rule: ruleDepth, in: signing.Object{member("a", deep(9))}, wantErr: "nested deeper than 8"},
		{name: "an array that holds itself", rule: ruleDepth, in: loop, wantErr: "nested deeper than 8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := signing.Canonical(tt.in)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("Canonical failed: %v\nrule: %s", err, tt.rule)
			case tt.wantErr == "":
				if string(got) != tt.want {
					t.Fatalf("Canonical = %s\nwant        %s\nrule: %s", got, tt.want, tt.rule)
				}
			case err == nil:
				t.Fatalf("Canonical = %s, want an error with %q\nrule: %s", got, tt.wantErr, tt.rule)
			case !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("Canonical failed with %q, want an error with %q\nrule: %s", err, tt.wantErr, tt.rule)
			}
		})
	}
}

// Canonical writes no payload that Decode would refuse for its number of
// values.
func TestCanonicalValueLimit(t *testing.T) {
	// The array is one value, and so is each element.
	elements := make(signing.Array, signing.MaxValues)
	for i := range elements {
		elements[i] = signing.Bool(true)
	}
	atLimit := elements[:signing.MaxValues-1]
	got, err := signing.Canonical(atLimit)
	if want := len(`[]`) + len(atLimit)*len(`true,`) - 1; err != nil || len(got) != want {
		t.Fatalf("Canonical of %d values = %d bytes, %v, want %d bytes\nrule: %s", signing.MaxValues, len(got), err, want, ruleValues)
	}
	_, err = signing.Canonical(elements)
	if want := "element 4194303: more than 4194304 values"; err == nil || err.Error() != want {
		t.Fatalf("Canonical of %d values: %v, want the error %q\nrule: %s", signing.MaxValues+1, err, want, ruleValues)
	}
	// The values inside an object count as well, and the object is one.
	_, err = signing.Canonical(signing.Object{member("a", atLimit[1:]), member("b", signing.Int(0))})
	if want := `member "b": more than 4194304 values`; err == nil || err.Error() != want {
		t.Fatalf("Canonical of an object of %d values: %v, want the error %q\nrule: %s", signing.MaxValues+1, err, want, ruleValues)
	}
}

// Sorting is done on a copy.
func TestCanonicalLeavesItsArgumentAlone(t *testing.T) {
	inner := signing.Object{member("y", signing.Int(1)), member("x", signing.Int(2))}
	v := signing.Object{member("b", inner), member("a", signing.Int(0))}
	got, err := signing.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":0,"b":{"x":2,"y":1}}`; string(got) != want {
		t.Fatalf("Canonical = %s, want %s", got, want)
	}
	if v[0].Name != "b" || v[1].Name != "a" || inner[0].Name != "y" || inner[1].Name != "x" {
		t.Errorf("Canonical changed the order of the members it was given: %#v", v)
	}
}

// Rules.Canonical is for the tools. C2 asks no host for it, and the same
// bytes decode without it (TestDecodeAcceptsOtherForms).
func TestDecodeCanonicalForm(t *testing.T) {
	canonical := signing.Rules{MaxBytes: 1 << 20, Canonical: true}
	canonicalOuter := signing.Rules{MaxBytes: 1 << 20, Canonical: true, Unicode: true}
	canonicalSnapshot := signing.Rules{MaxBytes: 1 << 20, Canonical: true, NullMembers: []string{"prev"}}
	runDecodeCases(t, []decodeCase{
		{name: "canonical form", rule: ruleCanonical, rules: canonical, in: `{"a":[1,2,{"b":true,"c":"x"}],"b":{},"c":""}`},
		{name: "empty object", rule: ruleCanonical, rules: canonical, in: `{}`},
		{name: "quote and backslash escaped", rule: ruleCanonical, rules: canonical, in: `{"a":"\"\\"}`},
		{name: "characters outside ASCII as they are", rule: ruleCanonical, rules: canonicalOuter, in: `{"gecos":"Crème brûlée"}`},
		{name: "null", rule: ruleCanonicalNull, rules: canonicalSnapshot, in: `{"prev":null}`},

		{name: "members out of order", rule: ruleCanonical, rules: canonical, in: `{"b":1,"a":2}`, wantErr: `member "a" is out of order`},
		{name: "members out of order one level down", rule: ruleCanonical, rules: canonical, in: `{"a":{"d":1,"c":2}}`, wantErr: `member "c" is out of order`},
		{name: "members out of order inside an array", rule: ruleCanonical, rules: canonical, in: `{"a":[{"d":1,"c":2}]}`, wantErr: `member "c" is out of order`},
		{name: "capital after small", rule: ruleCanonical, rules: canonical, in: `{"a":1,"A":2}`, wantErr: `member "A" is out of order`},
		{name: "longer name before the name it starts with", rule: ruleCanonical, rules: canonical, in: `{"ab":1,"a":2}`, wantErr: `member "a" is out of order`},
		// A name twice is a broken value rule first, and not a matter of
		// order.
		{name: "member twice", rule: ruleTwice, rules: canonical, in: `{"a":1,"a":2}`, wantErr: `member "a" appears twice`},

		{name: "space after a colon", rule: ruleCanonical, rules: canonical, in: `{"a": 1}`, wantErr: "whitespace"},
		{name: "space before a colon", rule: ruleCanonical, rules: canonical, in: `{"a" :1}`, wantErr: "whitespace"},
		{name: "space after a comma", rule: ruleCanonical, rules: canonical, in: `{"a":1, "b":2}`, wantErr: "whitespace"},
		{name: "space before a comma", rule: ruleCanonical, rules: canonical, in: `{"a":1 ,"b":2}`, wantErr: "whitespace"},
		{name: "space inside an empty object", rule: ruleCanonical, rules: canonical, in: `{ }`, wantErr: "whitespace"},
		{name: "space inside an empty array", rule: ruleCanonical, rules: canonical, in: `{"a":[ ]}`, wantErr: "whitespace"},
		{name: "space before a closing bracket", rule: ruleCanonical, rules: canonical, in: `{"a":[1 ]}`, wantErr: "whitespace"},
		{name: "space after a comma in an array", rule: ruleCanonical, rules: canonical, in: `{"a":[1, 2]}`, wantErr: "whitespace"},
		{name: "space before a comma in an array", rule: ruleCanonical, rules: canonical, in: `{"a":[1 ,2]}`, wantErr: "whitespace"},
		{name: "space before the closing brace", rule: ruleCanonical, rules: canonical, in: `{"a":1 }`, wantErr: "whitespace"},
		{name: "newline", rule: ruleCanonical, rules: canonical, in: "{\n\"a\":1}", wantErr: "whitespace"},
		{name: "tab", rule: ruleCanonical, rules: canonical, in: "{\"a\":\t1}", wantErr: "whitespace"},
		{name: "carriage return", rule: ruleCanonical, rules: canonical, in: "{\"a\":1,\r\"b\":2}", wantErr: "whitespace"},
		// Whatever the rules, nothing follows the object.
		{name: "newline at the end", rule: ruleOneObject, rules: canonical, in: "{\"a\":1}\n", wantErr: "1 bytes after the object"},

		{name: "escaped slash", rule: ruleCanonical, rules: canonical, in: `{"a":"\/"}`, wantErr: "escape other than"},
		{name: "letter as an escape", rule: ruleCanonical, rules: canonical, in: `{"a":"\u0041"}`, wantErr: "escape other than"},
		{name: "quote as a \\u escape", rule: ruleCanonical, rules: canonical, in: `{"a":"\u0022"}`, wantErr: "escape other than"},
		{name: "name as an escape", rule: ruleCanonical, rules: canonical, in: `{"\u0061":1}`, wantErr: "escape other than"},
		{name: "character outside ASCII as an escape", rule: ruleCanonical, rules: canonicalOuter, in: `{"a":"\u00e9"}`, wantErr: "escape other than"},
		{name: "surrogate pair", rule: ruleCanonical, rules: canonicalOuter, in: `{"a":"\ud83d\ude00"}`, wantErr: "escape other than"},
	})
}

// Whatever Decode accepts with Rules.Canonical set is, byte for byte, what
// Canonical writes for the value. The fuzz test checks the same thing on
// inputs nobody thought of.
func TestCanonicalFormMeansTheSameBytes(t *testing.T) {
	loose := signing.Rules{MaxBytes: 1 << 20, Unicode: true, NullMembers: []string{"prev"}}
	tight := loose
	tight.Canonical = true
	for _, in := range []string{
		`{}`,
		`{"a":[1,2,{"b":true,"c":"x"}],"b":{},"c":"","prev":null}`,
		`{ "b" : "\u00e9\/" , "a" : [ ] }`,
		`{"gecos":"Crème \"C\" brûlée \\ 😀"}`,
	} {
		v, err := signing.Decode([]byte(in), loose)
		if err != nil {
			t.Fatalf("Decode(%s): %v", in, err)
		}
		written, err := signing.Canonical(v)
		if err != nil {
			t.Fatalf("Canonical of %s: %v", in, err)
		}
		_, err = signing.Decode([]byte(in), tight)
		if isCanonical, same := err == nil, string(written) == in; isCanonical != same {
			t.Errorf("%s: Decode with Rules.Canonical says canonical=%v (%v), and Canonical writes %s", in, isCanonical, err, written)
		}
		again, err := signing.Decode(written, tight)
		if err != nil {
			t.Fatalf("Decode of the canonical bytes %s: %v", written, err)
		}
		if rewritten, err := signing.Canonical(again); err != nil || !bytes.Equal(rewritten, written) {
			t.Errorf("Canonical of the canonical bytes %s = %s, %v", written, rewritten, err)
		}
	}
}

// The worked example under "Canonical bytes" in C2.
func TestTicketWorkedExample(t *testing.T) {
	const rule = `Canonical bytes: "Worked example, the ticket shown under "Approval ticket". Its payload is these 370 bytes ... Their SHA-256 is fc38b8cfc7ec47761728f83128ffbe0be8f03531b390237547f35744ccc0e1f1."`
	const payload = `{"account":"sarah-admin","admins_head":"sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8","approval_id":"apr-01jf3k9t7q2m8x4v6b0n5c1d2e","domain":"bunkhouse-approval-v1","epoch":1,"expires_at":1797514200,"issued_at":1797499800,"min_policy_serial":18,"org_id":"org-7f3k2m9xq4","reason":"debug OOM on inf-1","target":{"tag":"inference"},"uid":25042}`

	// The ticket as someone would build it, in the order of the example
	// under "Approval ticket" and not in canonical order.
	ticket := signing.Object{
		member("domain", signing.String("bunkhouse-approval-v1")),
		member("org_id", signing.String("org-7f3k2m9xq4")),
		member("epoch", signing.Int(1)),
		member("admins_head", signing.String("sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8")),
		member("approval_id", signing.String("apr-01jf3k9t7q2m8x4v6b0n5c1d2e")),
		member("account", signing.String("sarah-admin")),
		member("uid", signing.Int(25042)),
		member("target", signing.Object{member("tag", signing.String("inference"))}),
		member("reason", signing.String("debug OOM on inf-1")),
		member("min_policy_serial", signing.Int(18)),
		member("issued_at", signing.Int(1797499800)),
		member("expires_at", signing.Int(1797514200)),
	}
	got, err := signing.Canonical(ticket)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if len(got) != 370 || string(got) != payload {
		t.Fatalf("Canonical wrote %d bytes:\n%s\nwant these 370:\n%s\nrule: %s", len(got), got, payload, rule)
	}
	sum := sha256.Sum256(got)
	if got, want := hex.EncodeToString(sum[:]), "fc38b8cfc7ec47761728f83128ffbe0be8f03531b390237547f35744ccc0e1f1"; got != want {
		t.Errorf("SHA-256 = %s, want %s\nrule: %s", got, want, rule)
	}

	// The bytes of the example are a payload a host accepts, they are in
	// canonical form, and they hold the ticket.
	decoded, err := signing.Decode([]byte(payload), signing.Rules{MaxBytes: 4 << 10, Canonical: true})
	if err != nil {
		t.Fatalf("Decode of the example: %v", err)
	}
	for _, m := range ticket {
		if v, ok := decoded.Get(m.Name); !ok || !reflect.DeepEqual(v, m.Value) {
			t.Errorf("member %q of the decoded example = %#v, want %#v", m.Name, v, m.Value)
		}
	}
	if len(decoded) != len(ticket) {
		t.Errorf("the decoded example has %d members, want %d", len(decoded), len(ticket))
	}
}

func TestRFC8785ReferenceDataIsIntact(t *testing.T) {
	sum := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	for _, d := range referenceData {
		if got := sum(d.input); got != d.inputSHA256 {
			t.Errorf("%s: the input here has SHA-256 %s, and the file has %s", d.name, got, d.inputSHA256)
		}
		if got := sum(d.output); got != d.outputSHA256 {
			t.Errorf("%s: the output here has SHA-256 %s, and the file has %s", d.name, got, d.outputSHA256)
		}
	}
}

// What C2 makes of each file of the reference test data. RFC 8785 covers all
// of JSON and C2 allows a small part of it, so most of the files are payloads
// that must be rejected, each for a reason this test names. Where the value
// in a file can still be built from the kinds C2 has, Canonical must write
// the file's output.
func TestRFC8785ReferenceData(t *testing.T) {
	widest := signing.Rules{MaxBytes: 1 << 20, Unicode: true, NullMembers: []string{"prev"}}
	tests := []struct {
		file string

		// accepted: once the newline at its end is taken off, the input
		// decodes under the outer rules and its canonical bytes are the
		// output. rejected: why not, even under the widest rules there are.
		accepted bool
		rejected string

		// value is the value in the file, where the kinds of C2 can hold
		// it. Canonical must write the file's output for it, or fail with
		// valueErr.
		value    signing.Value
		valueErr string
	}{
		{
			// A payload is an object, and this is an array with a null in
			// it. The tree is one Canonical can write.
			file:     "arrays.json",
			rejected: "does not start with {",
			value: signing.Array{signing.Int(56), signing.Object{
				member("d", signing.Bool(true)), member("10", signing.Null{}), member("1", signing.Array{}),
			}},
		},
		{
			// Member names outside ASCII. No table of C2 has one, and with
			// ASCII names the order of bytes is the order of RFC 8785.
			file:     "french.json",
			rejected: "U+00E9, which is not printable ASCII",
			value: signing.Object{
				member("peach", signing.String("This sorting order")),
				member("péché", signing.String("is wrong according to French")),
				member("pêche", signing.String("but canonicalization MUST")),
				member("sin", signing.String("ignore locale")),
			},
			valueErr: "U+00E9, which is not printable ASCII",
		},
		{
			// A member named with a newline, whose value is the float 56.0.
			// The name comes first in the file.
			file:     "structures.json",
			rejected: "the control character U+000A",
		},
		{
			// The one file whose value C2 allows, in the outer payload.
			file:     "unicode.json",
			accepted: true,
			value:    signing.Object{member("Unnormalized Unicode", signing.String("A\u030a"))},
		},
		{
			// Floats, nulls and control characters. The first float is met
			// first.
			file:     "values.json",
			rejected: "number with a fraction",
		},
		{
			// Member names outside ASCII and with control characters.
			file:     "weird.json",
			rejected: "U+20AC, which is not printable ASCII",
		},
	}
	if len(tests) != len(referenceData) {
		t.Fatalf("%d files of reference data and %d expectations", len(referenceData), len(tests))
	}
	for i, tt := range tests {
		d := referenceData[i]
		t.Run(tt.file, func(t *testing.T) {
			if d.name != tt.file {
				t.Fatalf("the data is for %s", d.name)
			}

			// As the file is. Five of the six end in a newline, and a
			// payload has nothing after it.
			_, err := signing.Decode([]byte(d.input), widest)
			if err == nil {
				t.Fatalf("Decode accepted the file as it is")
			}
			if strings.HasSuffix(d.input, "\n") && tt.accepted && !strings.Contains(err.Error(), "1 bytes after the object") {
				t.Errorf("Decode of the file as it is failed with %q, want the newline at its end to be the reason", err)
			}

			input := strings.TrimSuffix(d.input, "\n")
			got, err := signing.Decode([]byte(input), widest)
			switch {
			case tt.accepted && err != nil:
				t.Fatalf("Decode failed: %v", err)
			case tt.accepted:
				written, err := signing.Canonical(got)
				if err != nil {
					t.Fatalf("Canonical failed: %v", err)
				}
				if string(written) != d.output {
					t.Errorf("Canonical = %s\nwant        %s", written, d.output)
				}
			case err == nil:
				t.Fatalf("Decode = %#v, want an error with %q", got, tt.rejected)
			case !strings.Contains(err.Error(), tt.rejected):
				t.Errorf("Decode failed with %q, want an error with %q", err, tt.rejected)
			}

			if tt.value == nil {
				return
			}
			written, err := signing.Canonical(tt.value)
			switch {
			case tt.valueErr == "" && err != nil:
				t.Errorf("Canonical of the value failed: %v", err)
			case tt.valueErr == "" && string(written) != d.output:
				t.Errorf("Canonical of the value = %s\nwant                  %s", written, d.output)
			case tt.valueErr != "" && (err == nil || !strings.Contains(err.Error(), tt.valueErr)):
				t.Errorf("Canonical of the value = %s, %v, want an error with %q", written, err, tt.valueErr)
			}
		})
	}
}

// The examples in the text of RFC 8785 itself.
func TestRFC8785Text(t *testing.T) {
	widest := signing.Rules{MaxBytes: 1 << 20, Unicode: true, NullMembers: []string{"prev"}}

	// Section 3.2.3, "test data [that] can be used for verifying the
	// correctness of the sorting scheme". Every name but one is outside
	// printable ASCII, so C2 rejects it, and Canonical never has to sort by
	// UTF-16 code unit.
	const sorting = `{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`
	if got, err := signing.Decode([]byte(sorting), widest); err == nil || !strings.Contains(err.Error(), "U+20AC, which is not printable ASCII") {
		t.Errorf("section 3.2.3: Decode = %#v, %v, want the first member name to be refused", got, err)
	}
	// The order that section asks for, for the names C2 can have: "the
	// shorter string lexicographically precedes the longer string".
	plain := signing.Object{member("ab", signing.Int(4)), member("aa", signing.Int(3)), member("a", signing.Int(2)), member("", signing.Int(1))}
	if got, err := signing.Canonical(plain); err != nil || string(got) != `{"":1,"a":2,"aa":3,"ab":4}` {
		t.Errorf("section 3.2.3: Canonical = %s, %v", got, err)
	}

	// Appendix B, "Number Serialization Samples": the JSON form of each
	// number in the table. C2 has integers from 0 to 2^53 - 1 and nothing
	// else, so zero is the one sample that is a value. The rows for NaN and
	// Infinity have no JSON form.
	samples := []struct{ number, rejected string }{
		{"0", ""},
		{"5e-324", "number with an exponent"},
		{"-5e-324", "integer with a sign"},
		{"1.7976931348623157e+308", "number with a fraction"},
		{"-1.7976931348623157e+308", "integer with a sign"},
		{"9007199254740992", "integer is outside 0 to 2^53 - 1"},
		{"-9007199254740992", "integer with a sign"},
		{"295147905179352830000", "integer is outside 0 to 2^53 - 1"},
		{"9.999999999999997e+22", "number with a fraction"},
		{"1e+23", "number with an exponent"},
		{"1.0000000000000001e+23", "number with a fraction"},
		{"999999999999999700000", "integer is outside 0 to 2^53 - 1"},
		{"999999999999999900000", "integer is outside 0 to 2^53 - 1"},
		{"1e+21", "number with an exponent"},
		{"9.999999999999997e-7", "number with a fraction"},
		{"0.000001", "number with a fraction"},
		{"333333333.3333332", "number with a fraction"},
		{"333333333.33333325", "number with a fraction"},
		{"333333333.3333333", "number with a fraction"},
		{"333333333.3333334", "number with a fraction"},
		{"333333333.33333343", "number with a fraction"},
		{"-0.0000033333333333333333", "integer with a sign"},
		{"1424953923781206.2", "number with a fraction"},
	}
	for _, s := range samples {
		payload := `{"n":` + s.number + `}`
		got, err := signing.Decode([]byte(payload), widest)
		switch {
		case s.rejected == "" && err != nil:
			t.Errorf("Appendix B: Decode(%s) failed: %v", payload, err)
		case s.rejected == "":
			if written, err := signing.Canonical(got); err != nil || string(written) != payload {
				t.Errorf("Appendix B: Canonical of %s = %s, %v", payload, written, err)
			}
		case err == nil || !strings.Contains(err.Error(), s.rejected):
			t.Errorf("Appendix B: Decode(%s) = %#v, %v, want an error with %q", payload, got, err, s.rejected)
		}
	}
}
