package yamlprofile_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/yamlprofile"
)

// value parses "v: " followed by text and returns the value of v.
func value(t *testing.T, text string) *yamlprofile.Node {
	t.Helper()
	return mustParse(t, "v: "+text+"\n").Entries[0].Value
}

// A conversion case is the text of a value as written in a file, and the
// error the conversion returns for it, or nil.
type conversion struct {
	text string
	err  error
}

var (
	sequence = &yamlprofile.Node{Kind: yamlprofile.Sequence, Line: 3, Column: 4}
	mapping  = &yamlprofile.Node{Kind: yamlprofile.Mapping, Line: 3, Column: 4}
)

// notScalar checks that convert refuses a mapping and a sequence with
// ErrNotScalar, at their place.
func notScalar(t *testing.T, convert func(*yamlprofile.Node) error) {
	t.Helper()
	for _, n := range []*yamlprofile.Node{sequence, mapping} {
		err := convert(n)
		checkError(t, err)
		var e *yamlprofile.Error
		if !errors.Is(err, yamlprofile.ErrNotScalar) || !errors.As(err, &e) || e.Line != 3 || e.Column != 4 {
			t.Errorf("a node of kind %d: %v", n.Kind, err)
		}
	}
}

func TestInteger(t *testing.T) {
	want := map[string]int64{"0": 0, "1": 1, "10042": 10042, "9007199254740991": yamlprofile.MaxInteger}
	for _, c := range []conversion{
		{"0", nil}, {"1", nil}, {"10042", nil}, {"9007199254740991", nil},
		{"9007199254740992", yamlprofile.ErrInteger},
		{"99999999999999999", yamlprofile.ErrInteger},
		{"118234567890123456789", yamlprofile.ErrInteger},
		{`"1"`, yamlprofile.ErrInteger},
		{"'1'", yamlprofile.ErrInteger},
		{"true", yamlprofile.ErrInteger},
		{"30m", yamlprofile.ErrInteger},
		{"x1", yamlprofile.ErrInteger},
	} {
		n := value(t, c.text)
		v, err := yamlprofile.Integer(n)
		check(t, c, err)
		if c.err == nil && v != want[c.text] {
			t.Errorf("%s: %d", c.text, v)
		}
	}
	// A leading zero cannot reach Integer through Parse.
	_, err := yamlprofile.Integer(&yamlprofile.Node{Kind: yamlprofile.Scalar, Style: yamlprofile.Unquoted, Text: "01", Line: 1, Column: 1})
	check(t, conversion{"01", yamlprofile.ErrInteger}, err)
	notScalar(t, func(n *yamlprofile.Node) error { _, err := yamlprofile.Integer(n); return err })
}

func TestBoolean(t *testing.T) {
	for _, c := range []conversion{
		{"true", nil}, {"false", nil},
		{`"true"`, yamlprofile.ErrBoolean},
		{"'false'", yamlprofile.ErrBoolean},
		{"1", yamlprofile.ErrBoolean},
		{"truely", yamlprofile.ErrBoolean},
	} {
		v, err := yamlprofile.Boolean(value(t, c.text))
		check(t, c, err)
		if c.err == nil && v != (c.text == "true") {
			t.Errorf("%s: %v", c.text, v)
		}
	}
	// What Parse refuses, refused again for a tree built by hand.
	for _, text := range []string{"True", "yes", "on"} {
		_, err := yamlprofile.Boolean(&yamlprofile.Node{Kind: yamlprofile.Scalar, Style: yamlprofile.Unquoted, Text: text, Line: 1, Column: 1})
		check(t, conversion{text, yamlprofile.ErrBoolean}, err)
	}
	notScalar(t, func(n *yamlprofile.Node) error { _, err := yamlprofile.Boolean(n); return err })
}

func TestTimestamp(t *testing.T) {
	want := time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC)
	for _, c := range []conversion{
		{"2026-12-17T09:30:00Z", nil},
		{`"2026-12-17T09:30:00Z"`, nil},
		{"'2026-12-17T09:30:00Z'", nil},
		{"2026-02-30T00:00:00Z", yamlprofile.ErrTimestamp},
		{"2026-12-17T24:00:00Z", yamlprofile.ErrTimestamp},
		{"2026-12-17T23:59:60Z", yamlprofile.ErrTimestamp},
		{`"2026-12-17T09:30:00.5Z"`, yamlprofile.ErrTimestamp},
		{`"2026-12-17T09:30:00+00:00"`, yamlprofile.ErrTimestamp},
		{`"2026-12-17t09:30:00z"`, yamlprofile.ErrTimestamp},
		{`"2026-12-17 09:30:00Z"`, yamlprofile.ErrTimestamp},
		{`"2026-12-17T09:30Z"`, yamlprofile.ErrTimestamp},
		{`"20261-12-17T09:30:0Z"`, yamlprofile.ErrTimestamp},
		{`"2026-12-17T09:30:00Z "`, yamlprofile.ErrTimestamp},
	} {
		v, err := yamlprofile.Timestamp(value(t, c.text))
		check(t, c, err)
		if c.err == nil && (!v.Equal(want) || v.Location() != time.UTC) {
			t.Errorf("%s: %v", c.text, v)
		}
	}
	notScalar(t, func(n *yamlprofile.Node) error { _, err := yamlprofile.Timestamp(n); return err })
}

func TestDuration(t *testing.T) {
	want := map[string]int64{"30m": 1800, "24h": 86400, "7d": 604800, `"1m"`: 60, "'999999d'": 999999 * 86400}
	for _, c := range []conversion{
		{"30m", nil}, {"24h", nil}, {"7d", nil}, {`"1m"`, nil}, {"'999999d'", nil},
		{`"0m"`, yamlprofile.ErrDuration},
		{`"05m"`, yamlprofile.ErrDuration},
		{`"1000000d"`, yamlprofile.ErrDuration},
		{`"30s"`, yamlprofile.ErrDuration},
		{`"30"`, yamlprofile.ErrDuration},
		{`"m"`, yamlprofile.ErrDuration},
		{`"1h30m"`, yamlprofile.ErrDuration},
		{`"30M"`, yamlprofile.ErrDuration},
		{`" 30m"`, yamlprofile.ErrDuration},
		{`"1.5h"`, yamlprofile.ErrDuration},
		{`""`, yamlprofile.ErrDuration},
	} {
		v, err := yamlprofile.Duration(value(t, c.text))
		check(t, c, err)
		if c.err == nil && v != want[c.text] {
			t.Errorf("%s: %d", c.text, v)
		}
	}
	notScalar(t, func(n *yamlprofile.Node) error { _, err := yamlprofile.Duration(n); return err })
}

func TestSize(t *testing.T) {
	want := map[string]int64{"256M": 256 << 20, "64G": 64 << 30, "1K": 1024, `"2T"`: 2 << 40, "'999999T'": 999999 << 40}
	for _, c := range []conversion{
		{"256M", nil}, {"64G", nil}, {"1K", nil}, {`"2T"`, nil}, {"'999999T'", nil},
		{`"0G"`, yamlprofile.ErrSize},
		{`"064G"`, yamlprofile.ErrSize},
		{`"1000000T"`, yamlprofile.ErrSize},
		{`"64g"`, yamlprofile.ErrSize},
		{`"64GB"`, yamlprofile.ErrSize},
		{`"64"`, yamlprofile.ErrSize},
		{"64", yamlprofile.ErrSize},
		{`"G"`, yamlprofile.ErrSize},
		{`"1.5G"`, yamlprofile.ErrSize},
		{`"64P"`, yamlprofile.ErrSize},
		{`" 64G"`, yamlprofile.ErrSize},
		{`""`, yamlprofile.ErrSize},
		{"30m", yamlprofile.ErrSize},
	} {
		v, err := yamlprofile.Size(value(t, c.text))
		check(t, c, err)
		if c.err == nil && v != want[c.text] {
			t.Errorf("%s: %d", c.text, v)
		}
	}
	notScalar(t, func(n *yamlprofile.Node) error { _, err := yamlprofile.Size(n); return err })
}

func TestDecimal(t *testing.T) {
	want := map[string]int64{"16": 1600, "0": 0, `"0.5"`: 50, `"0.05"`: 5, "'1.25'": 125, `"16"`: 1600, "999999": 99999900}
	for _, c := range []conversion{
		{"16", nil}, {"0", nil}, {`"0.5"`, nil}, {`"0.05"`, nil}, {"'1.25'", nil}, {`"16"`, nil}, {"999999", nil},
		{"1000000", yamlprofile.ErrDecimal},
		{`"016"`, yamlprofile.ErrDecimal},
		{`"0.125"`, yamlprofile.ErrDecimal},
		{`".5"`, yamlprofile.ErrDecimal},
		{`"5."`, yamlprofile.ErrDecimal},
		{`"-1"`, yamlprofile.ErrDecimal},
		{`"1e3"`, yamlprofile.ErrDecimal},
		{`"1,5"`, yamlprofile.ErrDecimal},
		{`""`, yamlprofile.ErrDecimal},
		{"x", yamlprofile.ErrDecimal},
	} {
		v, err := yamlprofile.Decimal(value(t, c.text))
		check(t, c, err)
		if c.err == nil && v != want[c.text] {
			t.Errorf("%s: %d", c.text, v)
		}
	}
	notScalar(t, func(n *yamlprofile.Node) error { _, err := yamlprofile.Decimal(n); return err })
}

func TestString(t *testing.T) {
	want := map[string]string{
		"/usr/bin/zsh": "/usr/bin/zsh", "user:sarah": "user:sarah", "_x": "_x", "HF_TOKEN": "HF_TOKEN",
		"a.b@c-d:e/f": "a.b@c-d:e/f", "nulls": "nulls", "Yes_": "Yes_",
		`"118234567890123456789"`: "118234567890123456789", `".aws/credentials"`: ".aws/credentials",
		`"null"`: "null", `'NO'`: "NO", `""`: "", `"a \"b\" \\ c"`: `a "b" \ c`, `'~ # x'`: "~ # x",
	}
	var cases []conversion
	for text := range want {
		cases = append(cases, conversion{text, nil})
	}
	cases = append(cases,
		conversion{"118234567890123456789", yamlprofile.ErrString},
		conversion{"10042", yamlprofile.ErrString},
		conversion{"true", yamlprofile.ErrString},
		conversion{"false", yamlprofile.ErrString},
		conversion{"30m", yamlprofile.ErrString},
		conversion{"64G", yamlprofile.ErrString},
		conversion{"2026-12-17T09:30:00Z", yamlprofile.ErrString},
		conversion{`"Zoë"`, yamlprofile.ErrString},
		conversion{`"日本"`, yamlprofile.ErrString},
	)
	for _, c := range cases {
		v, err := yamlprofile.String(value(t, c.text))
		check(t, c, err)
		if c.err == nil && v != want[c.text] {
			t.Errorf("%s: %q", c.text, v)
		}
	}
	// The words of the String row "in any letter case", and texts outside
	// its pattern, refused again for a tree built by hand.
	for _, text := range []string{"null", "NULL", "True", "fAlSe", "yes", "No", "ON", "Off", "y", "N", ".aws", "-x", "a b", "1x", ""} {
		_, err := yamlprofile.String(&yamlprofile.Node{Kind: yamlprofile.Scalar, Style: yamlprofile.Unquoted, Text: text, Line: 1, Column: 1})
		check(t, conversion{text, yamlprofile.ErrString}, err)
	}
	notScalar(t, func(n *yamlprofile.Node) error { _, err := yamlprofile.String(n); return err })
}

// TestText is the conversion for display names: what String accepts, and
// quoted text outside ASCII.
func TestText(t *testing.T) {
	for text, want := range map[string]string{`"Zoë Ångström"`: "Zoë Ångström", `'日本'`: "日本", "Sarah": "Sarah"} {
		v, err := yamlprofile.Text(value(t, text))
		if err != nil || v != want {
			t.Errorf("%s: %q, %v", text, v, err)
		}
	}
	for _, text := range []string{"10042", "true"} {
		_, err := yamlprofile.Text(value(t, text))
		check(t, conversion{text, yamlprofile.ErrString}, err)
	}
	notScalar(t, func(n *yamlprofile.Node) error { _, err := yamlprofile.Text(n); return err })
}

// check checks the error of one conversion case.
func check(t *testing.T, c conversion, err error) {
	t.Helper()
	switch {
	case c.err == nil && err != nil:
		t.Errorf("%s: %v", c.text, err)
	case c.err != nil && err == nil:
		t.Errorf("%s: accepted, and the error should be %v", c.text, c.err)
	case c.err != nil:
		checkError(t, err)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: the error is %v, not %v", c.text, err, c.err)
		}
	}
}

// TestErrorText checks the form of a message: the place first, and text from
// the file in quotes, cut short and in printable ASCII.
func TestErrorText(t *testing.T) {
	long := strings.Repeat("é", 30)
	for _, c := range []struct{ src, want string }{
		{"a: b\na: c\n", `line 2, column 1: the key "a" is already in this mapping, on line 1`},
		{"a: \"x\"\nb: 1.5\n", `line 2, column 4: found "1.5", which YAML reads as a floating-point number`},
		{"a: '" + long + "'\nb: c\nb: d\n", `line 3, column 1: the key "b"`},
		{"a: é\n", `line 1, column 4: found "\u00e9" where a value should start`},
	} {
		_, err := yamlprofile.Parse([]byte(c.src))
		if err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%q: %v\nwant the message to start %s", c.src, err, c.want)
		}
	}
	// A quotation is at most 40 bytes of the file, cut at a character.
	n := &yamlprofile.Node{Kind: yamlprofile.Scalar, Style: yamlprofile.DoubleQuoted, Text: "x" + long, Line: 1, Column: 1}
	_, err := yamlprofile.Integer(n)
	checkError(t, err)
	if want := `"x` + strings.Repeat(`\u00e9`, 19) + `"...`; !strings.Contains(err.Error(), want) {
		t.Errorf("the message is %q, and should quote %s", err, want)
	}
}

// TestContractValueExamples carries out the examples of C1, "YAML profile",
// that are about one value.
func TestContractValueExamples(t *testing.T) {
	// "shell: /usr/bin/zsh is fine."
	root := mustParse(t, "shell: /usr/bin/zsh\n")
	if s, err := yamlprofile.String(root.Entries[0].Value); err != nil || s != "/usr/bin/zsh" {
		t.Errorf("shell: %q, %v", s, err)
	}

	// "home_link: .aws/credentials is an error because it starts with a dot;
	// write home_link: ".aws/credentials"."
	if _, err := yamlprofile.Parse([]byte("home_link: .aws/credentials\n")); !errors.Is(err, yamlprofile.ErrUnquoted) {
		t.Errorf("home_link unquoted: %v", err)
	}
	root = mustParse(t, "home_link: \".aws/credentials\"\n")
	if s, err := yamlprofile.String(root.Entries[0].Value); err != nil || s != ".aws/credentials" {
		t.Errorf("home_link quoted: %q, %v", s, err)
	}

	// "idp_id: 118234567890123456789 is an error because the field is a
	// string; write it quoted."
	root = mustParse(t, "idp_id: 118234567890123456789\n")
	if _, err := yamlprofile.String(root.Entries[0].Value); !errors.Is(err, yamlprofile.ErrString) {
		t.Errorf("idp_id unquoted: %v", err)
	}
	root = mustParse(t, "idp_id: \"118234567890123456789\"\n")
	if s, err := yamlprofile.String(root.Entries[0].Value); err != nil || s != "118234567890123456789" {
		t.Errorf("idp_id quoted: %q, %v", s, err)
	}

	// "an organisation with no hosts yet writes hosts: {}", and "A key with
	// nothing after it is a null, and an error."
	root = mustParse(t, "hosts: {}\n")
	if v := root.Entries[0].Value; v.Kind != yamlprofile.Mapping || !v.Flow || len(v.Entries) != 0 {
		t.Errorf("hosts: {} is %+v", v)
	}
	if _, err := yamlprofile.Parse([]byte("hosts:\n")); !errors.Is(err, yamlprofile.ErrNull) {
		t.Errorf("hosts with nothing: %v", err)
	}
}
