package yamlprofile_test

import (
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/yamlprofile"
)

// deep is a file whose last line starts a collection at MaxDepth: the file's
// own mapping is at depth 1, and the value of g at depth 8.
const deep = "a:\n  b:\n    c:\n      d:\n        e:\n          f:\n            g:\n"

// accepted is the corpus of files that Parse must accept. Each is also read
// by the referee, which must agree on every node.
var accepted = map[string]string{
	"one key":           "schema: 1\n",
	"shell example":     "shell: /usr/bin/zsh\n",
	"empty collections": lines("hosts: {}", "members: []"),
	"comments and blank lines": lines(
		"# a comment before the first key",
		"",
		"schema: 1   # after a value",
		"   # a comment indented anyhow",
		"people:     # after a key",
		"",
		"  sarah:",
		"        # deeper than anything",
		"    uid: 10042",
		"# in column 1 inside a block",
		"    shell: /bin/sh",
		"list:",
		"  - a   # after an item",
		"  -     # after a dash",
		"    b: c",
	),
	"trailing spaces": "a: b   \nc:   \n  d: e \n",
	"keys that look like other things": lines(
		"people:",
		"  no: {}",
		"  yes: {}",
		"  y: {}",
		"  true: {}",
		"  null: {}",
		"  off: {}",
		"  _x: {}",
		"  a-b_c9: {}",
	),
	"sequence in the column of its key": lines(
		"a:",
		"- b",
		"- c",
		"d:",
		"  e:",
		"  - f",
		"  g: h",
	),
	"sequence of mappings": lines(
		"a:",
		"  - name: x",
		"    value: 1",
		"  -   name: w",
		"      value: 2",
		"  -",
		"    name: z",
	),
	"nested sequences": lines(
		"a:",
		"  - - b",
		"    - c",
		"  -",
		"    - d",
		"  - [e, f]",
	),
	"flow sequences": lines(
		"a: [b]",
		"c: [b,c]",
		"d: [ b , c ]",
		`e: ["x", 'y', z]`,
		"f: [user:sarah, group:ml-platform]",
		"g: [1, true, 30m, 2026-12-17T09:30:00Z]",
	),
	"quoted scalars": lines(
		`a: "b c"`,
		`b: 'b c'`,
		`c: ""`,
		`d: ''`,
		`e: "a\"b\\c"`,
		`f: 'a\b"c'`,
		`g: "# not a comment"`,
		`h: 'a: b'`,
		`i: "[x]"`,
		`j: "{}"`,
		`k: "  spaces  "`,
		`l: "null"`,
		`m: 'yes'`,
		`n: "007"`,
		`o: ".aws/credentials"`,
	),
	"text outside ASCII": lines(
		`name: "Zoë Ångström"   # ç`,
		`names: ["é", b, "日本", c]`,
		`other: 'ü'`,
	),
	"unquoted forms": lines(
		"i0: 0",
		"i1: 10042",
		"imax: 9007199254740991",
		"ibig: 118234567890123456789",
		"bt: true",
		"bf: false",
		"ts: 2026-12-17T09:30:00Z",
		"tsbad: 2026-02-30T00:00:00Z",
		"d1: 30m",
		"d2: 999999d",
		"z1: 256M",
		"z2: 999999T",
		"s1: user:sarah",
		"s2: /usr/bin/zsh",
		"s3: _x.y@z-w:v",
		"s4: Null_not",
		"s5: HF_TOKEN",
		"s6: http://x/y",
		"s7: a:b:c",
		"s8: yesno",
	),
	"spaces after colon and dash": lines(
		"a:      b",
		"c:",
		"  -      d",
	),
	"deepest mapping":  deep + "              h: i\n",
	"deepest sequence": deep + "              - i\n",
	"deepest flow":     "a:\n  b:\n    c:\n      d:\n        e:\n          f:\n            g: [h]\n",

	"sequence ends at a shallower key": lines(
		"a:",
		"  b:",
		"    - c",
		"d: e",
	),
}

// A refusal is a file that Parse must refuse: the Err value, and the line and
// column the error must name. Each holds one construct outside the profile.
type refusal struct {
	src          string
	kind         error
	line, column int
}

var refused = map[string]refusal{
	// The file rules.
	"empty file":                 {"", yamlprofile.ErrEmpty, 1, 1},
	"only comments":              {"# x\n\n", yamlprofile.ErrEmpty, 1, 1},
	"byte order mark":            {"\ufeffa: b\n", yamlprofile.ErrByteOrderMark, 1, 1},
	"not UTF-8":                  {"a: \"\xff\"\n", yamlprofile.ErrNotUTF8, 1, 5},
	"overlong UTF-8":             {"a: \"\xc0\xaf\"\n", yamlprofile.ErrNotUTF8, 1, 5},
	"carriage return":            {"a: b\r\n", yamlprofile.ErrCarriageReturn, 1, 5},
	"no final newline":           {"a: b", yamlprofile.ErrNoFinalNewline, 1, 5},
	"tab indentation":            {"a:\n\tb: c\n", yamlprofile.ErrTab, 2, 1},
	"tab after a colon":          {"a:\tb\n", yamlprofile.ErrTab, 1, 3},
	"tab in a comment":           {"a: b # x\ty\n", yamlprofile.ErrTab, 1, 9},
	"control character":          {"a: \"\x01\"\n", yamlprofile.ErrCharacter, 1, 5},
	"delete character":           {"a: \"\x7f\"\n", yamlprofile.ErrCharacter, 1, 5},
	"C1 control character":       {"a: \"\u0085\"\n", yamlprofile.ErrCharacter, 1, 5},
	"line separator in comment":  {"a: b # \u2028\n", yamlprofile.ErrCharacter, 1, 8},
	"paragraph separator":        {"a: \"\u2029\"\n", yamlprofile.ErrCharacter, 1, 5},
	"direction override":         {"a: \"\u202e\"\n", yamlprofile.ErrCharacter, 1, 5},
	"direction isolate":          {"a: \"\u2066\"\n", yamlprofile.ErrCharacter, 1, 5},
	"byte order mark later":      {"a: \"\ufeff\"\n", yamlprofile.ErrCharacter, 1, 5},
	"noncharacter":               {"a: \"\uffff\"\n", yamlprofile.ErrCharacter, 1, 5},
	"control character on line2": {"a: b\nc: \"é\x02\"\n", yamlprofile.ErrCharacter, 2, 6},

	// The stream.
	"document start":       {"---\na: b\n", yamlprofile.ErrDocumentMarker, 1, 1},
	"document start later": {"# c\n--- # x\na: b\n", yamlprofile.ErrDocumentMarker, 2, 1},
	"second document":      {"a: b\n---\nc: d\n", yamlprofile.ErrSecondDocument, 2, 1},
	"document end":         {"a: b\n...\n", yamlprofile.ErrDocumentMarker, 2, 1},
	"directive":            {"%YAML 1.2\n---\na: b\n", yamlprofile.ErrDirective, 1, 1},

	// What C1 lists as not allowed.
	"anchor":                  {"a: &x b\n", yamlprofile.ErrAnchor, 1, 4},
	"anchor on a key":         {"&x a: b\n", yamlprofile.ErrAnchor, 1, 1},
	"anchor on a block":       {"a: &x\n  b: c\n", yamlprofile.ErrAnchor, 1, 4},
	"anchor on an item":       {"a:\n  - &x b\n", yamlprofile.ErrAnchor, 2, 5},
	"alias":                   {"a: *x\n", yamlprofile.ErrAlias, 1, 4},
	"alias as a key":          {"a: b\n*x : c\n", yamlprofile.ErrAlias, 2, 1},
	"alias in a flow":         {"a: [b, *x]\n", yamlprofile.ErrAlias, 1, 8},
	"tag":                     {"a: !!str b\n", yamlprofile.ErrTag, 1, 4},
	"local tag":               {"a: !x b\n", yamlprofile.ErrTag, 1, 4},
	"tag on a key":            {"!!str a: b\n", yamlprofile.ErrTag, 1, 1},
	"merge key":               {"<<: {}\n", yamlprofile.ErrMergeKey, 1, 1},
	"merge key nested":        {"a:\n  <<: *b\n", yamlprofile.ErrMergeKey, 2, 3},
	"merge key in an item":    {"a:\n  - <<: x\n", yamlprofile.ErrMergeKey, 2, 5},
	"flow mapping":            {"a: {b: c}\n", yamlprofile.ErrFlowMapping, 1, 4},
	"flow mapping with space": {"a: { }\n", yamlprofile.ErrFlowMapping, 1, 4},
	"flow mapping as a key":   {"{b: c}: d\n", yamlprofile.ErrFlowMapping, 1, 1},
	"flow mapping in a flow":  {"a: [{b: c}]\n", yamlprofile.ErrFlowMapping, 1, 5},
	"pair in a flow":          {"a: [b: c]\n", yamlprofile.ErrFlowMapping, 1, 6},
	"quoted pair in a flow":   {"a: [\"b\": c]\n", yamlprofile.ErrFlowMapping, 1, 8},
	"literal block scalar":    {"a: |\n  x\n", yamlprofile.ErrBlockScalar, 1, 4},
	"folded block scalar":     {"a: >-\n  x\n", yamlprofile.ErrBlockScalar, 1, 4},
	"block scalar in an item": {"a:\n  - |\n    x\n", yamlprofile.ErrBlockScalar, 2, 5},
	"null by an empty key":    {"a:\nb: c\n", yamlprofile.ErrNull, 1, 1},
	"null at the end":         {"a: b\nc:\n", yamlprofile.ErrNull, 2, 1},
	"null under a sequence":   {"a:\n  -\n  - b\n", yamlprofile.ErrNull, 2, 3},
	"null in key column":      {"a:\n  - b:\n  - c\n", yamlprofile.ErrNull, 2, 5},
	"tilde":                   {"a: ~\n", yamlprofile.ErrNull, 1, 4},
	"tilde in a flow":         {"a: [~]\n", yamlprofile.ErrNull, 1, 5},
	"null word":               {"a: null\n", yamlprofile.ErrNull, 1, 4},
	"null word capitals":      {"a: NULL\n", yamlprofile.ErrNull, 1, 4},
	"null word in an item":    {"a:\n  - Null\n", yamlprofile.ErrNull, 2, 5},
	"float":                   {"a: 1.5\n", yamlprofile.ErrFloat, 1, 4},
	"float with exponent":     {"a: 1e3\n", yamlprofile.ErrFloat, 1, 4},
	"float with a dot first":  {"a: .5\n", yamlprofile.ErrFloat, 1, 4},
	"float infinity":          {"a: .inf\n", yamlprofile.ErrFloat, 1, 4},
	"float not a number":      {"a: [.NaN]\n", yamlprofile.ErrFloat, 1, 5},
	"float trailing dot":      {"a: 10.\n", yamlprofile.ErrFloat, 1, 4},

	// Values outside the accepted forms.
	"yes":                     {"a: yes\n", yamlprofile.ErrUnquoted, 1, 4},
	"capital true":            {"a: True\n", yamlprofile.ErrUnquoted, 1, 4},
	"on in a flow":            {"a: [b, ON]\n", yamlprofile.ErrUnquoted, 1, 8},
	"leading zero":            {"a: 010\n", yamlprofile.ErrUnquoted, 1, 4},
	"hexadecimal":             {"a: 0x1F\n", yamlprofile.ErrUnquoted, 1, 4},
	"underscored number":      {"a: 1_000\n", yamlprofile.ErrUnquoted, 1, 4},
	"base 60":                 {"a: 1:20\n", yamlprofile.ErrUnquoted, 1, 4},
	"date only":               {"a: 2026-12-17\n", yamlprofile.ErrUnquoted, 1, 4},
	"size in lowercase":       {"a: 64g\n", yamlprofile.ErrUnquoted, 1, 4},
	"size with a fraction":    {"a: 1.5G\n", yamlprofile.ErrUnquoted, 1, 4},
	"size with B":             {"a: 64GB\n", yamlprofile.ErrUnquoted, 1, 4},
	"dot first":               {"home_link: .aws/credentials\n", yamlprofile.ErrUnquoted, 1, 12},
	"dash first":              {"a: -1\n", yamlprofile.ErrUnquoted, 1, 4},
	"at first":                {"a: '@'\nb: @x\n", yamlprofile.ErrUnquoted, 2, 4},
	"colon first":             {"a: :x\n", yamlprofile.ErrUnquoted, 1, 4},
	"percent first":           {"a: %x\n", yamlprofile.ErrUnquoted, 1, 4},
	"backquote first":         {"a: `x`\n", yamlprofile.ErrUnquoted, 1, 4},
	"plus first":              {"a: +1\n", yamlprofile.ErrUnquoted, 1, 4},
	"tilde first":             {"a: ~x\n", yamlprofile.ErrUnquoted, 1, 4},
	"space inside":            {"a: b c\n", yamlprofile.ErrUnquoted, 1, 6},
	"comma inside":            {"a: b,c\n", yamlprofile.ErrUnquoted, 1, 5},
	"hash inside":             {"a: b#c\n", yamlprofile.ErrUnquoted, 1, 5},
	"text outside ASCII":      {"a: é\n", yamlprofile.ErrUnquoted, 1, 4},
	"text outside ASCII late": {"a: bé\n", yamlprofile.ErrUnquoted, 1, 5},
	"unquoted in a flow":      {"a: [b c]\n", yamlprofile.ErrFlowSequence, 1, 7},

	// Keys.
	"complex key":             {"? a\n: b\n", yamlprofile.ErrComplexKey, 1, 1},
	"complex key as a value":  {"a: ? b\n", yamlprofile.ErrComplexKey, 1, 4},
	"double-quoted key":       {"\"a\": b\n", yamlprofile.ErrQuotedKey, 1, 1},
	"single-quoted key":       {"a:\n  'b': c\n", yamlprofile.ErrQuotedKey, 2, 3},
	"quoted key in an item":   {"a:\n  - \"b\": c\n", yamlprofile.ErrQuotedKey, 2, 5},
	"spaced quoted key":       {"a:\n  - 'b'  : c\n", yamlprofile.ErrQuotedKey, 2, 5},
	"capital in a key":        {"A: b\n", yamlprofile.ErrKey, 1, 1},
	"capital later in a key":  {"aB: b\n", yamlprofile.ErrKey, 1, 2},
	"capital key in an item":  {"a:\n  - B: c\n", yamlprofile.ErrKey, 2, 5},
	"digit first in a key":    {"1a: b\n", yamlprofile.ErrKey, 1, 1},
	"dash first in a key":     {"-a: b\n", yamlprofile.ErrKey, 1, 1},
	"dot in a key":            {"a.b: c\n", yamlprofile.ErrKey, 1, 2},
	"key too long":            {strings.Repeat("k", 64) + ": b\n", yamlprofile.ErrKey, 1, 1},
	"no space after colon":    {"a:b\n", yamlprofile.ErrKey, 1, 3},
	"space before colon":      {"a : b\n", yamlprofile.ErrKey, 1, 2},
	"not a key":               {"a: b\nc\n", yamlprofile.ErrKey, 2, 2},
	"duplicate key":           {"a: b\na: c\n", yamlprofile.ErrDuplicateKey, 2, 1},
	"duplicate key nested":    {"a:\n  b: c\n  d: e\n  b: f\n", yamlprofile.ErrDuplicateKey, 4, 3},
	"duplicate key in a list": {"a:\n  - b: c\n    b: d\n", yamlprofile.ErrDuplicateKey, 3, 5},

	// One line for each value.
	"plain on two lines":       {"a: b\n  c\n", yamlprofile.ErrMultiline, 2, 3},
	"plain item on two lines":  {"a:\n  - b\n    c\n", yamlprofile.ErrMultiline, 3, 5},
	"flow followed deeper":     {"a: []\n  - b\n", yamlprofile.ErrMultiline, 2, 3},
	"quoted on two lines":      {"a: \"b\n  c\"\n", yamlprofile.ErrMultiline, 1, 4},
	"single on two lines":      {"a: 'b\n  c'\n", yamlprofile.ErrMultiline, 1, 4},
	"flow on two lines":        {"a: [b,\n  c]\n", yamlprofile.ErrMultiline, 1, 4},
	"flow open at the end":     {"a: [b\n", yamlprofile.ErrMultiline, 1, 4},
	"flow open after a comma":  {"a: [b, # c\n  d]\n", yamlprofile.ErrMultiline, 1, 4},
	"value on the next line":   {"a:\n  b\n", yamlprofile.ErrSyntax, 2, 3},
	"flow on the next line":    {"a:\n  [b]\n", yamlprofile.ErrSyntax, 2, 3},
	"item on the next line":    {"a:\n  -\n    b\n", yamlprofile.ErrSyntax, 3, 5},
	"empty map on next line":   {"a:\n  {}\n", yamlprofile.ErrSyntax, 2, 3},
	"sequence on the key line": {"a: - b\n", yamlprofile.ErrSyntax, 1, 4},
	"second key on the line":   {"a: b: c\n", yamlprofile.ErrSyntax, 1, 5},
	"key after a dash and key": {"a:\n  - b: c: d\n", yamlprofile.ErrSyntax, 2, 9},
	"hash after a quote":       {"a: \"b\"#c\n", yamlprofile.ErrSyntax, 1, 7},
	"text after a quote":       {"a: \"b\" c\n", yamlprofile.ErrSyntax, 1, 8},
	"text after a flow":        {"a: [] b\n", yamlprofile.ErrSyntax, 1, 7},
	"key inside a sequence":    {"a:\n  - b\n  c: d\n", yamlprofile.ErrSyntax, 3, 3},
	"sequence among keys":      {"a: b\n- c\n", yamlprofile.ErrSyntax, 2, 1},
	"sequence among keys deep": {"a:\n  b: c\n  - d\n", yamlprofile.ErrSyntax, 3, 3},
	"flow as a key":            {"a: b\n[c]: d\n", yamlprofile.ErrSyntax, 2, 1},

	// Flow sequences.
	"trailing comma":      {"a: [b, ]\n", yamlprofile.ErrFlowSequence, 1, 8},
	"leading comma":       {"a: [, b]\n", yamlprofile.ErrFlowSequence, 1, 5},
	"two commas":          {"a: [b,,c]\n", yamlprofile.ErrFlowSequence, 1, 7},
	"spaces only":         {"a: [ ]\n", yamlprofile.ErrFlowSequence, 1, 6},
	"nested flow":         {"a: [[b]]\n", yamlprofile.ErrFlowSequence, 1, 5},
	"empty map in a flow": {"a: [{}]\n", yamlprofile.ErrFlowSequence, 1, 5},
	"text after an item":  {"a: [\"b\" c]\n", yamlprofile.ErrFlowSequence, 1, 9},

	// Escapes.
	"newline escape":         {"a: \"\\n\"\n", yamlprofile.ErrEscape, 1, 5},
	"unicode escape":         {"a: \"\\u0041\"\n", yamlprofile.ErrEscape, 1, 5},
	"escape at the end":      {"a: \"b\\\n", yamlprofile.ErrEscape, 1, 6},
	"doubled single quote":   {"a: 'it''s'\n", yamlprofile.ErrEscape, 1, 7},
	"escape after wide text": {"a: \"é\\t\"\n", yamlprofile.ErrEscape, 1, 6},

	// Indentation, nesting and the file's own mapping.
	"first key indented": {"  a: b\n", yamlprofile.ErrIndentation, 1, 3},
	"key out of line":    {"a:\n  b: c\n d: e\n", yamlprofile.ErrIndentation, 3, 2},
	"item out of line":   {"a:\n  - b:\n      c: d\n   - e\n", yamlprofile.ErrIndentation, 4, 4},
	"mapping too deep":   {deep + "              h:\n                i: j\n", yamlprofile.ErrDepth, 9, 17},
	"sequence too deep":  {deep + "              h:\n                - i\n", yamlprofile.ErrDepth, 9, 17},
	"flow too deep":      {deep + "              h: [i]\n", yamlprofile.ErrDepth, 8, 18},
	"empty map too deep": {deep + "              h: {}\n", yamlprofile.ErrDepth, 8, 18},
	"dash dash too deep": {deep + "              - - x\n", yamlprofile.ErrDepth, 8, 17},
	"dash map too deep":  {deep + "              - x: y\n", yamlprofile.ErrDepth, 8, 17},
	"root sequence":      {"- a\n", yamlprofile.ErrRoot, 1, 1},
	"root flow sequence": {"[a]\n", yamlprofile.ErrRoot, 1, 1},
	"root empty mapping": {"{}\n", yamlprofile.ErrRoot, 1, 1},
	"root scalar":        {"a\n", yamlprofile.ErrKey, 1, 2},
	"root quoted scalar": {"\"a\"\n", yamlprofile.ErrQuotedKey, 1, 1},
}

func TestParseAccepts(t *testing.T) {
	for name, src := range accepted {
		t.Run(name, func(t *testing.T) {
			root, err := yamlprofile.Parse([]byte(src))
			if err != nil {
				t.Fatalf("Parse: %v\ninput: %q", err, src)
			}
			referee(t, []byte(src), root)
		})
	}
}

func TestParseRefuses(t *testing.T) {
	for name, r := range refused {
		t.Run(name, func(t *testing.T) {
			root, err := yamlprofile.Parse([]byte(r.src))
			if err == nil {
				t.Fatalf("Parse accepts it:\n%sinput: %q", dump(root), r.src)
			}
			checkError(t, err)
			if !errors.Is(err, r.kind) {
				t.Errorf("the error is %v, not %v", err, r.kind)
			}
			var e *yamlprofile.Error
			errors.As(err, &e)
			if r.line != 0 && (e.Line != r.line || e.Column != r.column) {
				t.Errorf("the error is at %d:%d, not %d:%d: %v", e.Line, e.Column, r.line, r.column, err)
			}
		})
	}
}

// checkError checks what every error of the package must be: an *Error with
// a place and a Kind, whose message is one line of printable ASCII.
func checkError(t testing.TB, err error) {
	t.Helper()
	var e *yamlprofile.Error
	if !errors.As(err, &e) {
		t.Fatalf("the error is a %T, not an *Error: %v", err, err)
	}
	if e.Line < 1 || e.Column < 1 || e.Kind == nil || e.Detail == "" {
		t.Errorf("the error is incomplete: %#v", e)
	}
	if !errors.Is(err, e.Kind) {
		t.Errorf("errors.Is does not find the Kind of %v", err)
	}
	for _, c := range []byte(err.Error()) {
		if c < 0x20 || c > 0x7e {
			t.Errorf("the message holds the byte 0x%02x: %q", c, err.Error())
			break
		}
	}
}

func TestParseTree(t *testing.T) {
	tests := []struct{ src, want string }{
		{
			lines(
				"# c",
				"schema: 1",
				"members: [user:sarah, \"é\", 'x']",
				"hosts: {}",
			),
			lines(
				"map 2:1",
				`  schema 2:1 = plain "1" 2:9`,
				"  members 3:1 = flow seq 3:10",
				`    - plain "user:sarah" 3:11`,
				`    - double "é" 3:23`,
				`    - single "x" 3:28`,
				"  hosts 4:1 = flow map 4:8",
			),
		},
		{
			lines(
				"a:",
				"- b",
				"- c: d",
				"  e: [] # x",
				"- - f",
				"f:",
				"  -",
				"    g: 'h'",
			),
			lines(
				"map 1:1",
				"  a 1:1 = seq 2:1",
				`    - plain "b" 2:3`,
				"    - map 3:3",
				`      c 3:3 = plain "d" 3:6`,
				"      e 4:3 = flow seq 4:6",
				"    - seq 5:3",
				`      - plain "f" 5:5`,
				"  f 6:1 = seq 7:3",
				"    - map 8:5",
				`      g 8:5 = single "h" 8:8`,
			),
		},
		{
			lines(`a: "\"q\" \\ b"`),
			lines(
				"map 1:1",
				`  a 1:1 = double "\"q\" \\ b" 1:4`,
			),
		},
	}
	for _, test := range tests {
		root, err := yamlprofile.Parse([]byte(test.src))
		if err != nil {
			t.Errorf("Parse: %v\ninput: %q", err, test.src)
			continue
		}
		if got := dump(root); got != test.want {
			t.Errorf("input: %q\ngot:\n%swant:\n%s", test.src, got, test.want)
		}
		referee(t, []byte(test.src), root)
	}
}

// TestKeyIsText carries out the example of C1, "YAML profile": "under
// people, the key no: is the username no".
func TestKeyIsText(t *testing.T) {
	root := mustParse(t, lines("people:", "  no:", "    shell: /bin/sh", "  true: {}", "  _1: {}"))
	people := root.Entries[0].Value
	var keys []string
	for _, e := range people.Entries {
		keys = append(keys, e.Key)
	}
	if got := strings.Join(keys, " "); got != "no true _1" {
		t.Errorf("the keys are %q", got)
	}
	if e := people.Entries[0]; e.Line != 2 || e.Column != 3 {
		t.Errorf("the key no is at %d:%d", e.Line, e.Column)
	}
}

func mustParse(t testing.TB, src string) *yamlprofile.Node {
	t.Helper()
	root, err := yamlprofile.Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v\ninput: %q", err, src)
	}
	referee(t, []byte(src), root)
	return root
}
