// Package block keeps Bunkhouse's own block of rules in the "ssh" section
// of a tailnet policy file, and every other byte of the file as it was.
//
// The block is a run of lines inside the "ssh" list, between two line
// comments of their own, BeginMarker and EndMarker. Put replaces what lies
// between them with the rules of a section. A file with no block gets one
// at the end of its "ssh" list, and a file with no "ssh" section gets one,
// holding only the block, at the end of the policy object. The only bytes
// Put adds outside the block are those that need: a comma after the value
// before it, when that value has none, and the line break and indentation
// that put a closing bracket on a line of its own.
//
// Put refuses, and changes nothing, when the file has more than one begin
// or end marker, a marker that is not a line comment of its own directly in
// the "ssh" list, an end before its begin, two "ssh" sections, an "ssh"
// that is not a list, or text that does not decode as HuJSON. Before it
// returns, it reads its own result again and checks that the file decodes,
// that everything outside the "ssh" list and every rule outside the block
// is what it was, and that the block holds exactly the section's rules.
package block

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"bunkhouse.io/internal/tailscale/hujson"
	"bunkhouse.io/internal/tailscale/sshrules"
)

// The two markers Put writes. Any comment whose text starts with "bunkhouse:
// begin" or "bunkhouse: end" is taken for a marker.
const (
	BeginMarker = "// bunkhouse: begin, generated, do not edit"
	EndMarker   = "// bunkhouse: end"
)

const (
	beginWord = "bunkhouse: begin"
	endWord   = "bunkhouse: end"
)

// Result is a policy file with the section's rules in Bunkhouse's block.
type Result struct {
	// File is the whole file.
	File []byte

	// Changed reports whether File differs from the file Put was given.
	Changed bool

	// Added reports that the file had no block, and File adds one.
	// NewSection reports that it had no "ssh" section either.
	Added, NewSection bool
}

// Put returns file with Bunkhouse's block holding the rules of s.
func Put(file []byte, s *sshrules.Section) (*Result, error) {
	d, err := parse(file)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	var out []byte
	switch {
	case d.begin >= 0:
		nl := lineEnding(file, d.toks[d.begin].Start)
		start := lineStart(file, d.toks[d.begin].Start)
		end := d.toks[d.end].End
		text := render(s, string(file[start:d.toks[d.begin].Start]), nl)
		if i := bytes.IndexByte(file[end:], '\n'); i >= 0 {
			end += i + 1
		} else {
			text = strings.TrimSuffix(text, nl)
		}
		var edits []edit
		if last := d.lastBefore(d.ssh, d.begin); last >= 0 && len(s.Rules) > 0 && !d.isPunct(d.next(last+1), ',') {
			at := d.toks[last].End
			edits = append(edits, edit{at, at, ","})
		}
		out = splice(file, append(edits, edit{start, end, text})...)
	case d.ssh >= 0:
		res.Added = true
		nl := lineEnding(file, d.toks[d.ssh].Start)
		out = d.appendTo(d.ssh, nl, func(indent string) string { return render(s, indent, nl) })
	default:
		res.Added, res.NewSection = true, true
		nl := lineEnding(file, d.toks[d.root].Start)
		out = d.appendTo(d.root, nl, func(indent string) string {
			return indent + `"ssh": [` + nl + render(s, indent+unit(indent), nl) + indent + "]," + nl
		})
	}
	if err := verify(d, out, s); err != nil {
		return nil, fmt.Errorf("bunkhouse could not change the policy file safely, so it changes nothing: %w", err)
	}
	res.File, res.Changed = out, !bytes.Equal(out, file)
	return res, nil
}

// Find reports whether file has Bunkhouse's block, or why Put would
// refuse it.
func Find(file []byte) (bool, error) {
	d, err := parse(file)
	if err != nil {
		return false, err
	}
	return d.begin >= 0, nil
}

// render writes the block: the markers, a header, a comment for each
// account left out and one line for each rule, each line indented.
func render(s *sshrules.Section, indent, nl string) string {
	var b strings.Builder
	line := func(text string) { b.WriteString(indent + text + nl) }
	line(BeginMarker)
	line("// Made by bunkhouse tailscale sync from the accepted policy: one rule for")
	line("// each person and delegated tag where they may log in. Change the policy,")
	line("// not these lines; the next sync writes them again.")
	for _, l := range s.LeftOut {
		line("// Left out: " + sshrules.Comment(l.Username) + ": " + sshrules.Comment(string(l.Reason)))
	}
	for _, r := range s.Rules {
		line(r.Line() + ",")
	}
	line(EndMarker)
	return b.String()
}

// doc is a policy file, scanned, with where its parts are.
type doc struct {
	data []byte
	toks []hujson.Token

	// match is the index of the closing token of each opening bracket,
	// and -1 for every other token. parent is the index of the opening
	// bracket that holds each token, or -1.
	match, parent []int

	// root is the policy object's opening brace; ssh the opening bracket
	// of its "ssh" list, or -1.
	root, ssh int

	// begin and end are the markers, or -1 when the file has none.
	begin, end int
}

func parse(data []byte) (*doc, error) {
	var v any
	if err := hujson.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("the policy file: %w", err)
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, errors.New("the policy file is not a JSON object")
	}
	toks, err := hujson.Scan(data)
	if err != nil {
		return nil, fmt.Errorf("the policy file: %w", err)
	}
	d := &doc{data: data, toks: toks, match: make([]int, len(toks)), parent: make([]int, len(toks)), root: -1, ssh: -1, begin: -1, end: -1}
	var stack []int
	for i, t := range toks {
		d.match[i], d.parent[i] = -1, -1
		if len(stack) > 0 {
			d.parent[i] = stack[len(stack)-1]
		}
		if t.Kind != hujson.Punct {
			continue
		}
		switch data[t.Start] {
		case '{', '[':
			stack = append(stack, i)
		case '}', ']':
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			d.match[o], d.parent[i] = i, d.parent[o]
		}
	}
	for i, t := range toks {
		if !t.Comment() {
			d.root = i
			break
		}
	}

	for _, m := range d.items(d.root) {
		var key string
		if err := json.Unmarshal(data[toks[m.start].Start:toks[m.start].End], &key); err != nil || key != "ssh" {
			continue
		}
		if d.ssh >= 0 {
			return nil, fmt.Errorf("line %d: a second \"ssh\" section", d.line(m.start))
		}
		v := d.next(m.start + 1) // the colon
		v = d.next(v + 1)
		if toks[v].Kind != hujson.Punct || data[toks[v].Start] != '[' {
			return nil, fmt.Errorf("line %d: the \"ssh\" section is not a list", d.line(v))
		}
		d.ssh = v
	}

	var begins, ends []int
	for i, t := range toks {
		if !t.Comment() {
			continue
		}
		text := commentText(data, t)
		switch {
		case isMarker(text, beginWord):
			begins = append(begins, i)
		case isMarker(text, endWord):
			ends = append(ends, i)
		}
	}
	switch {
	case len(begins) == 0 && len(ends) == 0:
		return d, nil
	case len(begins) > 1 || len(ends) > 1:
		return nil, fmt.Errorf("the policy file has %d begin and %d end markers of a Bunkhouse block; it may have one block. Remove the others by hand", len(begins), len(ends))
	case len(begins) == 0:
		return nil, fmt.Errorf("line %d: a Bunkhouse block's end marker with no begin marker", d.line(ends[0]))
	case len(ends) == 0:
		return nil, fmt.Errorf("line %d: a Bunkhouse block's begin marker with no end marker", d.line(begins[0]))
	}
	d.begin, d.end = begins[0], ends[0]
	for _, i := range []int{d.begin, d.end} {
		t := toks[i]
		switch {
		case t.Kind != hujson.LineComment:
			return nil, fmt.Errorf("line %d: a Bunkhouse marker that is not a // comment", d.line(i))
		case d.ssh < 0 || d.parent[i] != d.ssh:
			return nil, fmt.Errorf("line %d: a Bunkhouse marker outside the \"ssh\" list, or inside one of its rules", d.line(i))
		case strings.TrimLeft(string(data[lineStart(data, t.Start):t.Start]), " \t") != "":
			return nil, fmt.Errorf("line %d: a Bunkhouse marker that is not on a line of its own", d.line(i))
		}
	}
	if d.end < d.begin {
		return nil, fmt.Errorf("line %d: a Bunkhouse block's end marker before its begin marker", d.line(d.end))
	}
	return d, nil
}

// item is a value of a list, or a member of an object: the indexes of its
// first and last tokens.
type item struct{ start, end int }

// items returns the values of the list, or the members of the object, that
// opens at c.
func (d *doc) items(c int) []item {
	var out []item
	isObject := d.data[d.toks[c].Start] == '{'
	for j := d.next(c + 1); j < d.match[c]; j = d.next(j + 1) {
		if d.isPunct(j, ',') {
			continue
		}
		start := j
		if isObject { // the key, then the colon
			j = d.next(d.next(j+1) + 1)
		}
		if d.match[j] >= 0 {
			j = d.match[j]
		}
		out = append(out, item{start, j})
	}
	return out
}

// lastBefore returns the index of the last token of the last value of the
// list that opens at c that ends before token i, or -1.
func (d *doc) lastBefore(c, i int) int {
	last := -1
	for _, it := range d.items(c) {
		if it.end < i {
			last = it.end
		}
	}
	return last
}

// next returns the index of the first token at or after i that is not a
// comment.
func (d *doc) next(i int) int {
	for i < len(d.toks) && d.toks[i].Comment() {
		i++
	}
	return i
}

func (d *doc) isPunct(i int, c byte) bool {
	return i < len(d.toks) && d.toks[i].Kind == hujson.Punct && d.data[d.toks[i].Start] == c
}

// line is the 1-based line of token i.
func (d *doc) line(i int) int {
	return bytes.Count(d.data[:d.toks[i].Start], []byte("\n")) + 1
}

// appendTo returns the file with body added at the end of the list or
// object that opens at c: on the lines before its closing bracket when that
// stands on a line of its own, else on new lines before it. A comma goes
// after the last value or member first when it has none.
func (d *doc) appendTo(c int, nl string, body func(indent string) string) []byte {
	var edits []edit
	if items := d.items(c); len(items) > 0 {
		last := items[len(items)-1].end
		if !d.isPunct(d.next(last+1), ',') {
			at := d.toks[last].End
			edits = append(edits, edit{at, at, ","})
		}
	}
	closing := d.toks[d.match[c]].Start
	ls := lineStart(d.data, closing)
	if blank(d.data[ls:closing]) {
		edits = append(edits, edit{ls, ls, body(d.childIndent(c))})
	} else {
		edits = append(edits, edit{closing, closing, nl + body(d.childIndent(c)) + indentOf(d.data, closing)})
	}
	return splice(d.data, edits...)
}

// childIndent is the indentation of what the list or object that opens at
// c holds: that of the first token in it that starts a line, else one step
// more than the line of c.
func (d *doc) childIndent(c int) string {
	for j := c + 1; j < d.match[c]; j++ {
		if d.parent[j] != c {
			continue
		}
		start := d.toks[j].Start
		if ls := lineStart(d.data, start); blank(d.data[ls:start]) {
			return string(d.data[ls:start])
		}
	}
	own := indentOf(d.data, d.toks[c].Start)
	return own + unit(own)
}

// unit is one step of indentation in a file indented with indent: a tab,
// or as many spaces as indent has.
func unit(indent string) string {
	if indent == "" || strings.Contains(indent, "\t") {
		return "\t"
	}
	return indent
}

// edit replaces data[start:end] with text.
type edit struct {
	start, end int
	text       string
}

// splice applies edits, which are in order and do not overlap.
func splice(data []byte, edits ...edit) []byte {
	var out []byte
	at := 0
	for _, e := range edits {
		out = append(out, data[at:e.start]...)
		out = append(out, e.text...)
		at = e.end
	}
	return append(out, data[at:]...)
}

// lineStart is the offset of the start of the line that holds off.
func lineStart(data []byte, off int) int {
	return bytes.LastIndexByte(data[:off], '\n') + 1
}

// lineEnding is how the line that holds off ends: "\r\n" or "\n", and
// "\n" for the last line when it has no ending.
func lineEnding(data []byte, off int) string {
	if i := bytes.IndexByte(data[off:], '\n'); i > 0 && data[off+i-1] == '\r' {
		return "\r\n"
	}
	return "\n"
}

// indentOf is the white space at the start of the line that holds off.
func indentOf(data []byte, off int) string {
	ls := lineStart(data, off)
	end := ls
	for end < off && (data[end] == ' ' || data[end] == '\t') {
		end++
	}
	return string(data[ls:end])
}

func blank(b []byte) bool { return len(bytes.TrimLeft(b, " \t")) == 0 }

// commentText is a comment's text, without its delimiters and outer white
// space.
func commentText(data []byte, t hujson.Token) string {
	body := data[t.Start+2 : t.End]
	if t.Kind == hujson.BlockComment {
		body = data[t.Start+2 : t.End-2]
	}
	return strings.TrimSpace(string(body))
}

// isMarker reports whether a comment's text is the marker word, alone or
// followed by a comma, a colon or white space.
func isMarker(text, word string) bool {
	rest, ok := strings.CutPrefix(text, word)
	return ok && (rest == "" || strings.ContainsRune(",: \t", rune(rest[0])))
}

// verify reads the new file again and checks it against the old one.
func verify(old *doc, out []byte, s *sshrules.Section) error {
	d, err := parse(out)
	if err != nil {
		return err
	}
	if d.begin < 0 {
		return errors.New("the result has no block")
	}
	var before, after map[string]any
	if err := hujson.Unmarshal(old.data, &before); err != nil {
		return err
	}
	if err := hujson.Unmarshal(out, &after); err != nil {
		return err
	}
	delete(before, "ssh")
	delete(after, "ssh")
	if !reflect.DeepEqual(before, after) {
		return errors.New("the result differs outside the \"ssh\" section")
	}
	oldOutside, _, err := old.split()
	if err != nil {
		return err
	}
	outside, inside, err := d.split()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(oldOutside, outside) {
		return errors.New("the result differs in the rules outside the block")
	}
	want, err := decode(s.Rules)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(want, inside) {
		return errors.New("the block does not hold exactly the generated rules")
	}
	return nil
}

// split decodes the rules of the "ssh" list: those outside the block, and
// those inside it.
func (d *doc) split() (outside, inside []any, err error) {
	outside, inside = []any{}, []any{}
	if d.ssh < 0 {
		return outside, inside, nil
	}
	for _, it := range d.items(d.ssh) {
		var v any
		if err := hujson.Unmarshal(d.data[d.toks[it.start].Start:d.toks[it.end].End], &v); err != nil {
			return nil, nil, err
		}
		if d.begin >= 0 && it.start > d.begin && it.end < d.end {
			inside = append(inside, v)
		} else {
			outside = append(outside, v)
		}
	}
	return outside, inside, nil
}

// decode returns rules as encoding/json would decode them from a file.
func decode(rules []sshrules.Rule) ([]any, error) {
	if len(rules) == 0 {
		return []any{}, nil
	}
	b, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	out := []any{}
	return out, json.Unmarshal(b, &out)
}
