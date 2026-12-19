package sopsfile

import (
	"fmt"
	"regexp"
	"strings"
)

// The YAML of a secret file, C1 "The SOPS profile": "block mappings, one block
// sequence, block literal scalars for enc, and plain or double-quoted scalars.
// No comments, anchors, aliases, tags or flow collections." This is a parser
// for exactly that subset, so that the agent links no YAML library. It
// refuses everything outside it, with the line and what was found.

type nodeKind int

const (
	mappingNode nodeKind = iota
	sequenceNode
	scalarNode
)

// Scalar styles.
const (
	plainStyle = iota
	quotedStyle
	literalStyle
)

type node struct {
	kind nodeKind
	line int // 1-based

	keys   []*node // mapping: the keys, scalars, in order
	values []*node // mapping: the value of each key
	items  []*node // sequence

	value string // scalar
	style int    // scalar
}

// get returns the value of key in a mapping, or nil.
func (n *node) get(key string) *node {
	for i, k := range n.keys {
		if k.value == key {
			return n.values[i]
		}
	}
	return nil
}

func (n *node) describe() string {
	switch n.kind {
	case mappingNode:
		return "a mapping"
	case sequenceNode:
		return "a list"
	}
	switch n.style {
	case literalStyle:
		return "a block of text"
	case quotedStyle:
		return "a quoted string"
	}
	return "a plain value"
}

type parser struct {
	lines []string
	pos   int
}

func errorAt(line int, format string, args ...any) error {
	return &ProfileError{Line: line, Msg: fmt.Sprintf(format, args...)}
}

// parseYAML reads the whole file as one block mapping. b has been checked to
// be printable ASCII with LF line ends and a final newline.
func parseYAML(b []byte) (*node, error) {
	p := &parser{lines: strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")}
	for i, l := range p.lines {
		if strings.TrimRight(l, " ") != l {
			return nil, errorAt(i+1, "the line ends in a space")
		}
	}
	if err := p.lineStart(); err != nil {
		return nil, err
	}
	if indentOf(p.lines[0]) != 0 {
		return nil, errorAt(1, "the first line is indented; the file is a mapping of scope, value and sops")
	}
	root, err := p.mapping(0)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		return nil, errorAt(p.pos+1, "unexpected indentation")
	}
	return root, nil
}

func indentOf(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

// lineStart refuses, at the start of the current line, what the profile has
// no place for anywhere: blank lines, comments and document markers.
func (p *parser) lineStart() error {
	l := p.lines[p.pos]
	content := strings.TrimLeft(l, " ")
	switch {
	case content == "":
		return errorAt(p.pos+1, "a blank line; a secret file has none")
	case strings.HasPrefix(content, "#"):
		return errorAt(p.pos+1, "a comment; a secret file has none")
	case l == "---" || strings.HasPrefix(l, "--- ") || l == "..." || strings.HasPrefix(l, "%"):
		return errorAt(p.pos+1, "a YAML document marker or directive; a secret file is one document without them")
	}
	return nil
}

// keyPattern is a mapping key as the profile writes them: plain, lowercase
// words. Other keys are named in errors only after they pass it.
var keyPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// mapping reads a block mapping whose keys are at column indent, starting at
// the current line.
func (p *parser) mapping(indent int) (*node, error) {
	m := &node{kind: mappingNode, line: p.pos + 1}
	seen := map[string]int{}
	for p.pos < len(p.lines) {
		if err := p.lineStart(); err != nil {
			return nil, err
		}
		l := p.lines[p.pos]
		n := indentOf(l)
		if n < indent {
			break
		}
		lineNo := p.pos + 1
		if n > indent {
			return nil, errorAt(lineNo, "unexpected indentation")
		}
		content := l[indent:]
		if content == "-" || strings.HasPrefix(content, "- ") {
			return nil, errorAt(lineNo, "a list item where a key was expected")
		}
		key, rest, ok := strings.Cut(content, ":")
		if !ok || (rest != "" && rest[0] != ' ') {
			return nil, errorAt(lineNo, "expected a key and a colon")
		}
		if !keyPattern.MatchString(key) {
			return nil, errorAt(lineNo, "%q is not a plain key", short(key))
		}
		if first, dup := seen[key]; dup {
			return nil, errorAt(lineNo, "%s appears twice (first on line %d)", key, first)
		}
		seen[key] = lineNo
		rest = strings.TrimLeft(rest, " ")
		p.pos++
		var value *node
		var err error
		if rest == "" {
			// A mapping or list under the key is reported on the key's line.
			value, err = p.nested(indent, key, lineNo)
			if err == nil {
				value.line = lineNo
			}
		} else {
			value, err = p.scalar(rest, indent, lineNo)
		}
		if err != nil {
			return nil, err
		}
		m.keys = append(m.keys, &node{kind: scalarNode, line: lineNo, value: key})
		m.values = append(m.values, value)
	}
	return m, nil
}

// nested reads the block under "key:" with nothing after the colon: a
// mapping or a list indented further, or a list at the key's own column.
func (p *parser) nested(indent int, key string, lineNo int) (*node, error) {
	if p.pos >= len(p.lines) {
		return nil, errorAt(lineNo, "%s has no value", key)
	}
	if err := p.lineStart(); err != nil {
		return nil, err
	}
	l := p.lines[p.pos]
	n := indentOf(l)
	content := l[n:]
	isItem := content == "-" || strings.HasPrefix(content, "- ")
	switch {
	case n > indent && isItem, n == indent && isItem:
		return p.sequence(n)
	case n > indent:
		return p.mapping(n)
	}
	return nil, errorAt(lineNo, "%s has no value", key)
}

// sequence reads a block sequence whose dashes are at column indent.
func (p *parser) sequence(indent int) (*node, error) {
	s := &node{kind: sequenceNode, line: p.pos + 1}
	for p.pos < len(p.lines) {
		if err := p.lineStart(); err != nil {
			return nil, err
		}
		l := p.lines[p.pos]
		n := indentOf(l)
		if n < indent {
			break
		}
		lineNo := p.pos + 1
		if n > indent {
			return nil, errorAt(lineNo, "unexpected indentation")
		}
		content := l[indent:]
		if content != "-" && !strings.HasPrefix(content, "- ") {
			break // the next key of the mapping that holds the list
		}
		if content == "-" {
			p.pos++
			item, err := p.nested(indent, "the list item", lineNo)
			if err != nil {
				return nil, err
			}
			s.items = append(s.items, item)
			continue
		}
		rest := strings.TrimLeft(content[1:], " ")
		col := len(l) - len(rest)
		if k, _, ok := strings.Cut(rest, ":"); ok && keyPattern.MatchString(k) && (strings.HasPrefix(rest[len(k):], ": ") || rest[len(k):] == ":") {
			// A mapping that starts on the dash's line: its keys are at the
			// column after the dash and its spaces.
			p.lines[p.pos] = strings.Repeat(" ", col) + rest
			item, err := p.mapping(col)
			if err != nil {
				return nil, err
			}
			s.items = append(s.items, item)
			continue
		}
		p.pos++
		item, err := p.scalar(rest, indent, lineNo)
		if err != nil {
			return nil, err
		}
		s.items = append(s.items, item)
	}
	return s, nil
}

// scalar reads the value after "key: " or "- ". indent is the column of the
// key or dash, which a block literal's text must be indented past.
func (p *parser) scalar(text string, indent, lineNo int) (*node, error) {
	n := &node{kind: scalarNode, line: lineNo}
	switch text[0] {
	case '"':
		v, err := unquote(text)
		if err != nil {
			return nil, errorAt(lineNo, "%v", err)
		}
		n.value, n.style = v, quotedStyle
		return n, nil
	case '|':
		if text != "|" {
			return nil, errorAt(lineNo, "a block scalar %q; the profile has only | with nothing after it", text)
		}
		v, err := p.literal(indent, lineNo)
		if err != nil {
			return nil, err
		}
		n.value, n.style = v, literalStyle
		return n, nil
	}
	if what, refused := refusedStart[text[0]]; refused {
		return nil, errorAt(lineNo, "%s; a secret file has none", what)
	}
	if strings.Contains(text, " #") {
		return nil, errorAt(lineNo, "a comment; a secret file has none")
	}
	if strings.Contains(text, ": ") || strings.HasSuffix(text, ":") {
		return nil, errorAt(lineNo, "a value with a colon and a space; that is not a plain value")
	}
	n.value, n.style = text, plainStyle
	return n, nil
}

// refusedStart names what a value starting with each of these characters
// would be.
var refusedStart = map[byte]string{
	'\'': "a single-quoted string",
	'&':  "an anchor",
	'*':  "an alias",
	'!':  "a tag",
	'>':  "a folded block scalar",
	'[':  "a flow list",
	'{':  "a flow mapping",
	']':  "a flow list",
	'}':  "a flow mapping",
	',':  "a flow separator",
	'#':  "a comment",
	'%':  "a directive",
	'@':  "a reserved character",
	'`':  "a reserved character",
	'?':  "a complex key",
	'-':  "a value that starts with a dash",
}

// literal reads the text of a "|" block scalar that follows the current
// position: the lines indented past indent, with that first line's
// indentation removed, joined by newlines, with one final newline (YAML's
// clip chomping).
func (p *parser) literal(indent, lineNo int) (string, error) {
	if p.pos >= len(p.lines) || indentOf(p.lines[p.pos]) <= indent || strings.TrimSpace(p.lines[p.pos]) == "" {
		return "", errorAt(lineNo, "the block of text is empty")
	}
	at := indentOf(p.lines[p.pos])
	var b strings.Builder
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l == "" || indentOf(l) < at {
			break
		}
		b.WriteString(l[at:])
		b.WriteByte('\n')
		p.pos++
	}
	return b.String(), nil
}

// unquote reads a double-quoted scalar that is the whole rest of a line. The
// only escapes are \" and \\: nothing in a secret file needs another.
func unquote(text string) (string, error) {
	var b strings.Builder
	for i := 1; i < len(text); i++ {
		switch c := text[i]; c {
		case '"':
			if i != len(text)-1 {
				return "", fmt.Errorf("text after a quoted string")
			}
			return b.String(), nil
		case '\\':
			if i+1 < len(text) && (text[i+1] == '"' || text[i+1] == '\\') {
				b.WriteByte(text[i+1])
				i++
				continue
			}
			return "", fmt.Errorf("an escape other than \\\" or \\\\ in a quoted string")
		default:
			b.WriteByte(c)
		}
	}
	return "", fmt.Errorf("a quoted string that does not end on its line")
}
