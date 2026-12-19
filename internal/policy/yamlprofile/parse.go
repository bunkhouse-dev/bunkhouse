package yamlprofile

import (
	"strings"
	"unicode/utf8"
)

// MaxDepth is how deep collections may nest. The file's own mapping is at
// depth 1, and each mapping or sequence inside another is one deeper. C1 gives
// no limit; the deepest file it describes, admins.yaml, reaches 4, and 8 is
// the limit C2 gives a payload.
const MaxDepth = 8

// maxKey is the longest key, in bytes. It is the longest name C1 allows: a
// tag, host or secret name, ^[a-z][a-z0-9-]{0,62}$.
const maxKey = 63

// Parse reads one policy file and returns its mapping. The package comment
// says what it accepts. Anything else is an *Error that names what was found
// and where.
//
// The result is a block mapping with at least one entry. Every value under it
// is a mapping, a sequence or a scalar; there are no nulls.
func Parse(src []byte) (*Node, error) {
	if err := checkFile(src); err != nil {
		return nil, err
	}
	// checkFile has seen the final newline, so no line is lost here.
	p := &parser{lines: strings.Split(string(src[:len(src)-1]), "\n"), n: -1}
	p.nextLine()
	switch {
	case p.indent < 0:
		return nil, errorAt(1, 1, ErrEmpty, "the file holds nothing but comments and blank lines: a policy file is a mapping")
	case p.indent > 0:
		return nil, p.errorf(ErrIndentation, "the first key is indented: the keys of the file's own mapping start in column 1")
	case p.dash(), p.peek() == '[', strings.HasPrefix(p.text, "{}"):
		return nil, p.errorf(ErrRoot, "found %s where the first key should be: a policy file is a block mapping", p.found())
	}
	// The mapping at column 1 ends only where the file does.
	return p.mapping(0, 1)
}

// parser reads a file line by line. A line that holds content is the current
// line until nextLine leaves it; blank lines and comment lines are never
// current.
type parser struct {
	lines []string // the file's lines, without their newlines
	n     int      // the index of the current line; len(lines) at the end of the file

	text   string // the current line
	indent int    // how many spaces it starts with; -1 at the end of the file
	off    int    // the byte of text that is read next
	wide   int    // how many bytes before off continue a character of several bytes
}

// nextLine makes the next line that holds content the current line, with the
// cursor on its first character. Lines that are blank or hold only a comment
// are skipped: they mean nothing wherever they are and however they are
// indented.
//
// At the end of the file the indentation is -1, which is less than that of
// any block, so every open block ends.
func (p *parser) nextLine() {
	for p.n++; p.n < len(p.lines); p.n++ {
		text := p.lines[p.n]
		indent := len(text) - len(strings.TrimLeft(text, " "))
		if indent < len(text) && text[indent] != '#' {
			p.text, p.indent, p.off, p.wide = text, indent, indent, 0
			return
		}
	}
	p.text, p.indent, p.off, p.wide = "", -1, 0, 0
}

// column is the column of the cursor, counting characters from 1.
func (p *parser) column() int { return p.off - p.wide + 1 }

// errorf makes an error at the cursor.
func (p *parser) errorf(kind error, format string, args ...any) *Error {
	return errorAt(p.n+1, p.column(), kind, format, args...)
}

// peek returns the byte at the cursor, or 0 at the end of the line. No line
// holds a zero byte, because checkFile refuses control characters.
func (p *parser) peek() byte {
	if p.off < len(p.text) {
		return p.text[p.off]
	}
	return 0
}

// found names what is at the cursor, for a message.
func (p *parser) found() string {
	if p.off >= len(p.text) {
		return "the end of the line"
	}
	r, _ := utf8.DecodeRuneInString(p.text[p.off:])
	return quote(string(r))
}

// blank reports whether byte i of the line is a space or is past the end.
func (p *parser) blank(i int) bool { return i >= len(p.text) || p.text[i] == ' ' }

// dash reports whether a sequence entry starts at the cursor: a "-" followed
// by a space or by the end of the line.
func (p *parser) dash() bool { return p.peek() == '-' && p.blank(p.off+1) }

func (p *parser) skipSpaces() {
	for p.peek() == ' ' {
		p.off++
	}
}

// lineIsOver reports whether nothing is left on the line but a comment. Within
// a line, a "#" starts a comment only after a space.
func (p *parser) lineIsOver() bool {
	return p.off >= len(p.text) || p.text[p.off] == '#' && p.off > 0 && p.text[p.off-1] == ' '
}

// endLine is called after a value that was written on the current line. It
// checks that only spaces and a comment follow, and moves to the next line.
func (p *parser) endLine(value *Node) error {
	p.skipSpaces()
	switch {
	case p.lineIsOver():
		p.nextLine()
		return nil
	case p.peek() == '#':
		return p.errorf(ErrSyntax, `found "#" right after a value: a comment has a space before its "#"`)
	case value.Style == Unquoted:
		return p.errorf(ErrUnquoted, "found %s after the unquoted value %s: a value with a space in it is written in quotes", p.found(), quote(value.Text))
	}
	return p.errorf(ErrSyntax, "found %s after a value: only a comment may follow a value on its line", p.found())
}

// mapping reads a block mapping whose keys start at byte indent of their
// lines. The cursor is on the first key, which need not be at the start of
// its line: in "- name: x" the mapping starts after the "-".
//
// It returns with the current line being the first that is not part of the
// mapping.
func (p *parser) mapping(indent, depth int) (*Node, error) {
	if depth > MaxDepth {
		return nil, p.errorf(ErrDepth, "a mapping %d deep: collections nest at most %d deep", depth, MaxDepth)
	}
	node := &Node{Kind: Mapping, Line: p.n + 1, Column: p.column()}
	seen := make(map[string]int)
	for {
		if indent == 0 {
			if err := p.marker(len(node.Entries) > 0); err != nil {
				return nil, err
			}
		}
		entry := Entry{Line: p.n + 1, Column: p.column()}
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		if line, twice := seen[key]; twice {
			return nil, errorAt(entry.Line, entry.Column, ErrDuplicateKey, "the key %s is already in this mapping, on line %d", quote(key), line)
		}
		seen[key] = entry.Line
		entry.Key = key

		p.skipSpaces()
		if p.lineIsOver() {
			// Nothing on the key's line: the value is the block below.
			p.nextLine()
			switch {
			case p.indent > indent:
				entry.Value, err = p.block(depth + 1)
			case p.indent == indent && p.dash():
				// YAML lets a sequence start in the column of its key.
				entry.Value, err = p.sequence(indent, depth+1, true)
			default:
				err = errorAt(entry.Line, entry.Column, ErrNull, "the key %s has nothing after it, which is a null: an empty list is written [] and an empty mapping {}", quote(key))
			}
		} else {
			entry.Value, err = p.inline(afterKey, depth+1)
			if err == nil {
				err = p.endLine(entry.Value)
			}
		}
		if err != nil {
			return nil, err
		}
		node.Entries = append(node.Entries, entry)

		switch {
		case p.indent < indent:
			return node, nil
		case p.indent > indent:
			return nil, p.tooDeep(indent, entry.Value, entry.Line)
		}
	}
}

// tooDeep is the error for a line that is indented deeper than the block that
// has just had an entry completed. last is the value of that entry and line
// the line its entry starts on.
//
// If last was written on that line, YAML would read the deeper line as more
// of it: a scalar on two lines, which the profile refuses. Otherwise the line
// is out of line with the entries of the block.
func (p *parser) tooDeep(indent int, last *Node, line int) error {
	if last.Kind == Scalar || last.Flow {
		return p.errorf(ErrMultiline, "this line is indented deeper than the entries of its block, so YAML reads it as more of the value on line %d: a value is written on one line", line)
	}
	return p.errorf(ErrIndentation, "this line starts in column %d, and the block it follows has its entries in column %d: the entries of a block start in the same column", p.indent+1, indent+1)
}

// marker refuses, at the start of a line in column 1, what belongs to a YAML
// stream and not to one document. C1 allows comments and blank lines before
// the first key and nothing else, and no multi-document files.
func (p *parser) marker(afterContent bool) error {
	start := strings.HasPrefix(p.text, "---") && p.blank(3)
	switch {
	case start && afterContent:
		return p.errorf(ErrSecondDocument, `found "---", which starts a second document: a policy file is one document`)
	case start:
		return p.errorf(ErrDocumentMarker, `found the document marker "---": a policy file is one document and is written without markers`)
	case strings.HasPrefix(p.text, "...") && p.blank(3):
		return p.errorf(ErrDocumentMarker, `found the document marker "...": a policy file is one document and is written without markers`)
	case p.peek() == '%':
		return p.errorf(ErrDirective, "found a directive (%%): a policy file has none")
	}
	return nil
}

// keyStart and keyChar say what a key is made of: ^[a-z_][a-z0-9_-]*$.
func keyStart(c byte) bool { return 'a' <= c && c <= 'z' || c == '_' }
func keyChar(c byte) bool  { return keyStart(c) || '0' <= c && c <= '9' || c == '-' }

// key reads a key and its ":" at the cursor, and leaves the cursor after the
// ":". C1, "YAML profile": "Mapping keys are unquoted", and a key is read "as
// text, never as a number or a boolean".
//
// The ":" follows the key with nothing between, and a space or the end of the
// line follows the ":".
func (p *parser) key() (string, error) {
	if !keyStart(p.peek()) {
		return "", p.notKey()
	}
	start, column := p.off, p.column()
	for keyChar(p.peek()) {
		p.off++
	}
	key := p.text[start:p.off]
	switch {
	case p.peek() != ':':
		return "", p.errorf(ErrKey, `found %s after %s, where the ":" of a key should be: a key is written in lowercase letters, digits, "_" and "-", and its value starts on the same line`, p.found(), quote(key))
	case len(key) > maxKey:
		return "", errorAt(p.n+1, column, ErrKey, "the key %s is %d characters long: a key has at most %d", quote(key), len(key), maxKey)
	case !p.blank(p.off + 1):
		p.off++
		return "", p.errorf(ErrKey, `found %s right after the ":" of the key %s: a space or the end of the line follows the ":"`, p.found(), quote(key))
	}
	p.off++
	return key, nil
}

// notKey is the error for a place where a key should start and something else
// does. It names the constructs of YAML that start there.
func (p *parser) notKey() error {
	rest := p.text[p.off:]
	switch c := rest[0]; {
	case c == '"' || c == '\'':
		return p.errorf(ErrQuotedKey, "found a quoted scalar where a key should be: a key is written without quotes, and a value starts on the line of its key")
	case c == '?' && p.blank(p.off+1):
		return p.errorf(ErrComplexKey, `found "?", which starts a complex key: a key is written as plain text before its ":"`)
	case strings.HasPrefix(rest, "<<"):
		return p.errorf(ErrMergeKey, `found the merge key "<<": every mapping is written out in full`)
	case c == '&':
		return p.errorf(ErrAnchor, "found an anchor (&): every value is written out where it is used")
	case c == '*':
		return p.errorf(ErrAlias, "found an alias (*): every value is written out where it is used")
	case c == '!':
		return p.errorf(ErrTag, "found a tag (!): the type of a value comes from its field and nothing else")
	case c == '{' && !strings.HasPrefix(rest, "{}"):
		return p.errorf(ErrFlowMapping, `found a flow mapping: the only one allowed is the empty mapping, written "{}"`)
	case c == '{' || c == '[':
		return p.errorf(ErrSyntax, "found %s where a key should be: a value starts on the line of its key", p.found())
	case p.dash():
		return p.errorf(ErrSyntax, "found a sequence entry where a key should be")
	}
	return p.errorf(ErrKey, `found %s where a key should start: a key starts with a lowercase letter or "_"`, p.found())
}

// keyAhead reports whether a key and its ":" are at the cursor, so that a
// mapping starts here. It moves nothing.
func (p *parser) keyAhead() bool {
	i := p.off
	if !keyStart(p.peek()) {
		return false
	}
	for i < len(p.text) && keyChar(p.text[i]) {
		i++
	}
	return i < len(p.text) && p.text[i] == ':' && p.blank(i+1)
}

// block reads the block mapping or block sequence that starts on the current
// line, at its indentation. A scalar or a flow collection alone on that line
// is a value written on the line after its key or its "-", which YAML allows
// and the profile does not.
func (p *parser) block(depth int) (*Node, error) {
	switch c := p.peek(); {
	case p.dash():
		return p.sequence(p.indent, depth, false)
	case (unquotedChar(c) || c == '[' || c == '~') && !p.keyAhead() && !strings.Contains(p.text[p.off:], ": ") && !strings.HasSuffix(p.text, ":"):
		return nil, p.errorf(ErrSyntax, `found a value on the line after its key or its "-": a scalar, a flow sequence, [] and {} start on the line of their key or "-"`)
	}
	return p.mapping(p.indent, depth)
}

// sequence reads a block sequence whose "-" are at byte indent of their
// lines. The cursor is on the first "-", which need not be at the start of
// its line: in "- - x" the inner sequence starts after the first "-".
//
// inKeyColumn says that the sequence is the value of a key in the same
// column. Such a sequence ends at the next line in that column that does not
// start with "-": it is the next key of the mapping. For any other sequence
// that line is an error.
func (p *parser) sequence(indent, depth int, inKeyColumn bool) (*Node, error) {
	if depth > MaxDepth {
		return nil, p.errorf(ErrDepth, "a sequence %d deep: collections nest at most %d deep", depth, MaxDepth)
	}
	node := &Node{Kind: Sequence, Line: p.n + 1, Column: p.column()}
	for {
		line, column := p.n+1, p.column()
		p.off++ // the "-"
		p.skipSpaces()
		var item *Node
		var err error
		switch {
		case p.lineIsOver():
			// Nothing on the line of the "-": the value is the block below.
			p.nextLine()
			if p.indent > indent {
				item, err = p.block(depth + 1)
			} else {
				err = errorAt(line, column, ErrNull, `this "-" has nothing after it, which is a null`)
			}
		case p.dash():
			item, err = p.sequence(p.off, depth+1, false)
		case p.keyAhead():
			item, err = p.mapping(p.off, depth+1)
		default:
			item, err = p.inline(afterDash, depth+1)
			if err == nil {
				err = p.endLine(item)
			}
		}
		if err != nil {
			return nil, err
		}
		node.Items = append(node.Items, item)

		switch {
		case p.indent < indent:
			return node, nil
		case p.indent > indent:
			return nil, p.tooDeep(indent, item, line)
		case p.dash():
			// The next entry.
		case inKeyColumn:
			return node, nil
		default:
			return nil, p.errorf(ErrSyntax, `found %s where the "-" of the next sequence entry should be`, p.found())
		}
	}
}

// place says where a value on a line is: after the ":" of a key, after the
// "-" of a block sequence, or inside a flow sequence.
type place int

const (
	afterKey place = iota
	afterDash
	inFlow
)

// inline reads the value at the cursor, which is on the line of its key or of
// its "-": a scalar, a flow sequence or "{}". Inside a flow sequence only a
// scalar is allowed. It leaves the cursor after the value.
func (p *parser) inline(where place, depth int) (*Node, error) {
	rest := p.text[p.off:]
	switch c := rest[0]; {
	case c == '"' || c == '\'':
		node, err := p.quoted()
		if err == nil && where == afterDash && p.colonAhead() {
			return nil, errorAt(node.Line, node.Column, ErrQuotedKey, "found a key in quotes: a key is written without quotes")
		}
		return node, err
	case (c == '[' || strings.HasPrefix(rest, "{}")) && where == inFlow:
		return nil, p.errorf(ErrFlowSequence, "found %s inside a flow sequence: a flow sequence holds scalars only", p.found())
	case c == '{' && !strings.HasPrefix(rest, "{}"):
		return nil, p.errorf(ErrFlowMapping, `found a flow mapping: the only one allowed is the empty mapping, written "{}"`)
	case c == '[' || c == '{':
		if depth > MaxDepth {
			return nil, p.errorf(ErrDepth, "a collection %d deep: collections nest at most %d deep", depth, MaxDepth)
		}
		if c == '[' {
			return p.flowSequence()
		}
		node := &Node{Kind: Mapping, Flow: true, Line: p.n + 1, Column: p.column()}
		p.off += len("{}")
		return node, nil
	case c == '~' && (len(rest) == 1 || !unquotedChar(rest[1])):
		return nil, p.errorf(ErrNull, `found "~", which YAML reads as a null: an empty list is written [] and an empty mapping {}, and a string "~" is written in quotes`)
	case c == '&':
		return nil, p.errorf(ErrAnchor, "found an anchor (&): every value is written out where it is used")
	case c == '*':
		return nil, p.errorf(ErrAlias, "found an alias (*): every value is written out where it is used")
	case c == '!':
		return nil, p.errorf(ErrTag, "found a tag (!): the type of a value comes from its field and nothing else")
	case (c == '|' || c == '>') && where != inFlow:
		return nil, p.errorf(ErrBlockScalar, "found a block scalar (%s): a value is written on one line", p.found())
	case c == '?' && p.blank(p.off+1):
		return nil, p.errorf(ErrComplexKey, `found "?", which starts a complex key: a key is written as plain text before its ":"`)
	case where == afterDash && strings.HasPrefix(rest, "<<:"):
		return nil, p.errorf(ErrMergeKey, `found the merge key "<<": every mapping is written out in full`)
	}
	return p.unquoted(where)
}

// colonAhead reports whether what follows the cursor, after any spaces, is
// the ":" of a mapping entry. It moves nothing.
func (p *parser) colonAhead() bool {
	i := p.off
	for i < len(p.text) && p.text[i] == ' ' {
		i++
	}
	return i < len(p.text) && p.text[i] == ':' && p.blank(i+1)
}

// unquotedChar says what an unquoted scalar is made of: the characters of
// ^[A-Za-z0-9_./:@-]+$. Every unquoted value that a field type of C1 accepts
// is made of these: digits, true and false, a timestamp, a duration, and a
// string that matches ^[A-Za-z/_][A-Za-z0-9_./:@-]*$.
func unquotedChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '_' || c == '.' || c == '/' || c == ':' || c == '@' || c == '-'
}

// unquoted reads an unquoted scalar at the cursor. It is one run of the
// characters of unquotedChar that does not start with "-", ":" or "@" and does
// not end with ":". To YAML such a run is a plain scalar wherever a value may
// be, with that text; the three starts and the ending are where YAML could
// read an indicator.
func (p *parser) unquoted(where place) (*Node, error) {
	node := &Node{Kind: Scalar, Style: Unquoted, Line: p.n + 1, Column: p.column()}
	start := p.off
	switch c := p.peek(); {
	case where == afterKey && p.dash():
		return nil, p.errorf(ErrSyntax, "found a sequence entry on the line of its key: a block sequence starts on the line after its key")
	case !unquotedChar(c) || c == '-' || c == ':' || c == '@':
		return nil, p.errorf(ErrUnquoted, `found %s where a value should start: an unquoted value starts with a letter, a digit, "_", "." or "/", and any other value is written in quotes`, p.found())
	}
	for unquotedChar(p.peek()) {
		p.off++
	}
	node.Text = p.text[start:p.off]

	switch c := p.peek(); {
	case c != 0 && c != ' ' && !(where == inFlow && (c == ',' || c == ']')):
		return nil, p.errorf(ErrUnquoted, `found %s in an unquoted value: it holds only letters, digits and "_", ".", "/", ":", "@", "-", and any other value is written in quotes`, p.found())
	case !strings.HasSuffix(node.Text, ":"):
		if err := plainForm(node); err != nil {
			return nil, err
		}
		return node, nil
	}
	// A ":" before a space or the end is the ":" of a mapping entry.
	p.off--
	key := quote(node.Text[:len(node.Text)-1])
	switch where {
	case inFlow:
		return nil, p.errorf(ErrFlowMapping, "found a mapping entry, with the key %s, inside a flow sequence: a flow sequence holds scalars only", key)
	case afterDash:
		return nil, errorAt(node.Line, node.Column, ErrKey, `found the key %s: a key is written in lowercase letters, digits, "_" and "-", and starts with a letter or "_"`, key)
	}
	return nil, p.errorf(ErrSyntax, "found a second key, %s, on the line of a key: a mapping inside a mapping starts on the line after its key", key)
}

// quoted reads a single-quoted or double-quoted scalar at the cursor, which
// is on its opening quote. The scalar ends on the line it starts on.
//
// Between single quotes every character stands for itself, and there is no
// way to write a "'". Between double quotes `\"` is a `"` and `\\` is a `\`,
// and a `\` before anything else is an error.
func (p *parser) quoted() (*Node, error) {
	node := &Node{Kind: Scalar, Style: SingleQuoted, Line: p.n + 1, Column: p.column()}
	mark := p.text[p.off]
	if mark == '"' {
		node.Style = DoubleQuoted
	}
	p.off++
	var text strings.Builder // what is before from, once an escape has been undone
	from := p.off
	for {
		switch c := p.peek(); {
		case c == 0:
			return nil, errorAt(node.Line, node.Column, ErrMultiline, "this quoted value does not end on its line: a value is written on one line")
		case c == mark && mark == '\'' && p.off+1 < len(p.text) && p.text[p.off+1] == '\'':
			return nil, p.errorf(ErrEscape, `found "''" in a single-quoted value: a value with a "'" in it is written in double quotes`)
		case c == mark:
			text.WriteString(p.text[from:p.off])
			node.Text = text.String()
			p.off++
			return node, nil
		case c == '\\' && mark == '"':
			text.WriteString(p.text[from:p.off])
			p.off++
			if c := p.peek(); c != '"' && c != '\\' {
				found := p.found()
				p.off--
				return nil, p.errorf(ErrEscape, `found a "\" before %s in a double-quoted value: the escapes are \" and \\ and there is no other`, found)
			}
			text.WriteByte(p.peek())
			p.off++
			from = p.off
		default:
			if c&0xc0 == 0x80 {
				p.wide++
			}
			p.off++
		}
	}
}

// flowSequence reads a flow sequence of scalars at the cursor, which is on
// its "[". The sequence ends on the line it starts on.
func (p *parser) flowSequence() (*Node, error) {
	node := &Node{Kind: Sequence, Flow: true, Line: p.n + 1, Column: p.column()}
	p.off++
	if p.peek() == ']' {
		p.off++
		return node, nil
	}
	for {
		p.skipSpaces()
		switch c := p.peek(); {
		case p.lineIsOver():
			return nil, errorAt(node.Line, node.Column, ErrMultiline, `this flow sequence does not end on its line: it is written on one line, from "[" to "]"`)
		case c == ']' && len(node.Items) == 0:
			return nil, p.errorf(ErrFlowSequence, `found spaces between "[" and "]": the empty sequence is written "[]"`)
		case c == ']':
			return nil, p.errorf(ErrFlowSequence, `found "]" after a comma: the last scalar of a flow sequence has no comma after it`)
		case c == ',':
			return nil, p.errorf(ErrFlowSequence, `found "," where a scalar should be`)
		}
		item, err := p.inline(inFlow, 0)
		if err != nil {
			return nil, err
		}
		node.Items = append(node.Items, item)

		p.skipSpaces()
		switch c := p.peek(); {
		case c == ',':
			p.off++
		case c == ']':
			p.off++
			return node, nil
		case p.lineIsOver():
			return nil, errorAt(node.Line, node.Column, ErrMultiline, `this flow sequence does not end on its line: it is written on one line, from "[" to "]"`)
		case c == ':':
			return nil, p.errorf(ErrFlowMapping, "found a mapping entry inside a flow sequence: a flow sequence holds scalars only")
		default:
			return nil, p.errorf(ErrFlowSequence, `found %s where "," or "]" should be`, p.found())
		}
	}
}
