package hujson

import "fmt"

// Kind is the kind of a token.
type Kind int

// The kinds of token.
const (
	// LineComment is a // comment, up to the end of its line, without the
	// newline.
	LineComment Kind = iota
	// BlockComment is a /* */ comment.
	BlockComment
	// String is a quoted string, quotes included.
	String
	// Punct is one of { } [ ] : and ,.
	Punct
	// Literal is a number, true, false or null: a run of bytes that are
	// none of the others and not white space.
	Literal
)

// Token is one token of a HuJSON text: data[Start:End].
type Token struct {
	Kind       Kind
	Start, End int
}

// Comment reports whether the token is a comment.
func (t Token) Comment() bool { return t.Kind == LineComment || t.Kind == BlockComment }

// Scan splits data into tokens, in order, leaving out white space. Like
// Standardize it does not check the JSON grammar; decoding does. Brackets
// that do not pair up are an error.
func Scan(data []byte) ([]Token, error) {
	var toks []Token
	var open []byte
	for i := 0; i < len(data); i++ {
		switch c := data[i]; c {
		case ' ', '\t', '\r', '\n':
		case '"':
			end, ok := stringEnd(data, i)
			if !ok {
				return nil, fmt.Errorf("line %d: a string is not closed", line(data, i))
			}
			toks = append(toks, Token{String, i, end + 1})
			i = end
		case '/':
			switch {
			case i+1 < len(data) && data[i+1] == '/':
				start := i
				for i < len(data) && data[i] != '\n' {
					i++
				}
				end := i
				if end > start && data[end-1] == '\r' {
					end--
				}
				toks = append(toks, Token{LineComment, start, end})
				i--
			case i+1 < len(data) && data[i+1] == '*':
				start := i
				for i += 2; ; i++ {
					if i+1 >= len(data) {
						return nil, fmt.Errorf("line %d: a /* comment is not closed", line(data, start))
					}
					if data[i] == '*' && data[i+1] == '/' {
						break
					}
				}
				i++
				toks = append(toks, Token{BlockComment, start, i + 1})
			default:
				return nil, fmt.Errorf("line %d: a / that starts no comment", line(data, i))
			}
		case '{', '[':
			open = append(open, c)
			toks = append(toks, Token{Punct, i, i + 1})
		case '}', ']':
			want := byte('{')
			if c == ']' {
				want = '['
			}
			if len(open) == 0 || open[len(open)-1] != want {
				return nil, fmt.Errorf("line %d: a %c that closes nothing open", line(data, i), c)
			}
			open = open[:len(open)-1]
			toks = append(toks, Token{Punct, i, i + 1})
		case ':', ',':
			toks = append(toks, Token{Punct, i, i + 1})
		default:
			start := i
			for i < len(data) && !literalEnd(data[i]) {
				i++
			}
			toks = append(toks, Token{Literal, start, i})
			i--
		}
	}
	if len(open) > 0 {
		return nil, fmt.Errorf("line %d: a %c is not closed", line(data, len(data)), open[len(open)-1])
	}
	return toks, nil
}

// literalEnd reports whether c ends a literal.
func literalEnd(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '"', '/', '{', '}', '[', ']', ':', ',':
		return true
	}
	return false
}
