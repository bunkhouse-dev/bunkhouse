// Package hujson reads Tailscale's policy file format: JSON with comments
// and trailing commas (HuJSON). It is a small tolerant reader, enough to
// check a policy file and to find where things are in one; it never
// writes one.
//
// Standardize turns the text into standard JSON by blanking every comment
// and every trailing comma with spaces, so that offsets and line numbers in
// the result are those of the input. Unmarshal does that and decodes the
// result with encoding/json. Scan splits the text into tokens with their
// offsets, comments included, for a caller that changes one part of a
// file and keeps every other byte.
package hujson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Standardize returns data as standard JSON: each // and /* */ comment,
// and each comma that comes last in an object or array, replaced with
// spaces. Newlines inside a block comment are kept. It does not check the
// rest of the JSON; decoding the result does.
func Standardize(data []byte) ([]byte, error) {
	out := bytes.Clone(data)
	// last is the offset of the last byte that is not white space or part
	// of a comment, or -1 at the start; a comma there is blanked when a
	// closing bracket follows it.
	last := -1
	for i := 0; i < len(out); i++ {
		switch c := out[i]; c {
		case '"':
			end, ok := stringEnd(out, i)
			if !ok {
				return nil, fmt.Errorf("line %d: a string is not closed", line(data, i))
			}
			i, last = end, end
		case '/':
			switch {
			case i+1 < len(out) && out[i+1] == '/':
				for i < len(out) && out[i] != '\n' {
					out[i] = ' '
					i++
				}
				i-- // the newline, if any, is handled as white space
			case i+1 < len(out) && out[i+1] == '*':
				start := i
				out[i], out[i+1] = ' ', ' '
				i += 2
				for {
					if i+1 >= len(out) {
						return nil, fmt.Errorf("line %d: a /* comment is not closed", line(data, start))
					}
					if out[i] == '*' && out[i+1] == '/' {
						out[i], out[i+1] = ' ', ' '
						i++
						break
					}
					if out[i] != '\n' {
						out[i] = ' '
					}
					i++
				}
			default:
				return nil, fmt.Errorf("line %d: a / that starts no comment", line(data, i))
			}
		case ' ', '\t', '\r', '\n':
		case ',':
			if last < 0 || bytes.IndexByte([]byte("[{,:"), out[last]) >= 0 {
				return nil, fmt.Errorf("line %d: a comma with no value before it", line(data, i))
			}
			last = i
		case '}', ']':
			if last >= 0 && out[last] == ',' {
				out[last] = ' '
			}
			last = i
		default:
			last = i
		}
	}
	return out, nil
}

// stringEnd returns the offset of the quote that closes the string that
// starts at the quote at start.
func stringEnd(b []byte, start int) (int, bool) {
	for i := start + 1; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i, true
		}
	}
	return 0, false
}

// line returns the 1-based line of the offset.
func line(data []byte, off int) int {
	return bytes.Count(data[:max(0, min(off, len(data)))], []byte("\n")) + 1
}

// Unmarshal decodes HuJSON into v, as encoding/json decodes JSON. An error
// names the line it was found on.
func Unmarshal(data []byte, v any) error {
	std, err := Standardize(data)
	if err != nil {
		return err
	}
	err = json.Unmarshal(std, v)
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &syntax):
		return fmt.Errorf("line %d: %v", line(data, int(syntax.Offset)-1), err)
	case errors.As(err, &typ):
		return fmt.Errorf("line %d: %v", line(data, int(typ.Offset)-1), err)
	}
	return err
}
