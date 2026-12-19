package yamlprofile

import (
	"bytes"
	"unicode/utf8"
)

// checkFile enforces the rules that are about the file's bytes, before
// anything is parsed. C1, "Conventions": "Policy files are UTF-8 without a
// byte order mark, with LF line endings and a final newline."
//
// It also refuses the characters that no policy file may hold (see refused),
// so the parser only ever sees lines of printable characters with no tab.
//
// The first thing wrong, in the order of the file, is the error. A missing
// final newline is the last thing in a file.
func checkFile(src []byte) error {
	if len(src) == 0 {
		return errorAt(1, 1, ErrEmpty, "the file is empty: a policy file is a mapping")
	}
	if bytes.HasPrefix(src, []byte("\ufeff")) {
		return errorAt(1, 1, ErrByteOrderMark, "the file starts with a byte order mark (U+FEFF)")
	}
	line, column := 1, 1
	for i := 0; i < len(src); {
		r, size := utf8.DecodeRune(src[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			return errorAt(line, column, ErrNotUTF8, "the byte 0x%02x is not UTF-8", src[i])
		case r == '\n':
			line, column = line+1, 0
		case r == '\r':
			return errorAt(line, column, ErrCarriageReturn, "a carriage return (U+000D): lines end with a line feed and nothing else")
		case r == '\t':
			return errorAt(line, column, ErrTab, "a tab (U+0009): a policy file is indented and spaced with spaces, and holds no tab anywhere")
		default:
			if why := refused(r); why != "" {
				return errorAt(line, column, ErrCharacter, "the character U+%04X, which is %s: a policy file holds none, in a comment or anywhere else", r, why)
			}
		}
		column++
		i += size
	}
	if src[len(src)-1] != '\n' {
		return errorAt(line, column, ErrNoFinalNewline, "the file does not end with a newline")
	}
	return nil
}

// refused says why a policy file may not hold r, or returns "" if it may.
//
// The list is the characters C1 keeps out of a display name
// ("people/people.yaml": no control character, neither of the line and
// paragraph separators, no character that changes the direction of text), and
// the three that a YAML reader would not accept or would not show: the byte
// order mark and the noncharacters U+FFFE and U+FFFF. Display names are the
// only values that may leave printable ASCII, so nothing a file may say needs
// any of them.
//
// The rule is for the whole file and not only for values. A YAML 1.1 reader
// ends a line at U+0085, U+2028 and U+2029, so one of those in a comment
// would let the rest of the comment be read as content by one program and
// not by another. A character that changes the direction of text lets a
// line be shown to a reviewer in another order than it is read in.
func refused(r rune) string {
	switch {
	case r < 0x20, 0x7f <= r && r <= 0x9f:
		return "a control character"
	case r == 0x2028 || r == 0x2029:
		return "a line or paragraph separator"
	case 0x202a <= r && r <= 0x202e, 0x2066 <= r && r <= 0x2069:
		return "a character that changes the direction of text"
	case r == 0xfeff:
		return "a byte order mark"
	case r == 0xfffe || r == 0xffff:
		return "not a character"
	}
	return ""
}
