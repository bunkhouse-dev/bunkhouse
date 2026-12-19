package yamlprofile

import (
	"errors"
	"fmt"
	"strconv"
	"unicode/utf8"
)

// An Error is what Parse, Schema and the conversions return. The caller knows
// which file it read and adds the name.
type Error struct {
	// Line and Column say where in the file, both counting from 1. Column
	// counts characters, not bytes.
	Line, Column int

	// Kind is one of the Err values below. errors.Is finds it.
	Kind error

	// Detail says what was found and what the rule is. Text copied from the
	// file is in quotes, cut short and escaped to printable ASCII.
	Detail string
}

func (e *Error) Error() string {
	return fmt.Sprintf("line %d, column %d: %s", e.Line, e.Column, e.Detail)
}

// Unwrap returns the Kind, so that errors.Is(err, ErrNull) and the like work.
func (e *Error) Unwrap() error { return e.Kind }

// errorAt makes an Error. The arguments that come from the file go through
// quote first.
func errorAt(line, column int, kind error, format string, args ...any) *Error {
	return &Error{Line: line, Column: column, Kind: kind, Detail: fmt.Sprintf(format, args...)}
}

// The file rules of C1, "Conventions": "Policy files are UTF-8 without a byte
// order mark, with LF line endings and a final newline."
var (
	ErrNotUTF8        = errors.New("the file is not UTF-8")
	ErrByteOrderMark  = errors.New("the file starts with a byte order mark")
	ErrCarriageReturn = errors.New("a carriage return: line endings are LF")
	ErrNoFinalNewline = errors.New("the file does not end with a newline")

	// ErrTab is a tab anywhere in the file.
	ErrTab = errors.New("a tab")

	// ErrCharacter is a character that no policy file may hold: a control
	// character, a line or paragraph separator, a character that changes the
	// direction of text, a byte order mark that is not at the start, or one of
	// the two characters YAML does not allow.
	ErrCharacter = errors.New("a character that a policy file may not hold")

	// ErrEmpty is a file with no content: no bytes, or nothing but comments
	// and blank lines. To YAML that is a null.
	ErrEmpty = errors.New("the file holds no mapping")
)

// What C1, "YAML profile", lists as not allowed, and what goes with it.
var (
	ErrAnchor      = errors.New("an anchor")
	ErrAlias       = errors.New("an alias")
	ErrTag         = errors.New("a tag")
	ErrMergeKey    = errors.New("a merge key")
	ErrFlowMapping = errors.New("a flow mapping other than {}")
	ErrBlockScalar = errors.New("a block scalar")

	// ErrSecondDocument is a "---" after the document has started.
	// ErrDocumentMarker is a "---" before it, or a "..." anywhere.
	ErrSecondDocument = errors.New("a second document")
	ErrDocumentMarker = errors.New("a document marker")
	ErrDirective      = errors.New("a directive")

	// ErrNull is a key or a "-" with nothing after it, or an unquoted "~" or
	// "null" in any letter case.
	ErrNull = errors.New("a null")

	// ErrFloat is an unquoted scalar that YAML reads as a floating-point
	// number: "1.5", "1e3", ".inf".
	ErrFloat = errors.New("a float")

	// ErrComplexKey is a key written with "? ". ErrQuotedKey is a key in
	// quotes: "Mapping keys are unquoted."
	ErrComplexKey = errors.New("a complex key")
	ErrQuotedKey  = errors.New("a quoted key")

	// ErrMultiline is a scalar or a flow sequence that does not end on the
	// line it starts on.
	ErrMultiline = errors.New("a value on more than one line")

	// ErrEscape is an escape in a quoted scalar other than `\"` and `\\` in
	// double quotes.
	ErrEscape = errors.New("an escape that is not accepted")

	// ErrFlowSequence is a flow sequence that holds something other than
	// scalars, has a comma with no scalar beside it, or is empty and not
	// written "[]".
	ErrFlowSequence = errors.New("a flow sequence outside the accepted form")
)

// The form of what is allowed.
var (
	// ErrRoot is a file whose content is not a block mapping.
	ErrRoot = errors.New("the file is not a block mapping")

	// ErrKey is a key outside the accepted form.
	ErrKey          = errors.New("a key outside the accepted form")
	ErrDuplicateKey = errors.New("a key twice in one mapping")

	// ErrIndentation is a line that starts in a column where no entry of an
	// open block starts.
	ErrIndentation = errors.New("indentation that fits no block")

	// ErrUnquoted is an unquoted scalar outside the accepted form: a
	// character that is not accepted, or a text that is the unquoted form of
	// no field type.
	ErrUnquoted = errors.New("an unquoted value outside the accepted form")

	// ErrDepth is nesting deeper than MaxDepth.
	ErrDepth = errors.New("nesting too deep")

	// ErrSyntax is anything else the reader does not recognise.
	ErrSyntax = errors.New("not recognised")
)

// What the conversions and Schema refuse.
var (
	// ErrNotScalar is a mapping or a sequence where a scalar should be.
	ErrNotScalar = errors.New("not a scalar")
	ErrInteger   = errors.New("not an integer")
	ErrBoolean   = errors.New("not a boolean")
	ErrTimestamp = errors.New("not a timestamp")
	ErrDuration  = errors.New("not a duration")
	ErrSize      = errors.New("not a size")
	ErrDecimal   = errors.New("not a decimal")
	ErrString    = errors.New("not a string")

	// ErrSchema is a file whose first key is not "schema: 1".
	ErrSchema = errors.New("the first key is not schema: 1")
)

// quoteMax is how many bytes of the file's text one quotation in a message
// may hold.
const quoteMax = 40

// quote returns text from the file in the form it takes in a message: at most
// quoteMax bytes of it, in double quotes, with every character outside
// printable ASCII escaped. A message built this way is one line of printable
// ASCII whatever the file holds.
func quote(s string) string {
	if len(s) <= quoteMax {
		return strconv.QuoteToASCII(s)
	}
	cut := quoteMax
	for !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strconv.QuoteToASCII(s[:cut]) + "..."
}

// errorf makes an error at the node.
func (n *Node) errorf(kind error, format string, args ...any) *Error {
	return errorAt(n.Line, n.Column, kind, format, args...)
}
