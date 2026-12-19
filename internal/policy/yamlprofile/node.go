package yamlprofile

// Kind says what a Node is.
type Kind int

// The kinds of Node. The zero Kind is none of them.
const (
	Mapping Kind = iota + 1
	Sequence
	Scalar
)

// Style says how a scalar was written. C1, "YAML profile": the loader "reads
// each scalar as its source text plus whether it was quoted".
type Style int

// The styles of a scalar. The zero Style is none of them, and is what a
// mapping or a sequence has.
const (
	Unquoted Style = iota + 1
	SingleQuoted
	DoubleQuoted
)

// A Node is one mapping, sequence or scalar of a file, with the place where
// it starts.
type Node struct {
	Kind Kind

	// Line and Column say where the node starts, both counting from 1. Column
	// counts characters, not bytes. A block mapping starts at its first key, a
	// block sequence at its first "-", a flow collection at its bracket and a
	// quoted scalar at its opening quote.
	Line, Column int

	// Text is a scalar's text: the source text of an unquoted scalar, and what
	// is between the quotes of a quoted one, with `\"` and `\\` undone.
	Text string

	// Style says how a scalar was quoted.
	Style Style

	// Entries are the entries of a mapping, in the order the file gives them.
	// No key appears twice.
	Entries []Entry

	// Items are the items of a sequence, in order.
	Items []*Node

	// Flow says that a mapping or a sequence was written in flow style: "{}",
	// "[]" or "[a, b]". Otherwise it is a block.
	Flow bool
}

// An Entry is one key of a mapping and its value.
type Entry struct {
	// Key is the key's text. It is never read as a number or a boolean. C1,
	// "YAML profile": "under people, the key no: is the username no".
	Key string

	// Line and Column say where the key starts, as in Node.
	Line, Column int

	// Value is never nil: a key with nothing after it is an error.
	Value *Node
}
