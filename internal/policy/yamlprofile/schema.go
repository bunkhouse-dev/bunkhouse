package yamlprofile

// Schema checks the rule of C1, "YAML profile": "In a file that people own,
// schema: 1 is the first key. Comments and blank lines may come before it."
// root is what Parse returned, which has already skipped the comments and
// blank lines.
//
// The value is an integer by the Integer row, so "1" in quotes, 01 and 1.0
// are refused. A file with another number is refused with the number in the
// message: it was written for another version of the tools.
//
// The files that tools own also start with schema: 1, as "the literal first
// line" of their fixed form. That is a rule about bytes and is checked where
// those files are rendered again.
func Schema(root *Node) error {
	if root.Kind != Mapping || len(root.Entries) == 0 {
		return root.errorf(ErrSchema, "the file has no first key: the first key of a policy file is schema, with the value 1")
	}
	first := root.Entries[0]
	if first.Key != "schema" {
		return errorAt(first.Line, first.Column, ErrSchema, "the first key is %s: the first key of a policy file is schema, with the value 1", quote(first.Key))
	}
	version, err := integer(first.Value)
	switch {
	case err != nil:
		return first.Value.errorf(ErrSchema, "the value of schema is not the integer 1: %s", err.Detail)
	case version != 1:
		return first.Value.errorf(ErrSchema, "the file says schema: %d, and this version of the tools reads schema: 1 only", version)
	}
	return nil
}
