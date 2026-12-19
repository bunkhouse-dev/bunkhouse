// Package yamlprofile reads the YAML policy files of a policy directory. It
// carries out the "YAML profile" of C1 (docs/contracts/C1-policy-repo.md) and
// the file rules of C1's "Conventions". Secret files follow another profile
// and are not read here.
//
// It is CLI-only, like everything under internal/policy: the host agent never
// reads YAML.
//
// # Why not a YAML library
//
// C1 gives one narrow profile "so that two loaders cannot read the same file
// in two ways", and what the tools derive from these files is what admins
// sign. So the files are read by a parser written for the profile. It refuses
// whatever it does not recognise, it never guesses, and no third-party parser
// is linked into the tool.
//
// A YAML library is used in this package's tests only, as a referee: every
// input that Parse accepts, the library must read as the same tree, with the
// same keys in the same order and the same scalar text.
//
// # What Parse accepts
//
// C1 names the constructs. Where it leaves the exact form open, this package
// takes the narrowest form that covers C1's own examples and every value C1
// allows. Each item below that C1 does not state is marked (choice).
//
// The file:
//
//   - UTF-8 with no byte order mark, LF line endings and a final newline.
//   - (choice) No tab and no other control character anywhere, comments
//     included: nothing in U+0000 to U+001F but the line feed, and nothing in
//     U+007F to U+009F. No U+2028, U+2029, U+202A to U+202E, U+2066 to U+2069,
//     U+FEFF, U+FFFE or U+FFFF either. These are the characters C1 keeps out
//     of a display name, plus the two that YAML does not allow, and the rule
//     covers comments because a YAML reader may take some of them for a line
//     break and a person may be shown the line in another order than it is
//     read in.
//   - Characters outside printable ASCII appear in comments and in quoted
//     scalars only.
//   - (choice) One document with no "---" or "..." marker and no "%"
//     directive. It is a block mapping with at least one key, and its keys
//     start in column 1.
//
// Structure:
//
//   - A block mapping: each entry is a key, a ":" and a value. The value is
//     on the line of its key, after at least one space, or it is a block
//     mapping or block sequence on the lines that follow. Nothing after the
//     ":" and no block below is a null, which is an error.
//   - A block sequence: each entry is a "-", at least one space and a value.
//     The value is on that line, or it is a block on the lines that follow.
//     On that line it may also be the first entry of a mapping or of another
//     sequence, as in "- name: x" and "- - x".
//   - Indentation is spaces. The entries of one block start in the same
//     column. A block is indented deeper than the key or the "-" it belongs
//     to, except that a sequence may start in the column of its key, as YAML
//     allows.
//   - A flow sequence of scalars, on one line: "[a, b]". Spaces may follow
//     the "[", surround a "," and precede the "]". (choice) No comma after
//     the last scalar.
//   - The empty sequence and the empty mapping are written "[]" and "{}",
//     (choice) with nothing between the brackets.
//   - Comments: a "#" that starts a line, after any indentation, or that
//     follows a value, a key's ":" or a "-" after at least one space. Blank
//     lines and spaces at the end of a line are allowed.
//   - (choice) Every scalar and every flow sequence is on one line, and a
//     scalar or flow collection is on the line of its key or of its "-".
//   - (choice) Collections nest at most MaxDepth deep.
//
// Keys:
//
//   - A key is unquoted, and the ":" follows it with nothing between.
//     (choice) It matches ^[a-z_][a-z0-9_-]{0,62}$, which is as wide as the
//     name rules of C1 taken together and covers every key C1 names.
//   - A key is text. "no", "true", "null" and "123" are never read as
//     anything else, and the last is refused because of how it starts.
//   - No key appears twice in one mapping.
//
// Scalars (choice, all three forms):
//
//   - Unquoted: one or more of the characters A-Z a-z 0-9 _ . / : @ and -.
//     It does not start with "-", ":" or "@" and does not end with ":". So it
//     holds no space. This is every character that an unquoted integer,
//     boolean, timestamp, duration or string of C1 can hold.
//   - An unquoted scalar is also the unquoted form of a row of the table in
//     "YAML profile": ^(0|[1-9][0-9]*)$, true, false, a timestamp's shape,
//     a duration, or ^[A-Za-z/_][A-Za-z0-9_./:@-]*$ other than the nine
//     words of the String row in any letter case. Whether the value is in
//     range, and which row applies, is left to the conversion of the field.
//     So "~" and "null" are refused as nulls, "1.5" and ".inf" as floats,
//     "yes" and "True" as booleans that C1 does not allow, "010" for its
//     leading zero, and ".aws" because nothing unquoted starts with ".".
//   - Single-quoted: any characters the file may hold, between two "'". There
//     is no escape, so the value cannot hold a "'": YAML's way of writing one,
//     which is to write it twice, is refused.
//   - Double-quoted: any characters the file may hold, between two `"`. The
//     escapes are `\"` and `\\`, which is how a `"` and a `\` are written, and
//     there is no other. These are the two escapes that C1's fixed form
//     writes.
//
// Everything else is an error that names the construct and where it is:
// anchors, aliases, tags, merge keys, flow mappings other than "{}", block
// scalars, nulls, floats, complex and quoted keys, document markers,
// directives, a second document, and whatever else the reader does not
// recognise.
//
// # Field types
//
// Parse does not decide what a scalar is. It keeps the text and how it was
// quoted. Integer, Boolean, Timestamp, Duration, String and Text convert a
// scalar by the type of its field, each accepting what its row of the table in
// "YAML profile" says. They take any Node, so they also refuse, for a tree
// built by hand, what Parse refuses already.
//
// Schema checks the rule that "schema: 1" is the first key of a file that
// people own.
//
// # What is left to the caller
//
// Which keys a file has, the rule a name follows, references between files
// and the fixed form of the files that tools own. The caller gets what it
// needs for those: every key and every node with its line and column, the
// order of the entries, and whether a collection was written in flow style.
//
// # Errors
//
// Every error is an *Error with a line, a column and one of the Err values,
// which errors.Is finds. Text copied from the file into a message is cut
// short, put in quotes and escaped down to printable ASCII, so a file cannot
// put a line of its own into a log.
package yamlprofile
