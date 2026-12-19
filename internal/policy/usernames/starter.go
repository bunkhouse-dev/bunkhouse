package usernames

import _ "embed"

// Starter is the usernames.go that bunkhouse init writes for a team with an
// identity provider: first initial and family name, in lower case, letters
// a-z only (Ana Okafor is aokafor); on a clash more letters of the given
// name, then a number; and the email's local part, letters and digits
// only, for a name with no letters a-z.
//
//go:embed starter.go.txt
var Starter []byte
