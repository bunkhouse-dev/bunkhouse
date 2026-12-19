// Package keyfile writes and parses the keys files of C4, "The keys files":
// one per account that has accepted keys on the host, read by the key
// lookup at every login.
package keyfile

import (
	"errors"
	"strconv"
	"strings"

	"bunkhouse.io/internal/authkeys/internal/name"
)

// Dir is the directory of the keys files. An account's file is Dir, a slash
// and the account name (C4, "Rules for both kinds of file").
const Dir = "/var/lib/bunkhouse/keys"

// MaxSize is the largest keys file: 64 KiB.
const MaxSize = 64 << 10

// MaxKeys is the most keys one file holds: "1 to 16 lines, each key and one
// SSH key".
const MaxKeys = 16

// header is line 1: "the name of the format and its version". C4,
// "Versions": a reader accepts exactly the version it was built for.
const header = "bunkhouse-keys 1"

// The UIDs of accounts (C1, "Names and IDs"), which the key lookup also
// takes as its second argument.
const (
	MinUID = 10000
	MaxUID = 39999
)

// maxDeadline is the largest deadline: the largest integer C2, "Value
// rules", allows in a payload, from which C3 works deadlines out.
const maxDeadline = 1<<53 - 1

// File is the content of a keys file.
type File struct {
	Account  string // the account name, which is also the file's name
	UID      uint32
	Deadline int64 // Unix seconds; the keys are accepted while the clock is earlier
	// Keys are SSH keys as C2, "Encodings" writes them: the type, one space
	// and the base64 of the key's binary form.
	Keys []string
}

// Write returns the keys file for f, in the one form C4 allows. It refuses
// a file that Parse would refuse, and any key that CheckKey refuses.
func Write(f File) ([]byte, error) {
	if err := checkHead(f); err != nil {
		return nil, err
	}
	if len(f.Keys) < 1 || len(f.Keys) > MaxKeys {
		return nil, errors.New("keyfile: " + strconv.Itoa(len(f.Keys)) + " keys, not 1 to 16")
	}
	var b strings.Builder
	b.WriteString(header + "\naccount " + f.Account +
		"\nuid " + strconv.FormatUint(uint64(f.UID), 10) +
		"\ndeadline " + strconv.FormatInt(f.Deadline, 10) + "\n")
	for i, k := range f.Keys {
		rendered, err := CheckKey(k)
		if err != nil {
			return nil, err
		}
		if rendered != k {
			return nil, errors.New("keyfile: a key that is not in the form its parsed key gives")
		}
		for _, earlier := range f.Keys[:i] {
			if earlier == k {
				return nil, errors.New("keyfile: a key listed twice")
			}
		}
		b.WriteString("key " + k + "\n")
	}
	if b.Len() > MaxSize {
		return nil, errors.New("keyfile: larger than 64 KiB")
	}
	return []byte(b.String()), nil
}

func checkHead(f File) error {
	switch {
	case !name.Account(f.Account):
		return errors.New("keyfile: account name " + quote(f.Account) + " does not follow its pattern")
	case f.UID < MinUID || f.UID > MaxUID:
		return errors.New("keyfile: UID " + strconv.FormatUint(uint64(f.UID), 10) + " is outside 10000-39999")
	case f.Deadline < 0 || f.Deadline > maxDeadline:
		return errors.New("keyfile: deadline " + strconv.FormatInt(f.Deadline, 10) + " is outside 0 to 2^53-1")
	}
	return nil
}

// Parse reads a keys file that has exactly the form of C4, "Form": text in
// ASCII, every line ended by a line feed, no blank line, no comment, no
// space at the end of a line, nothing after the last line, and the lines in
// exactly the order of the table there.
//
// It checks that each key line is "key", one of the four types allowed for
// login keys, one space and text in the base64 alphabet. It does not decode
// the keys: that is check 5 of the key lookup, CheckKey, which comes after
// the deadline.
func Parse(b []byte) (File, error) {
	if len(b) > MaxSize {
		return File{}, errors.New("keyfile: larger than 64 KiB")
	}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return File{}, errors.New("keyfile: does not end with a line feed")
	}
	for _, c := range b {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return File{}, errors.New("keyfile: a byte that is not printable ASCII")
		}
	}
	lines := strings.Split(string(b[:len(b)-1]), "\n")
	if len(lines) < 5 {
		return File{}, errors.New("keyfile: fewer than five lines")
	}
	if len(lines) > 4+MaxKeys {
		return File{}, errors.New("keyfile: more than 16 keys")
	}
	if lines[0] != header {
		return File{}, errors.New("keyfile: line 1 is not " + strconv.Quote(header))
	}

	var f File
	var ok bool
	if f.Account, ok = strings.CutPrefix(lines[1], "account "); !ok || !name.Account(f.Account) {
		return File{}, errors.New("keyfile: line 2 is not \"account\" and an account name")
	}
	uid, prefixOK := strings.CutPrefix(lines[2], "uid ")
	if f.UID, ok = ParseUID(uid); !prefixOK || !ok {
		return File{}, errors.New("keyfile: line 3 is not \"uid\" and a UID from 10000 to 39999")
	}
	deadline, ok := strings.CutPrefix(lines[3], "deadline ")
	n, numOK := number(deadline)
	if !ok || !numOK || n > maxDeadline {
		return File{}, errors.New("keyfile: line 4 is not \"deadline\" and a time in Unix seconds")
	}
	f.Deadline = int64(n)

	for i, line := range lines[4:] {
		key, ok := strings.CutPrefix(line, "key ")
		typ, encoded, found := strings.Cut(key, " ")
		if !ok || !found || !allowedType(typ) || !base64Alphabet(encoded) {
			return File{}, errors.New("keyfile: line " + strconv.Itoa(i+5) + " is not \"key\", an allowed type, one space and base64")
		}
		for _, earlier := range f.Keys {
			if earlier == key {
				return File{}, errors.New("keyfile: line " + strconv.Itoa(i+5) + " repeats a key")
			}
		}
		f.Keys = append(f.Keys, key)
	}
	return f, nil
}

// number reads a number "with no sign and no leading zero" (C4, "Form"), up
// to 2^63-1.
func number(s string) (uint64, bool) {
	if s == "" || len(s) > 19 || (s[0] == '0' && len(s) > 1) {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + uint64(s[i]-'0')
	}
	return n, n <= 1<<63-1
}

// ParseUID reads a UID the way Parse reads the uid line, and the way the key
// lookup reads its second argument: a number with no sign and no leading
// zero, from 10000 to 39999.
func ParseUID(s string) (uint32, bool) {
	n, ok := number(s)
	if !ok || n < MinUID || n > MaxUID {
		return 0, false
	}
	return uint32(n), true
}

// base64Alphabet reports whether s is not empty and uses only the standard
// base64 alphabet and padding. Whether it decodes, and to what, is
// CheckKey's.
func base64Alphabet(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

// quote returns s quoted and cut short, for an error message.
func quote(s string) string {
	const most = 64
	if len(s) > most {
		return strconv.QuoteToASCII(s[:most]) + "..."
	}
	return strconv.QuoteToASCII(s)
}
