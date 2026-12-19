package load

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/signing"
)

// line is one line of a line file, without its line feed.
type line struct {
	n    int
	text string
}

// lines splits a line file into its lines after checking the bytes. C1,
// "Conventions": "Policy files are UTF-8 without a byte order mark, with LF
// line endings and a final newline." The characters a YAML policy file may
// not hold (yamlprofile) are refused here too, the tab among them, so that a
// line reads the same to every tool and to a reviewer. A file of no bytes has
// no lines and is accepted: it is a line file with nothing in it.
func lines(r *Report, path string, data []byte) ([]line, bool) {
	if bytes.HasPrefix(data, []byte("\ufeff")) {
		r.Block(1, Pos{File: path, Line: 1, Column: 1}, "the file starts with a byte order mark (U+FEFF)")
		return nil, false
	}
	var out []line
	for i, text := range strings.SplitAfter(string(data), "\n") {
		if text == "" {
			break
		}
		at := Pos{File: path, Line: i + 1, Column: 1}
		body, ended := strings.CutSuffix(text, "\n")
		if !utf8.ValidString(body) {
			r.Block(1, at, "the line is not UTF-8")
			return nil, false
		}
		for col, c := range []rune(body) {
			if why := refusedRune(c); why != "" {
				at.Column = col + 1
				r.Block(1, at, "the character U+%04X, which is %s: a policy file holds none", c, why)
				return nil, false
			}
		}
		if !ended {
			at.Column = utf8.RuneCountInString(body) + 1
			r.Block(1, at, "the file does not end with a newline")
			return nil, false
		}
		out = append(out, line{n: i + 1, text: body})
	}
	return out, true
}

// refusedRune says why a policy file may not hold c, or returns "". It is
// the list yamlprofile keeps for YAML files: the characters C1 keeps out of
// a display name, the tab, the carriage return, the byte order mark and the
// two noncharacters U+FFFE and U+FFFF.
func refusedRune(c rune) string {
	switch {
	case c == '\t':
		return "a tab"
	case c == '\r':
		return "a carriage return: line endings are LF"
	case c < 0x20, 0x7f <= c && c <= 0x9f:
		return "a control character"
	case c == 0x2028 || c == 0x2029:
		return "a line or paragraph separator"
	case 0x202a <= c && c <= 0x202e, 0x2066 <= c && c <= 0x2069:
		return "a character that changes the direction of text"
	case c == 0xfeff:
		return "a byte order mark"
	case c == 0xfffe || c == 0xffff:
		return "not a character"
	}
	return ""
}

// The four key types allowed for login keys and admins' keys. C1,
// "people/keys/": "Allowed types: sk-ssh-ed25519@openssh.com,
// sk-ecdsa-sha2-nistp256@openssh.com, ssh-ed25519, ecdsa-sha2-nistp256. No
// RSA."
const (
	KeyTypeEd25519SK = "sk-ssh-ed25519@openssh.com"
	KeyTypeECDSASK   = "sk-ecdsa-sha2-nistp256@openssh.com"
	KeyTypeEd25519   = "ssh-ed25519"
	KeyTypeECDSA     = "ecdsa-sha2-nistp256"
)

var keyTypes = []string{KeyTypeEd25519SK, KeyTypeECDSASK, KeyTypeEd25519, KeyTypeECDSA}

// MaxKey is the most characters an SSH key may have: the type, the space and
// the base64, without the comment. C1, "people/keys/", and C2, "Encodings":
// "An SSH key is at most 1,024 characters."
const MaxKey = 1024

// SecurityKey reports whether a key type is one of the two sk- types, the
// only ones allowed when admins.yaml says require_security_keys: true.
func SecurityKey(keyType string) bool {
	return keyType == KeyTypeEd25519SK || keyType == KeyTypeECDSASK
}

// parseKey parses a key line: "type base64 [comment]", no options field. C1,
// "people/keys/": "Tools parse the first two fields of every key line and
// write the key out again from the parsed form (C2). A line whose key does
// not survive that is an error. The comment is dropped."
//
// C2, "Encodings", gives the parse: the base64 encodes back to itself, the
// type inside the binary form is the type in front, nothing follows the key,
// and the key written out again equals the input. An Ed25519 key, plain or
// in a security key, is not a point of small order.
//
// The fields are separated by one space, and a comment, when there is one,
// is not empty. It returns a message saying what is wrong, or "".
func parseKey(s string) (SSHKey, string) {
	typ, rest, found := strings.Cut(s, " ")
	if !slices.Contains(keyTypes, typ) {
		if strings.Contains(typ, "=") || strings.Contains(typ, ",") {
			return SSHKey{}, fmt.Sprintf("the key line starts with %s, which looks like an options field: a key line is the type, the key and an optional comment, with no options", Quote(typ))
		}
		return SSHKey{}, fmt.Sprintf("the key type is %s: the allowed types are %s, and RSA is not allowed", Quote(typ), strings.Join(keyTypes, ", "))
	}
	if !found {
		return SSHKey{}, "the key line has a type and no key"
	}
	encoded, comment, hasComment := strings.Cut(rest, " ")
	if hasComment && comment == "" {
		return SSHKey{}, "the key line ends with a space: a comment follows the key after one space and is not empty"
	}
	if n := len(typ) + 1 + len(encoded); n > MaxKey {
		return SSHKey{}, fmt.Sprintf("the key is %d characters, type and base64 together: at most 1,024 are allowed. A security key's application string makes it long; use one with a short application, such as ssh:", n)
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(blob) != encoded {
		return SSHKey{}, "the key is not base64 that encodes back to itself, with padding: the fields of a key line are separated by one space"
	}
	var head struct {
		Algorithm string
		Key       []byte
		Rest      []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &head); err != nil || head.Algorithm != typ {
		return SSHKey{}, fmt.Sprintf("the key does not hold a key of the type %s in front of it", typ)
	}
	key, err := ssh.ParsePublicKey(blob)
	if err != nil || key.Type() != typ || !bytes.Equal(key.Marshal(), blob) {
		return SSHKey{}, fmt.Sprintf("the key does not parse as a %s key, or something follows it", typ)
	}
	if typ == KeyTypeEd25519 || typ == KeyTypeEd25519SK {
		// ssh.ParsePublicKey has checked that the key is 32 bytes.
		if _, err := signing.ParseEd25519Key(base64.StdEncoding.EncodeToString(head.Key)); err != nil {
			return SSHKey{}, "the Ed25519 key is a point of small order, under which anyone can sign"
		}
	}
	return SSHKey{Type: typ, Blob: blob}, ""
}

// ParseKeyLine parses a key line as parseKey does, for the tools that write
// one: it returns the key, and a message saying what is wrong or "".
func ParseKeyLine(s string) (SSHKey, string) { return parseKey(s) }

// keyFile reads people/keys/<username>.pub. C1: "one SSH public key per
// line"; "blank lines and lines starting with # are ignored, and a key ...
// that appears on two lines of one file is an error", "whatever the
// comments say".
func keyFile(r *Report, path, user string, data []byte) (KeyFile, bool) {
	kf := KeyFile{Pos: Pos{File: path}, Username: user}
	ls, ok := lines(r, path, data)
	if !ok {
		return kf, false
	}
	seen := map[string]int{}
	ok = true
	for _, l := range ls {
		if l.text == "" || strings.HasPrefix(l.text, "#") {
			continue
		}
		at := Pos{File: path, Line: l.n, Column: 1}
		key, problem := parseKey(l.text)
		if problem != "" {
			r.Block(1, at, "%s", problem)
			ok = false
			continue
		}
		key.Pos = at
		if first, dup := seen[key.String()]; dup {
			r.Block(1, at, "the key on this line is also on line %d: a key appears on one line of a file", first)
			ok = false
			continue
		}
		seen[key.String()] = l.n
		kf.Keys = append(kf.Keys, key)
	}
	return kf, ok
}

// ageRecipient is the form of every age recipient. C1, "people/keys/":
// "Every age recipient in the policy directory, for hosts and laptops, is a
// classic X25519 recipient".
var ageRecipient = regexp.MustCompile(`^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$`)

// recipientFile reads people/keys/<username>.age: "one age recipient per
// line", blank lines and lines starting with # ignored, no recipient on two
// lines. C1 gives a comment after a key, and not after a recipient, so a line
// is the recipient and nothing else.
func recipientFile(r *Report, path, user string, data []byte) (RecipientFile, bool) {
	rf := RecipientFile{Pos: Pos{File: path}, Username: user}
	ls, ok := lines(r, path, data)
	if !ok {
		return rf, false
	}
	seen := map[string]int{}
	ok = true
	for _, l := range ls {
		if l.text == "" || strings.HasPrefix(l.text, "#") {
			continue
		}
		at := Pos{File: path, Line: l.n, Column: 1}
		if !ageRecipient.MatchString(l.text) {
			r.Block(1, at, "%s is not an age recipient: a recipient is a classic X25519 recipient, age1 and 58 characters, alone on its line", Quote(l.text))
			ok = false
			continue
		}
		if first, dup := seen[l.text]; dup {
			r.Block(1, at, "the recipient on this line is also on line %d: a recipient appears on one line of a file", first)
			ok = false
			continue
		}
		seen[l.text] = l.n
		rf.Recipients = append(rf.Recipients, Value[string]{Pos: at, V: l.text})
	}
	return rf, ok
}

// encodeBase64 is standard base64 with padding, C2's "Base64".
func encodeBase64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
