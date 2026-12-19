// Package signer is how the signing tools get an admin signature: one small
// interface, with each way of signing a backend in its own package below
// this one. sshkeygen runs `ssh-keygen -Y sign` on the admin's machine, and
// signertest signs with whatever a test gives it.
//
// C2, "Admin signatures": "An admin signature is an OpenSSH signature
// (SSHSIG), made on the admin's laptop with ssh-keygen -Y sign. The message
// is the payload bytes and the namespace is the object's domain." The tools
// never hold an admin's private key: a backend hands the payload to
// something that does, and gets the signature back.
//
// A backend's signature is not trusted. The caller checks it with
// sshsig.Verify, as a host would, before it writes it anywhere.
package signer

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"bunkhouse.io/internal/signing/sshsig"
)

// A Signer makes admin signatures with one key.
type Signer interface {
	// Key returns the public half of the key that signs.
	Key() *sshsig.PublicKey

	// Sign signs message in namespace and returns the raw SSHSIG blob:
	// C2's "the content between the armor lines with the line breaks
	// removed", decoded. A security key may wait for a touch here.
	Sign(ctx context.Context, namespace string, message []byte) ([]byte, error)
}

// The armor lines around an SSHSIG blob, as ssh-keygen writes them.
const (
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
)

// ErrArmor: the text is not one armored SSHSIG blob.
var ErrArmor = errors.New("signer: not an armored SSH signature")

// Unarmor returns the raw blob of an armored signature: the base64 between
// the armor lines, with the line breaks removed, decoded. Nothing may come
// before the first line or after the last but a final newline.
func Unarmor(text []byte) ([]byte, error) {
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	if len(lines) < 3 || lines[0] != armorBegin || lines[len(lines)-1] != armorEnd {
		return nil, fmt.Errorf("%w: the text does not start with %s and end with %s", ErrArmor, armorBegin, armorEnd)
	}
	encoded := strings.Join(lines[1:len(lines)-1], "")
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(blob) != encoded {
		return nil, fmt.Errorf("%w: what is between the armor lines is not base64", ErrArmor)
	}
	if !bytes.HasPrefix(blob, []byte("SSHSIG")) {
		return nil, fmt.Errorf("%w: the blob does not start with SSHSIG", ErrArmor)
	}
	return blob, nil
}

// ParseKeyLine reads the public key on a line of a .pub file, "type base64
// [comment]", and drops the comment. C2, Encodings: the tools "parse the key
// in the same way, drop the comment".
func ParseKeyLine(line string) (*sshsig.PublicKey, string, error) {
	fields := strings.SplitN(strings.TrimSpace(line), " ", 3)
	if len(fields) < 2 {
		return nil, "", fmt.Errorf("%q is not a key line: the type, one space and the key", line)
	}
	key, err := sshsig.ParsePublicKey(fields[0] + " " + fields[1])
	if err != nil {
		return nil, "", err
	}
	comment := ""
	if len(fields) == 3 {
		comment = fields[2]
	}
	return key, comment, nil
}
