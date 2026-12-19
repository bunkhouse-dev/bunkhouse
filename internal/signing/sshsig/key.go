package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// The four types of key that may sign policy (C2, "Encodings"): "The same
// four for admins' signing keys, or only the two sk- types when the admins
// record requires security keys". The first two are security keys.
const (
	KeyTypeEd25519SK = "sk-ssh-ed25519@openssh.com"
	KeyTypeECDSASK   = "sk-ecdsa-sha2-nistp256@openssh.com"
	KeyTypeEd25519   = "ssh-ed25519"
	KeyTypeECDSA     = "ecdsa-sha2-nistp256"
)

// MaxKey is the most characters an SSH key may have: the type, the space and
// the base64. C2, "Encodings": "An SSH key is at most 1,024 characters."
const MaxKey = 1024

// allowedType reports whether typ is one of the four types.
func allowedType(typ string) bool {
	switch typ {
	case KeyTypeEd25519SK, KeyTypeECDSASK, KeyTypeEd25519, KeyTypeECDSA:
		return true
	}
	return false
}

// The ways ParsePublicKey refuses a key. Test for them with errors.Is.
var (
	// ErrKeyType: the key is not of one of the four allowed types.
	ErrKeyType = errors.New("sshsig: key type is not sk-ssh-ed25519@openssh.com, sk-ecdsa-sha2-nistp256@openssh.com, ssh-ed25519 or ecdsa-sha2-nistp256")
	// ErrKeyForm: the string is not a type, one space and base64 that
	// encodes back to itself.
	ErrKeyForm = errors.New("sshsig: key is not a type, one space and canonical base64")
	// ErrKeyMalformed: the binary form does not parse as a key of the type
	// in front of it, or something follows the key.
	ErrKeyMalformed = errors.New("sshsig: key does not parse as the type it names")
)

// PublicKey is an admin's signing key, of one of the four allowed types. ParsePublicKey makes one. The zero value is not a key, and
// Verify refuses it.
type PublicKey struct {
	typ  string
	blob []byte // the binary form, exactly as it was given
	key  ssh.PublicKey
}

// ParsePublicKey parses a signing key in the form C2 gives a key in a payload:
// the key type, one space and the base64 of the key's binary form, with no
// comment, no options and nothing else before or after.
//
// It applies C2's rule that keys are parsed and never passed through: the
// base64 must encode back to itself, the type inside the binary form must be
// the type in front, nothing may follow the key, and the key written out
// again from its parsed form must equal the input.
func ParsePublicKey(s string) (*PublicKey, error) {
	if len(s) > MaxKey {
		return nil, fmt.Errorf("%w: it is longer than 1,024 characters", ErrKeyForm)
	}
	typ, encoded, found := strings.Cut(s, " ")
	if !found {
		return nil, fmt.Errorf("%w: no space after the type", ErrKeyForm)
	}
	if !allowedType(typ) {
		return nil, fmt.Errorf("%w: it is %s", ErrKeyType, quote(typ))
	}
	blob, ok := decodeBase64(encoded)
	if !ok {
		return nil, fmt.Errorf("%w: what follows the type is not base64 that encodes back to itself", ErrKeyForm)
	}
	// The library parses many key types and certificates. It is given only
	// a binary form that names the type in front.
	if inside, ok := algorithmOf(blob); !ok || inside != typ {
		return nil, fmt.Errorf("%w: the type inside is not %s", ErrKeyMalformed, typ)
	}
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyMalformed, err)
	}
	if key.Type() != typ || !bytes.Equal(key.Marshal(), blob) {
		return nil, fmt.Errorf("%w: written out again it differs from the input", ErrKeyMalformed)
	}
	return &PublicKey{typ: typ, blob: blob, key: key}, nil
}

// Type returns the key's type, one of the four KeyType constants.
func (k *PublicKey) Type() string {
	if k == nil {
		return ""
	}
	return k.typ
}

// String returns the key in the form ParsePublicKey takes. It equals the
// string the key was parsed from.
func (k *PublicKey) String() string {
	if k == nil || k.key == nil {
		return ""
	}
	return k.typ + " " + base64.StdEncoding.EncodeToString(k.blob)
}

// SecurityKey reports whether the key is of one of the two sk- types: a key
// on a security key, whose signatures carry the user-presence flag.
func (k *PublicKey) SecurityKey() bool {
	return k != nil && (k.typ == KeyTypeEd25519SK || k.typ == KeyTypeECDSASK)
}

// Ed25519 returns the 32 bytes of the Ed25519 point inside a key of type
// KeyTypeEd25519SK or KeyTypeEd25519, and false for a key of another type. The caller applies
// C2's rule that the point is not of small order ("Encodings"); that check
// lives in the signing package, which this package cannot import.
func (k *PublicKey) Ed25519() ([]byte, bool) {
	if k == nil || k.typ != KeyTypeEd25519SK && k.typ != KeyTypeEd25519 {
		return nil, false
	}
	point, ok := k.key.(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey)
	return []byte(point), ok
}

// Fingerprint returns the name C2 gives a key: "SHA256:" and the unpadded
// base64 of the SHA-256 of the key's binary form, as OpenSSH prints it.
func (k *PublicKey) Fingerprint() string {
	if k == nil || k.key == nil {
		return ""
	}
	sum := sha256.Sum256(k.blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// decodeBase64 decodes base64 as C2 defines it: the standard alphabet with
// padding and no line breaks, refusing any text that does not encode back to
// itself. The round trip is the check: Go's decoder by itself skips line breaks.
func decodeBase64(s string) ([]byte, bool) {
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != s {
		return nil, false
	}
	return decoded, true
}

// algorithmOf returns the first field of an SSH key in binary form, which
// names its type.
func algorithmOf(blob []byte) (string, bool) {
	var head struct {
		Algorithm string
		Rest      []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &head); err != nil {
		return "", false
	}
	return head.Algorithm, true
}

// quote returns s for an error message: quoted, so that bytes an attacker
// chose cannot forge a log line, and cut short.
func quote(s string) string {
	const most = 64
	if len(s) > most {
		return strconv.QuoteToASCII(s[:most]) + "..."
	}
	return strconv.QuoteToASCII(s)
}
