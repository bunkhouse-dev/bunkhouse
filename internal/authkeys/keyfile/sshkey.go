package keyfile

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
)

// The four types allowed for login keys (C2, "Encodings").
const (
	TypeEd25519SK = "sk-ssh-ed25519@openssh.com"
	TypeECDSASK   = "sk-ecdsa-sha2-nistp256@openssh.com"
	TypeEd25519   = "ssh-ed25519"
	TypeECDSA     = "ecdsa-sha2-nistp256"
)

// MaxKey is the most characters an SSH key may have: the type, the space and
// the base64. C2, "Encodings": "An SSH key is at most 1,024 characters."
const MaxKey = 1024

func allowedType(t string) bool {
	switch t {
	case TypeEd25519SK, TypeECDSASK, TypeEd25519, TypeECDSA:
		return true
	}
	return false
}

// sshKey is an SSH key parsed from its binary form (RFC 8709, RFC 5656 and
// OpenSSH's PROTOCOL.u2f).
type sshKey struct {
	typ         string
	curve       string // the ECDSA types: "nistp256"
	point       []byte // the Ed25519 key, or the uncompressed ECDSA point
	application string // the sk- types
}

// CheckKey makes check 5 of the key lookup on one key: "Every key is of an
// allowed type, its base64 encodes back to itself, and the type named inside
// its binary form is the type in front." It applies C2, "Encodings", whole:
// the key is parsed, nothing may follow it, an Ed25519 key is not a point of
// small order, an ECDSA key is a point on P-256, and the key is written out
// again from what was parsed. It returns that rendering, which is the line
// for sshd and equals the input.
func CheckKey(s string) (string, error) {
	if len(s) > MaxKey {
		return "", errors.New("keyfile: a key longer than 1,024 characters")
	}
	typ, encoded, found := strings.Cut(s, " ")
	if !found || !allowedType(typ) {
		return "", errors.New("keyfile: a key that is not an allowed type and one space")
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(blob) != encoded {
		return "", errors.New("keyfile: a key whose base64 does not encode back to itself")
	}
	k, err := parseKey(blob)
	if err != nil {
		return "", err
	}
	if k.typ != typ {
		return "", errors.New("keyfile: a key whose binary form names another type")
	}
	rendered := typ + " " + base64.StdEncoding.EncodeToString(k.marshal())
	if rendered != s {
		return "", errors.New("keyfile: a key that differs from what its parsed form gives")
	}
	return rendered, nil
}

func parseKey(blob []byte) (sshKey, error) {
	var k sshKey
	r := reader{rest: blob}
	k.typ = string(r.next())
	switch k.typ {
	case TypeEd25519, TypeEd25519SK:
		k.point = r.next()
		if !r.short && (len(k.point) != 32 || smallOrder(k.point)) {
			return sshKey{}, errors.New("keyfile: an Ed25519 key that is not 32 bytes, or is a point of small order")
		}
	case TypeECDSA, TypeECDSASK:
		k.curve = string(r.next())
		k.point = r.next()
		if !r.short && k.curve != "nistp256" {
			return sshKey{}, errors.New("keyfile: an ECDSA key on a curve other than nistp256")
		}
		// NewPublicKey takes only the uncompressed form of a point on the
		// curve, other than the point at infinity.
		if _, err := ecdh.P256().NewPublicKey(k.point); !r.short && err != nil {
			return sshKey{}, errors.New("keyfile: an ECDSA key that is not a point on P-256")
		}
	default:
		return sshKey{}, errors.New("keyfile: a key whose binary form names a type not allowed for logins")
	}
	if k.typ == TypeEd25519SK || k.typ == TypeECDSASK {
		k.application = string(r.next())
	}
	if r.short {
		return sshKey{}, errors.New("keyfile: a key whose binary form is cut short")
	}
	if len(r.rest) != 0 {
		return sshKey{}, errors.New("keyfile: something follows the key in its binary form")
	}
	return k, nil
}

// marshal writes the key's binary form from its parsed fields.
func (k sshKey) marshal() []byte {
	var out []byte
	put := func(b []byte) {
		out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
		out = append(out, b...)
	}
	put([]byte(k.typ))
	if k.curve != "" {
		put([]byte(k.curve))
	}
	put(k.point)
	if k.typ == TypeEd25519SK || k.typ == TypeECDSASK {
		put([]byte(k.application))
	}
	return out
}

// reader reads the strings of the SSH wire format: a 32-bit length, most
// significant byte first, and that many bytes. Once a read runs past the
// end, short is true and every later read returns nothing.
type reader struct {
	rest  []byte
	short bool
}

func (r *reader) next() []byte {
	if r.short || len(r.rest) < 4 || uint64(binary.BigEndian.Uint32(r.rest)) > uint64(len(r.rest)-4) {
		r.short = true
		return nil
	}
	n := binary.BigEndian.Uint32(r.rest)
	s := r.rest[4 : 4+n]
	r.rest = r.rest[4+n:]
	return s
}

// smallOrderY holds every way to write the y coordinate of a point of small
// order on the curve of Ed25519, as internal/signing holds them, which the
// key lookup may not link. C2, "Encodings": an Ed25519 key "is never a point
// of small order", and "The same holds for the Ed25519 key inside an SSH key
// of type ssh-ed25519 or sk-ssh-ed25519@openssh.com".
var smallOrderY = [7][32]byte{
	{},     // 0, of order 4
	{0x01}, // 1, of order 1
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05}, // of order 8
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a}, // of order 8
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, // p - 1, of order 2
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, // p, which is 0 again
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, // p + 1, which is 1 again
}

// smallOrder reports whether 32 bytes are one of the eight points of small
// order, in any byte form; the top bit is the sign of x.
func smallOrder(key []byte) bool {
	var y [32]byte
	copy(y[:], key)
	y[31] &= 0x7f
	for _, small := range smallOrderY {
		if y == small {
			return true
		}
	}
	return false
}
