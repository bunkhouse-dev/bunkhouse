package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// Hash is a SHA-256. In a payload it is written "sha256:" and 64 lowercase hex
// digits, which is what String returns and ParseHash reads.
type Hash [sha256.Size]byte

// HashOf returns the hash of an object, given its payload bytes. C2,
// Encodings: "Hashes of objects are always over payload bytes ... Signatures
// are not part of either."
func HashOf(payload []byte) Hash {
	return sha256.Sum256(payload)
}

const hashPrefix = "sha256:"

// String returns h as a payload holds it.
func (h Hash) String() string {
	return hashPrefix + hex.EncodeToString(h[:])
}

// ParseHash reads a hash as a payload holds it. C2, Value rules: a hash "is
// sha256: and 64 lowercase hex digits of a SHA-256". Capital hex digits are
// refused, so that one hash has one spelling.
func ParseHash(s string) (Hash, error) {
	var h Hash
	if len(s) != len(hashPrefix)+2*len(h) || s[:len(hashPrefix)] != hashPrefix {
		return Hash{}, errors.New(`hash is not "sha256:" and 64 lowercase hex digits`)
	}
	digits := s[len(hashPrefix):]
	for i := range h {
		high, ok1 := lowerHex(digits[2*i])
		low, ok2 := lowerHex(digits[2*i+1])
		if !ok1 || !ok2 {
			return Hash{}, errors.New(`hash is not "sha256:" and 64 lowercase hex digits`)
		}
		h[i] = high<<4 | low
	}
	return h, nil
}

func lowerHex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}

// EncodeBase64 returns the base64 of b as C2 defines it: "the standard
// alphabet of RFC 4648 section 4, with padding and no line breaks".
func EncodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// DecodeBase64 reads base64 as C2 defines it. C2, Encodings: "A decoder
// rejects any text that does not encode back to itself." That refuses a line
// break, missing padding, the URL alphabet, and spare bits that are not zero
// in the last character, each of which some decoder accepts.
func DecodeBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("not base64 in the standard alphabet with padding")
	}
	// The decoder above skips line breaks and ignores spare bits. Encoding
	// what it returned shows whether it did either.
	if base64.StdEncoding.EncodeToString(b) != s {
		return nil, errors.New("base64 does not encode back to itself")
	}
	return b, nil
}

// ParseEd25519Key reads an Ed25519 public key as a payload holds it. C2,
// Value rules: an Ed25519 key "is the base64 of 32 bytes (44 characters) that
// are not a point of small order".
//
// It does not check that the 32 bytes are a point on the curve at all. No
// signature verifies under a key that is not, so such a key is one that nobody
// holds.
func ParseEd25519Key(s string) (ed25519.PublicKey, error) {
	b, err := decodeExactly(s, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("Ed25519 key: %w", err)
	}
	if smallOrder(b) {
		return nil, errors.New("Ed25519 key: a point of small order, under which anyone can sign")
	}
	return ed25519.PublicKey(b), nil
}

// smallOrderY holds every way to write the y coordinate of a point of small
// order on the curve of Ed25519: the five such coordinates, and for 0 and 1
// the second spelling, which is not reduced. There are eight such points, and
// these seven with either value of the top bit of the last byte are the
// fourteen byte forms that crypto/ed25519 reads as one of them.
var smallOrderY = [7][ed25519.PublicKeySize]byte{
	// 0, of order 4
	{},
	// 1, of order 1
	{0x01},
	// of order 8
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	// of order 8
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	// p - 1, of order 2
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	// p, which is 0 again
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	// p + 1, which is 1 again
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
}

// smallOrder reports whether 32 bytes are one of the eight points of small
// order, in any byte form. C2, Encodings: "Eight points of the curve have no
// private key, and a signature that anyone can write down verifies under each
// of them." For the key of 32 zero bytes one fixed signature verifies for
// about one message in four, and for the key that is 1, for every message.
// crypto/ed25519 accepts all of them as keys. No key that was generated is one
// of them, so refusing them refuses nothing real.
func smallOrder(key []byte) bool {
	var y [ed25519.PublicKeySize]byte
	copy(y[:], key)
	y[len(y)-1] &= 0x7f // the top bit is the sign of x
	for _, small := range smallOrderY {
		if y == small {
			return true
		}
	}
	return false
}

// decodeExactly reads the base64 of exactly size bytes.
func decodeExactly(s string, size int) ([]byte, error) {
	if len(s) != base64.StdEncoding.EncodedLen(size) {
		return nil, fmt.Errorf("%d characters, and the base64 of %d bytes has %d", len(s), size, base64.StdEncoding.EncodedLen(size))
	}
	b, err := DecodeBase64(s)
	if err != nil {
		return nil, err
	}
	if len(b) != size {
		return nil, fmt.Errorf("the base64 of %d bytes, not of %d", len(b), size)
	}
	return b, nil
}
