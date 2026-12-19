package outer

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"bunkhouse.io/internal/signing"
)

// The four types of login key. C2, Encodings: "Allowed types for login keys:
// sk-ssh-ed25519@openssh.com, sk-ecdsa-sha2-nistp256@openssh.com,
// ssh-ed25519, ecdsa-sha2-nistp256."
const (
	keyEd25519SK = "sk-ssh-ed25519@openssh.com"
	keyECDSASK   = "sk-ecdsa-sha2-nistp256@openssh.com"
	keyEd25519   = "ssh-ed25519"
	keyECDSA     = "ecdsa-sha2-nistp256"
)

// maxKey is the most characters an SSH key may have: the type, the space and
// the base64. C2, "Encodings": "An SSH key is at most 1,024 characters."
const maxKey = 1024

// checkLoginKey parses a login key in the form C2 gives a key in a payload:
// the type, one space and the base64 of the key's binary form, with no
// comment and no options.
//
// C2, Encodings: "Keys are parsed, never passed through. Every program that
// takes an SSH key from a payload decodes it, parses the binary form, checks
// that the type inside equals the type in front and that nothing follows the
// key, and writes it out again from the parsed form. The result must equal the
// input."
//
// The binary forms are those of RFC 4253, RFC 5656 and OpenSSH's
// PROTOCOL.u2f, each a list of SSH strings (a 4-byte big-endian length and the
// bytes):
//
//	ssh-ed25519                         type, key (32 bytes)
//	sk-ssh-ed25519@openssh.com          type, key (32 bytes), application
//	ecdsa-sha2-nistp256                 type, "nistp256", point
//	sk-ecdsa-sha2-nistp256@openssh.com  type, "nistp256", point, application
//
// An Ed25519 key of small order is refused (C2, Encodings: "The same holds
// for the Ed25519 key inside an SSH key of type ssh-ed25519 or
// sk-ssh-ed25519@openssh.com"). A P-256 point must be uncompressed and on the
// curve, which is the form OpenSSH writes. The application string is part of
// the key, and nothing else is required of it (C2, Admin signatures).
//
// It is written on the standard library so that the package links nothing
// outside it and internal/signing.
func checkLoginKey(s string) error {
	if len(s) > maxKey {
		return errors.New("an SSH key is at most 1,024 characters")
	}
	typ, encoded, found := strings.Cut(s, " ")
	if !found {
		return errors.New("an SSH key is its type, one space and base64")
	}
	switch typ {
	case keyEd25519SK, keyECDSASK, keyEd25519, keyECDSA:
	default:
		return fmt.Errorf("%s is not a type of login key", quote(typ))
	}
	blob, err := signing.DecodeBase64(encoded)
	if err != nil {
		return fmt.Errorf("SSH key: %v", err)
	}

	r := wire{b: blob}
	if inside := r.str(); inside == nil || string(inside) != typ {
		return fmt.Errorf("SSH key: the type inside the binary form is not %s", typ)
	}
	var fields [][]byte
	switch typ {
	case keyEd25519, keyEd25519SK:
		key := r.str()
		if len(key) != ed25519.PublicKeySize {
			return errors.New("SSH key: an Ed25519 key is 32 bytes")
		}
		if _, err := signing.ParseEd25519Key(signing.EncodeBase64(key)); err != nil {
			return fmt.Errorf("SSH key: %v", err)
		}
		fields = append(fields, key)
	case keyECDSA, keyECDSASK:
		curve := r.str()
		if string(curve) != "nistp256" {
			return errors.New(`SSH key: the curve of an ECDSA key is "nistp256"`)
		}
		point := r.str()
		if point == nil {
			return errors.New("SSH key: the ECDSA point is missing")
		}
		if _, err := ecdh.P256().NewPublicKey(point); err != nil {
			return errors.New("SSH key: the ECDSA point is not an uncompressed point of P-256")
		}
		fields = append(fields, curve, point)
	}
	if typ == keyEd25519SK || typ == keyECDSASK {
		application := r.str()
		if application == nil {
			return errors.New("SSH key: the application string is missing")
		}
		fields = append(fields, application)
	}
	if r.bad || len(r.b) != 0 {
		return errors.New("SSH key: bytes follow the key")
	}

	// Written out again from the parsed form, it must equal the input.
	again := appendWire(nil, []byte(typ))
	for _, f := range fields {
		again = appendWire(again, f)
	}
	if !bytes.Equal(again, blob) || typ+" "+signing.EncodeBase64(again) != s {
		return errors.New("SSH key: written out again it differs from the input")
	}
	return nil
}

// wire reads SSH strings from b.
type wire struct {
	b   []byte
	bad bool // a read ran past the end
}

// str reads one SSH string. It returns nil, and sets bad, when b does not
// hold one; an empty string is a non-nil empty slice.
func (w *wire) str() []byte {
	if w.bad || len(w.b) < 4 {
		w.bad = true
		return nil
	}
	n := binary.BigEndian.Uint32(w.b)
	if uint64(n) > uint64(len(w.b)-4) {
		w.bad = true
		return nil
	}
	s := w.b[4 : 4+n : 4+n]
	w.b = w.b[4+n:]
	return s
}

// appendWire appends s as an SSH string.
func appendWire(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}
