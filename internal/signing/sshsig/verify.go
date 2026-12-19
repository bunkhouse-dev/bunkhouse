package sshsig

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"
)

// MaxSignatureLen is the longest `sshsig` value C2 allows ("Limits"): 4 KiB,
// counted on the base64 text.
const MaxSignatureLen = 4096

// The ways Verify refuses a signature, one for each rule. Test for them with
// errors.Is. The rules are those of C2, "Admin signatures", unless another
// section is named.
var (
	// ErrNoKey: Verify was given no key, or the zero PublicKey.
	ErrNoKey = errors.New("sshsig: no key to verify against")
	// ErrTooLong: the value is over MaxSignatureLen ("Limits"). C2 rejects
	// what is over a limit, where a signature that only does not count is
	// ignored, so a caller may want to tell this one apart.
	ErrTooLong = errors.New("sshsig: signature value is longer than 4 KiB")
	// ErrArmored: the value is an armored signature, or the base64 of one,
	// and not the base64 of the raw blob.
	ErrArmored = errors.New("sshsig: signature is armored, not the base64 of the raw blob")
	// ErrEncoding: the value is not base64 that encodes back to itself
	// ("Encodings").
	ErrEncoding = errors.New("sshsig: signature value is not canonical base64")
	// ErrMalformed: the blob does not start with "SSHSIG", is cut short, or
	// holds a signature field that is not in the form of its key type.
	ErrMalformed = errors.New("sshsig: not a well-formed SSHSIG blob")
	// ErrVersion: the blob is not SSHSIG version 1.
	ErrVersion = errors.New("sshsig: not SSHSIG version 1")
	// ErrTrailing: something follows the last field.
	ErrTrailing = errors.New("sshsig: bytes after the last field")
	// ErrReserved: the reserved field is not empty.
	ErrReserved = errors.New("sshsig: reserved field is not empty")
	// ErrNamespace: the namespace is not the domain the verifier expects.
	ErrNamespace = errors.New("sshsig: namespace is not the expected domain")
	// ErrHashAlgorithm: the hash algorithm is not sha512.
	ErrHashAlgorithm = errors.New("sshsig: hash algorithm is not sha512")
	// ErrWrongKey: the public key inside the blob is not the key the
	// signature is checked against. A key inside that is not of an allowed
	// type gives ErrKeyType instead.
	ErrWrongKey = errors.New("sshsig: signature was made by another key")
	// ErrSignatureType: the signature inside the blob is not in the format
	// of its key's type. The WebAuthn format that OpenSSH accepts for
	// sk-ecdsa keys is refused here.
	ErrSignatureType = errors.New("sshsig: signature format is not that of the key type")
	// ErrUserPresence: the security key's user-presence flag is clear, so
	// the signature was made without a touch. It applies to the two sk-
	// types only.
	ErrUserPresence = errors.New("sshsig: user-presence flag is not set")
	// ErrSignature: every other rule holds and the signature does not
	// verify over the message.
	ErrSignature = errors.New("sshsig: signature does not verify")
)

const (
	version          = 1
	hashAlgorithm    = "sha512"
	armorStart       = "-----BEGIN SSH SIGNATURE-----"
	flagUserPresence = 0x01
)

// magic starts every SSHSIG blob and everything a key signs for one.
var magic = [6]byte{'S', 'S', 'H', 'S', 'I', 'G'}

// container is what follows the magic and the version in an SSHSIG blob
// (OpenSSH, PROTOCOL.sshsig).
type container struct {
	PublicKey     []byte
	Namespace     string
	Reserved      []byte
	HashAlgorithm string
	Signature     []byte
	Rest          []byte `ssh:"rest"`
}

// signedData is what the key signed (PROTOCOL.sshsig). The hash is
// of the message.
type signedData struct {
	Magic         [6]byte
	Namespace     string
	Reserved      string
	HashAlgorithm string
	Hash          []byte
}

// Verify reports whether sshsig is an admin signature that counts: one made
// by key, over message, in namespace, that obeys every rule of C2's "Admin
// signatures". It returns nil if so, and otherwise an error that wraps the
// Err value of the first rule that failed.
//
// sshsig is the `sshsig` member of a signature entry: the base64 of the raw
// SSHSIG blob. namespace is the domain of the kind of object being verified,
// and message is the object's payload bytes.
//
// What stays with the caller: finding key, which is the key listed under the
// entry's `admin` whose Fingerprint is the entry's `key`; checking that the
// payload's `domain` member equals namespace; and counting admins towards the
// quorum. Verify proves that key made the signature, so the public key inside
// the blob has the fingerprint the caller looked up.
//
// Verify keeps no state and may be called from several goroutines at once,
// with the same key or different ones.
func Verify(key *PublicKey, namespace string, message []byte, sshsig string) error {
	if key == nil || key.key == nil {
		return ErrNoKey
	}
	if namespace == "" {
		return fmt.Errorf("%w: no domain was given", ErrNamespace)
	}

	if len(sshsig) > MaxSignatureLen {
		return fmt.Errorf("%w: %d bytes", ErrTooLong, len(sshsig))
	}
	if strings.HasPrefix(sshsig, armorStart) {
		return ErrArmored
	}
	blob, ok := decodeBase64(sshsig)
	if !ok {
		return ErrEncoding
	}

	// The blob: "SSHSIG", the version, five fields and nothing more.
	if bytes.HasPrefix(blob, []byte(armorStart)) {
		return ErrArmored
	}
	const preamble = len(magic) + 4
	if len(blob) < preamble || [6]byte(blob[:len(magic)]) != magic {
		return fmt.Errorf("%w: it does not start with SSHSIG and a version", ErrMalformed)
	}
	if got := binary.BigEndian.Uint32(blob[len(magic):preamble]); got != version {
		return fmt.Errorf("%w: it is version %d", ErrVersion, got)
	}
	var c container
	if err := ssh.Unmarshal(blob[preamble:], &c); err != nil {
		return fmt.Errorf("%w: a field is missing or cut short", ErrMalformed)
	}
	if len(c.Rest) != 0 {
		return fmt.Errorf("%w: %d of them", ErrTrailing, len(c.Rest))
	}
	if len(c.Reserved) != 0 {
		return fmt.Errorf("%w: it holds %d bytes", ErrReserved, len(c.Reserved))
	}
	if c.Namespace != namespace {
		return fmt.Errorf("%w: signed for %s, expected %s", ErrNamespace, quote(c.Namespace), quote(namespace))
	}
	if c.HashAlgorithm != hashAlgorithm {
		return fmt.Errorf("%w: it is %s", ErrHashAlgorithm, quote(c.HashAlgorithm))
	}

	// The key inside must be the expected key, byte for byte. It is then
	// never parsed: the expected key already was.
	if !bytes.Equal(c.PublicKey, key.blob) {
		inside, ok := algorithmOf(c.PublicKey)
		switch {
		case !ok:
			return fmt.Errorf("%w: the public key field holds no key", ErrMalformed)
		case !allowedType(inside):
			return fmt.Errorf("%w: the key inside the blob is %s", ErrKeyType, quote(inside))
		}
		return ErrWrongKey
	}

	// The signature field: the format and the signature proper. For a
	// security key the flags and the counter follow, which the key covered
	// with its signature; for a plain key nothing does. C2: "The signature
	// field holds the signature and nothing more, except that for an sk-
	// key it is followed by one byte of flags and a 4-byte counter."
	var sig ssh.Signature
	if err := ssh.Unmarshal(c.Signature, &sig); err != nil {
		return fmt.Errorf("%w: the signature field is cut short", ErrMalformed)
	}
	if sig.Format != key.typ {
		return fmt.Errorf("%w: it is %s for a key of type %s", ErrSignatureType, quote(sig.Format), key.typ)
	}
	extra := 0
	if key.SecurityKey() {
		extra = 1 + 4 // the flags and the counter
	}
	switch {
	case len(sig.Rest) < extra:
		return fmt.Errorf("%w: the signature field has no flags and counter", ErrMalformed)
	case len(sig.Rest) > extra:
		return fmt.Errorf("%w: %d of them, inside the signature field", ErrTrailing, len(sig.Rest)-extra)
	case !wellFormed(key.typ, sig.Blob):
		return fmt.Errorf("%w: the signature proper is not in the form of %s", ErrMalformed, key.typ)
	}
	// "For an sk- key, the security key's user-presence flag is set."
	if flags := sig.Rest; key.SecurityKey() && flags[0]&flagUserPresence == 0 {
		return fmt.Errorf("%w: the flags are 0x%02x", ErrUserPresence, flags[0])
	}

	// Every rule about form holds. What is left is the signature itself,
	// over the namespace, the hash algorithm and the hash of the message.
	digest := sha512.Sum512(message)
	signed := ssh.Marshal(signedData{
		Magic:         magic,
		Namespace:     namespace,
		HashAlgorithm: hashAlgorithm,
		Hash:          digest[:],
	})
	if err := key.key.Verify(signed, &sig); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return nil
}

// wellFormed reports whether the signature proper is in the one form that
// OpenSSH writes for the key type. For Ed25519 that is 64 bytes. For ECDSA it
// is two positive numbers, r and s, each in the shortest form and with
// nothing after them; the library by itself would also take negative numbers
// and numbers with zeros in front.
func wellFormed(keyType string, proper []byte) bool {
	switch keyType {
	case KeyTypeEd25519SK, KeyTypeEd25519:
		return len(proper) == 64
	case KeyTypeECDSASK, KeyTypeECDSA:
		var rs struct{ R, S *big.Int }
		if err := ssh.Unmarshal(proper, &rs); err != nil {
			return false
		}
		return rs.R.Sign() > 0 && rs.S.Sign() > 0 && bytes.Equal(ssh.Marshal(rs), proper)
	}
	return false
}
