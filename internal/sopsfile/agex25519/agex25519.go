// Package agex25519 wraps and unwraps a SOPS data key with classic X25519
// age, the only kind of age recipient the policy directory holds (C1: "Every
// age recipient in the policy directory, for hosts and laptops, is a classic
// X25519 recipient").
//
// The age format itself is filippo.io/age. This package narrows it to what the
// SOPS profile allows in one wrapping: an armored age file in canonical form,
// with exactly one X25519 stanza, that holds exactly a 32-byte data key.
// Plugin, scrypt, SSH and post-quantum recipients are never parsed or used.
//
// It is shared: bunkhouse and bunkhoused both link it.
package agex25519

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"golang.org/x/crypto/curve25519"
)

// DataKeySize is the size of a SOPS data key, the payload of every wrapping.
const DataKeySize = 32

// ErrNotMine is returned by Identity.Unwrap when the wrapping is not for that
// identity.
var ErrNotMine = errors.New("the wrapping is not for this key")

// matchesRecipientPattern reports whether s matches C1's pattern for an age
// recipient, ^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$, checked by hand
// because the compiled expression would cost every start of bunkhoused.
func matchesRecipientPattern(s string) bool {
	const bech32Chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	rest, ok := strings.CutPrefix(s, "age1")
	if !ok || len(rest) != 58 {
		return false
	}
	for i := range len(rest) {
		if strings.IndexByte(bech32Chars, rest[i]) < 0 {
			return false
		}
	}
	return true
}

// ParseRecipient checks that s is a classic X25519 age recipient: C1's
// pattern, then the Bech32 checksum and the key it encodes.
func ParseRecipient(s string) error {
	_, err := parseRecipient(s)
	return err
}

func parseRecipient(s string) (*age.X25519Recipient, error) {
	if !matchesRecipientPattern(s) {
		return nil, fmt.Errorf("%q is not a classic age recipient (age1 and 58 characters of bech32)", short(s))
	}
	// age marks classic X25519 deprecated in favour of its post-quantum
	// hybrid keys. C1 allows classic X25519 recipients only.
	//lint:ignore SA1019 C1: every age recipient in the policy directory is classic X25519
	r, err := age.ParseX25519Recipient(s)
	if err != nil {
		return nil, fmt.Errorf("%q is not an age recipient: its bech32 checksum or key is wrong", short(s))
	}
	return r, nil
}

// short cuts s for an error message.
func short(s string) string {
	if len(s) > 72 {
		return s[:72] + "..."
	}
	return s
}

// Identity is a classic X25519 age identity: a host's key or a laptop's.
type Identity struct {
	id *age.X25519Identity
}

// ParseIdentity reads an identity in age's form, AGE-SECRET-KEY-1 and Bech32.
func ParseIdentity(s string) (*Identity, error) {
	id, err := age.ParseX25519Identity(s)
	if err != nil {
		return nil, errors.New("not an age identity: a classic age identity is AGE-SECRET-KEY-1 and 58 characters of bech32")
	}
	return &Identity{id: id}, nil
}

// Generate makes a new identity from the operating system's randomness.
func Generate() (*Identity, error) {
	//lint:ignore SA1019 C1: every age recipient in the policy directory is classic X25519
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	return &Identity{id: id}, nil
}

// String returns the identity in age's form. It is the private key.
func (id *Identity) String() string { return id.id.String() }

// Recipient returns the identity's recipient, age1 and Bech32.
func (id *Identity) Recipient() string { return id.id.Recipient().String() }

// Unwrap returns the data key that enc wraps, after CheckEnc. It returns an
// error wrapping ErrNotMine when the stanza is not for this identity, and
// another error when it is malformed.
func (id *Identity) Unwrap(enc string) ([]byte, error) {
	if err := CheckEnc(enc); err != nil {
		return nil, err
	}
	key, err := id.decrypt(armor.NewReader(strings.NewReader(enc)), DataKeySize+1)
	if err != nil {
		return nil, err
	}
	if len(key) != DataKeySize {
		return nil, fmt.Errorf("the age wrapping holds %d bytes, not a %d-byte data key", len(key), DataKeySize)
	}
	return key, nil
}

// decrypt decrypts a binary age file with the identity and returns at most
// max bytes of its payload. It returns ErrNotMine when no stanza is for the
// identity.
func (id *Identity) decrypt(src io.Reader, max int64) ([]byte, error) {
	r, err := age.Decrypt(src, id.id)
	var noMatch *age.NoIdentityMatchError
	if errors.As(err, &noMatch) {
		return nil, ErrNotMine
	}
	if err != nil {
		return nil, fmt.Errorf("the age wrapping does not open: %v", err)
	}
	b, err := io.ReadAll(io.LimitReader(r, max))
	if err != nil {
		return nil, fmt.Errorf("the age wrapping does not open: %v", err)
	}
	return b, nil
}

// Wrap wraps a data key for one recipient: a new age file, armored, with one
// X25519 stanza. Its file key and ephemeral share are fresh every time.
func Wrap(dataKey []byte, recipient string) (string, error) {
	if len(dataKey) != DataKeySize {
		return "", fmt.Errorf("a data key is %d bytes, not %d", DataKeySize, len(dataKey))
	}
	r, err := parseRecipient(recipient)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	a := armor.NewWriter(&out)
	w, err := age.Encrypt(a, r)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(dataKey); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if err := a.Close(); err != nil {
		return "", err
	}
	return out.String(), nil
}

// The binary age file of one wrapping, line by line (age v1, "X25519
// recipient stanza"): the version line, the stanza's line with the ephemeral
// share, its body with the wrapped file key, the header MAC, then the payload:
// a 16-byte nonce and one STREAM chunk of the data key and its 16-byte tag.
const (
	versionLine = "age-encryption.org/v1\n"
	stanzaStart = "-> X25519 "
	macStart    = "--- "
	b64Of32     = 43 // unpadded base64 of 32 bytes
	payloadSize = 16 + DataKeySize + 16
	binarySize  = len(versionLine) + len(stanzaStart) + b64Of32 + 1 + b64Of32 + 1 + len(macStart) + b64Of32 + 1 + payloadSize
)

// EncLen is the length of every enc that Wrap returns and CheckEnc accepts,
// and EncLines the number of lines in it: the armor's header and footer
// lines, and the padded base64 of the binary file in lines of 64 columns.
const (
	encBase64 = (binarySize + 2) / 3 * 4
	EncLines  = 2 + (encBase64+63)/64
	EncLen    = len(armor.Header) + len(armor.Footer) + encBase64 + EncLines
)

func armorOf(b []byte) string {
	var out bytes.Buffer
	a := armor.NewWriter(&out)
	a.Write(b) // a bytes.Buffer does not fail
	a.Close()
	return out.String()
}

// lowOrderProbe is a scalar for the low-order check in CheckEnc. Any scalar
// works: curve25519.X25519 clamps it to a multiple of the cofactor, so every
// low-order point gives the all-zero output, which it refuses.
var lowOrderProbe = bytes.Repeat([]byte{0x5a}, curve25519.ScalarSize)

// CheckEnc checks what can be checked of one wrapping without a key: the
// armor is age's, in its canonical form (64 columns, LF, nothing before or
// after); the header has exactly one stanza, an X25519 one with one canonical
// share that is not a point of low order; and the file is exactly as long as
// one that holds a 32-byte data key.
func CheckEnc(enc string) error {
	if !strings.HasPrefix(enc, armor.Header+"\n") || !strings.HasSuffix(enc, armor.Footer+"\n") {
		return errors.New("the age wrapping is not an armored age file (-----BEGIN AGE ENCRYPTED FILE----- to -----END AGE ENCRYPTED FILE-----)")
	}
	if len(enc) > 2*EncLen {
		return fmt.Errorf("the age wrapping is %d bytes; one that holds a data key is %d", len(enc), EncLen)
	}
	bin, err := io.ReadAll(armor.NewReader(strings.NewReader(enc)))
	if err != nil {
		return fmt.Errorf("the age wrapping's armor is broken: %v", err)
	}
	if armorOf(bin) != enc {
		return errors.New("the age wrapping's armor is not in canonical form (64 columns, LF line ends, no spaces)")
	}
	stanzas, mac, payload, err := splitHeader(bin)
	if err != nil {
		return err
	}
	if len(stanzas) != 1 {
		return fmt.Errorf("the age wrapping has %d stanzas; it has exactly one, for one X25519 recipient", len(stanzas))
	}
	args, body := stanzas[0][0], stanzas[0][1:]
	share, ok := strings.CutPrefix(args, stanzaStart)
	if !ok {
		kind, _, _ := strings.Cut(strings.TrimPrefix(args, "-> "), " ")
		return fmt.Errorf("the age wrapping's stanza is %q; only X25519 is allowed", short(kind))
	}
	if !canonical32(share) {
		return errors.New("the age wrapping's X25519 share is not one argument of 32 bytes in canonical base64")
	}
	point, _ := base64.RawStdEncoding.DecodeString(share)
	if _, err := curve25519.X25519(lowOrderProbe, point); err != nil {
		return errors.New("the age wrapping's X25519 share is a point of low order")
	}
	if len(body) != 1 || !canonical32(body[0]) {
		return errors.New("the age wrapping's stanza body is not one wrapped 16-byte file key in canonical base64")
	}
	if !canonical32(mac) {
		return errors.New("the age wrapping's header MAC is not 32 bytes in canonical base64")
	}
	if len(payload) != payloadSize {
		return fmt.Errorf("the age wrapping's payload is %d bytes; a %d-byte data key makes %d", len(payload), DataKeySize, payloadSize)
	}
	return nil
}

// canonical32 reports whether s is the unpadded base64 of 32 bytes, in the
// one form that encodes back to s.
func canonical32(s string) bool {
	b, err := base64.RawStdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32 && base64.RawStdEncoding.EncodeToString(b) == s
}

// splitHeader splits a binary age file into its stanzas (each the stanza's
// line, then its body lines), the header MAC and the payload.
func splitHeader(bin []byte) (stanzas [][]string, mac string, payload []byte, err error) {
	rest, ok := bytes.CutPrefix(bin, []byte(versionLine))
	if !ok {
		return nil, "", nil, errors.New("the age wrapping does not start with age-encryption.org/v1")
	}
	for {
		line, after, ok := bytes.Cut(rest, []byte("\n"))
		if !ok {
			return nil, "", nil, errors.New("the age wrapping's header has no MAC line")
		}
		rest = after
		switch {
		case bytes.HasPrefix(line, []byte(macStart)):
			return stanzas, string(line[len(macStart):]), rest, nil
		case bytes.HasPrefix(line, []byte("-> ")):
			stanzas = append(stanzas, []string{string(line)})
		case len(stanzas) == 0:
			return nil, "", nil, errors.New("the age wrapping's header has a line outside any stanza")
		default:
			stanzas[len(stanzas)-1] = append(stanzas[len(stanzas)-1], string(line))
		}
	}
}
