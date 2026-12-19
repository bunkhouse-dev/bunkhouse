// Package identity is the host's identity file: the keys a host makes once,
// at its first enrollment, and keeps until it is unenrolled. Enrollment
// makes and reads it; the agent reads it for the keys it uses at run time.
package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Path holds the host's private keys. Only root may read it.
const Path = "/etc/bunkhouse/identity.json"

// Identity is what a host makes once, at its first enrollment, and keeps
// until it is unenrolled:
//
//   - the identity key, whose public half is the host key: C2, Terms: "the
//     public half of the identity key a host makes at enrollment. It is not
//     the SSH host key."
//   - the age key that secrets are encrypted to, an X25519 key whose
//     recipient matches C2's pattern for an age recipient;
//   - when it was made, which is the enrolled_at that the host prints for
//     machines/enrolled.yaml;
//   - the fetch key, an Ed25519 SSH key with which the host reads the
//     bundle from a repository over SSH. It is a key of its own: the
//     identity key signs nothing and authenticates nothing but the host's
//     place in the snapshot, and a fetch key can be revoked on the
//     repository without touching it. A file made before there were fetch
//     keys has none; enrollment adds one when the source needs it.
//
// The file is one JSON object:
//
//	{
//	  "host_key_seed": "<base64 of the 32-byte Ed25519 seed>",
//	  "age_identity": "AGE-SECRET-KEY-1...",
//	  "created_at": "2026-12-17T09:30:00Z",
//	  "fetch_key_seed": "<base64 of the 32-byte Ed25519 seed>"
//	}
type Identity struct {
	HostKeySeed  string    `json:"host_key_seed"`
	AgeIdentity  string    `json:"age_identity"`
	CreatedAt    time.Time `json:"created_at"`
	FetchKeySeed string    `json:"fetch_key_seed,omitempty"`

	hostKey  ed25519.PrivateKey
	age      *ecdh.PrivateKey
	fetchKey ed25519.PrivateKey
}

// New makes an identity from rand, created at now.
func New(rand io.Reader, now time.Time) (*Identity, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, err
	}
	scalar := make([]byte, 32)
	if _, err := io.ReadFull(rand, scalar); err != nil {
		return nil, err
	}
	age, err := bech32Encode("AGE-SECRET-KEY-", scalar)
	if err != nil {
		return nil, err
	}
	id := &Identity{
		HostKeySeed: base64.StdEncoding.EncodeToString(seed),
		AgeIdentity: strings.ToUpper(age),
		CreatedAt:   now.UTC().Truncate(time.Second),
	}
	// The fetch key's seed is read last, so that the other keys are what
	// the same bytes made before there were fetch keys.
	if err := id.AddFetchKey(rand); err != nil {
		return nil, err
	}
	return id, nil
}

// AddFetchKey makes the fetch key from rand. It is for an identity that has
// none, and fails on one that has.
func (id *Identity) AddFetchKey(rand io.Reader) error {
	if id.FetchKeySeed != "" {
		return errors.New("the identity has a fetch key already")
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return err
	}
	id.FetchKeySeed = base64.StdEncoding.EncodeToString(seed)
	return id.check()
}

// Load reads the identity file at path. It opens the file without
// following a symbolic link, and refuses one that is not a regular file
// owned by owner (0, except in tests) that only its owner may read or
// write: the file holds private keys.
func Load(path string, owner uint32) (*Identity, error) {
	f, err := openOwned(path, owner)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	return Parse(b)
}

// maxFile is the largest identity file read; one is about 300 bytes.
const maxFile = 16 << 10

// Parse reads the file.
func Parse(b []byte) (*Identity, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var id Identity
	if err := dec.Decode(&id); err != nil {
		return nil, fmt.Errorf("%s: %w", Path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: more than one JSON value", Path)
	}
	if err := id.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", Path, err)
	}
	return &id, nil
}

// check decodes both keys.
func (id *Identity) check() error {
	seed, err := base64.StdEncoding.Strict().DecodeString(id.HostKeySeed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("host_key_seed is not the base64 of 32 bytes")
	}
	id.hostKey = ed25519.NewKeyFromSeed(seed)
	hrp, scalar, err := bech32Decode(id.AgeIdentity)
	if err != nil || hrp != "age-secret-key-" || len(scalar) != 32 || id.AgeIdentity != strings.ToUpper(id.AgeIdentity) {
		return errors.New("age_identity is not an age X25519 identity")
	}
	if id.age, err = ecdh.X25519().NewPrivateKey(scalar); err != nil {
		return fmt.Errorf("age_identity: %w", err)
	}
	if id.CreatedAt.IsZero() {
		return errors.New("created_at is missing")
	}
	id.fetchKey = nil
	if id.FetchKeySeed != "" {
		seed, err := base64.StdEncoding.Strict().DecodeString(id.FetchKeySeed)
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("fetch_key_seed is not the base64 of 32 bytes")
		}
		id.fetchKey = ed25519.NewKeyFromSeed(seed)
	}
	return nil
}

// Encode returns the file's content.
func (id *Identity) Encode() []byte {
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		// Strings and a time always encode.
		panic(err)
	}
	return append(b, '\n')
}

// HostKey is the public half of the identity key as the snapshot writes it:
// C1, "host_key is ed25519: and the base64 of the 32-byte public key".
func (id *Identity) HostKey() string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(id.hostKey.Public().(ed25519.PublicKey))
}

// FetchKey is the public half of the fetch key in the form of a line of
// authorized_keys, "ssh-ed25519 AAAA...", with no comment; "" when the
// identity has no fetch key.
func (id *Identity) FetchKey() string {
	if id.fetchKey == nil {
		return ""
	}
	pub, err := ssh.NewPublicKey(id.fetchKey.Public())
	if err != nil {
		// An Ed25519 public key always converts.
		panic(err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n")
}

// FetchSigner returns the fetch key as an SSH signer, or an error when the
// identity has no fetch key.
func (id *Identity) FetchSigner() (ssh.Signer, error) {
	if id.fetchKey == nil {
		return nil, fmt.Errorf("%s has no fetch key; enroll the host again to make one", Path)
	}
	return ssh.NewSignerFromKey(id.fetchKey)
}

// AgeRecipient is the age key's recipient.
func (id *Identity) AgeRecipient() string {
	r, err := bech32Encode("age", id.age.PublicKey().Bytes())
	if err != nil {
		// 32 bytes and a short prefix are always within bech32's limits.
		panic(err)
	}
	return r
}

// The bech32 encoding of BIP 173, which age uses for its keys.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := range len(hrp) {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := range len(hrp) {
		out = append(out, hrp[i]&31)
	}
	return out
}

// convertBits regroups bits from groups of from to groups of to, padding the
// last group with zeros when pad is set.
func convertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	var out []byte
	maxv := uint32(1)<<to - 1
	for _, b := range data {
		if uint32(b)>>from != 0 {
			return nil, errors.New("bech32: a value out of range")
		}
		acc = acc<<from | uint32(b)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(acc>>bits&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte(acc<<(to-bits)&maxv))
		}
	} else if bits >= from || acc<<(to-bits)&maxv != 0 {
		return nil, errors.New("bech32: bad padding")
	}
	return out, nil
}

// bech32Encode encodes data with the human-readable part hrp, in lower
// case.
func bech32Encode(hrp string, data []byte) (string, error) {
	hrp = strings.ToLower(hrp)
	values, err := convertBits(data, 8, 5, true)
	if err != nil {
		return "", err
	}
	mod := bech32Polymod(append(append(bech32HRPExpand(hrp), values...), 0, 0, 0, 0, 0, 0)) ^ 1
	var b strings.Builder
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, v := range values {
		b.WriteByte(bech32Charset[v])
	}
	for i := range 6 {
		b.WriteByte(bech32Charset[mod>>(5*(5-i))&31])
	}
	return b.String(), nil
}

// bech32Decode decodes a string in one case, and returns its
// human-readable part in lower case.
func bech32Decode(s string) (string, []byte, error) {
	if s != strings.ToLower(s) && s != strings.ToUpper(s) {
		return "", nil, errors.New("bech32: mixed case")
	}
	s = strings.ToLower(s)
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 || sep+7 > len(s) {
		return "", nil, errors.New("bech32: no separator")
	}
	hrp := s[:sep]
	var values []byte
	for i := sep + 1; i < len(s); i++ {
		v := strings.IndexByte(bech32Charset, s[i])
		if v < 0 {
			return "", nil, errors.New("bech32: a character out of the set")
		}
		values = append(values, byte(v))
	}
	if bech32Polymod(append(bech32HRPExpand(hrp), values...)) != 1 {
		return "", nil, errors.New("bech32: bad checksum")
	}
	data, err := convertBits(values[:len(values)-6], 5, 8, false)
	if err != nil {
		return "", nil, err
	}
	return hrp, data, nil
}
