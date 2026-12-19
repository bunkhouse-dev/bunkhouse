// Package sshsigtest is a security key in software, for tests, and a plain
// key beside it.
//
// A SoftKey signs the way `ssh-keygen -Y sign` does with a hardware key, or
// with a plain key in a file, and unlike either it signs whatever a test asks
// for: any flags, any hash
// algorithm, a reserved field that is not empty. The tests of sshsig use it to
// break one rule of C2's "Admin signatures" at a time, and the tests of the
// layers above use it to sign admins records as admins would.
//
// Only test files and other test-support packages import this package; a
// test in it fails if anything else does (OnlyTestsImport). Its keys are test
// keys and protect nothing.
package sshsigtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/signing/sshsig"
)

// A SoftKey is a security key in software, or a plain key.
type SoftKey struct {
	public      *sshsig.PublicKey
	wire        []byte // the public key's binary form
	application string
	raw         func(t testing.TB, data []byte) []byte // the signature proper, in SSH form
}

// NewSoftKey makes a new key of the given type, one of the four that
// sshsig.ParsePublicKey reads, with the given FIDO application string, which
// a plain key has none of and ignores. The key is random, so it differs from
// run to run.
func NewSoftKey(t testing.TB, keyType, application string) *SoftKey {
	t.Helper()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	return fromSecret(t, keyType, application, secret)
}

// NewSoftKeyFromSeed makes the key that the seed names: the same seed gives
// the same key on every run, and its signatures are the same bytes on every
// run too. That is for test vectors that are files.
//
// The private key is the SHA-256 of a fixed text and the seed, which anyone
// can compute. It is a test key.
func NewSoftKeyFromSeed(t testing.TB, keyType, application, seed string) *SoftKey {
	t.Helper()
	secret := sha256.Sum256([]byte("bunkhouse test key, not a secret: " + seed))
	return fromSecret(t, keyType, application, secret[:])
}

// fromSecret makes the key whose private half is the 32 bytes of secret.
func fromSecret(t testing.TB, keyType, application string, secret []byte) *SoftKey {
	t.Helper()
	k := &SoftKey{application: application}
	switch keyType {
	case sshsig.KeyTypeEd25519SK, sshsig.KeyTypeEd25519:
		private := ed25519.NewKeyFromSeed(secret)
		if keyType == sshsig.KeyTypeEd25519SK {
			k.wire = ssh.Marshal(struct {
				Type        string
				Key         []byte
				Application string
			}{keyType, private.Public().(ed25519.PublicKey), application})
		} else {
			k.wire = ssh.Marshal(struct {
				Type string
				Key  []byte
			}{keyType, private.Public().(ed25519.PublicKey)})
		}
		k.raw = func(_ testing.TB, data []byte) []byte { return ed25519.Sign(private, data) }
	case sshsig.KeyTypeECDSASK, sshsig.KeyTypeECDSA:
		// The secret is the private number itself. It is refused if it is
		// zero or not below the order of the curve, which for 32 random
		// bytes happens about once in 2^32 tries.
		private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), secret)
		if err != nil {
			t.Fatalf("no ECDSA key from this secret: %v", err)
		}
		point, err := private.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if keyType == sshsig.KeyTypeECDSASK {
			k.wire = ssh.Marshal(struct {
				Type        string
				Curve       string
				Point       []byte
				Application string
			}{keyType, "nistp256", point, application})
		} else {
			k.wire = ssh.Marshal(struct {
				Type  string
				Curve string
				Point []byte
			}{keyType, "nistp256", point})
		}
		k.raw = func(t testing.TB, data []byte) []byte {
			t.Helper()
			digest := sha256.Sum256(data)
			// With no source of randomness the signature is the one of
			// RFC 6979, the same every time.
			der, err := private.Sign(nil, digest[:], crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			var rs struct{ R, S *big.Int }
			if _, err := asn1.Unmarshal(der, &rs); err != nil {
				t.Fatal(err)
			}
			return ssh.Marshal(rs)
		}
	default:
		t.Fatalf("no soft key of type %q", keyType)
	}
	public, err := sshsig.ParsePublicKey(keyType + " " + base64.StdEncoding.EncodeToString(k.wire))
	if err != nil {
		t.Fatalf("soft key does not parse: %v", err)
	}
	k.public = public
	return k
}

// Public returns the public key, as an admins record would list it.
func (k *SoftKey) Public() *sshsig.PublicKey { return k.public }

// Wire returns the binary form of the public key.
func (k *SoftKey) Wire() []byte { return append([]byte(nil), k.wire...) }

// WithApplication returns a key with the same private half and the same
// public key that signs as if its FIDO application string were another one.
// Its signatures do not verify under the public key, whose binary form holds
// the first application string.
func (k *SoftKey) WithApplication(application string) *SoftKey {
	other := *k
	other.application = application
	return &other
}

// SignRaw returns the signature proper over data, in SSH form, as the key
// itself makes it: for a security key, what the authenticator returns when
// it is asked to sign data. Sign signs the same way, over the bytes that
// PROTOCOL.u2f gives. A test that builds a signature as another client of
// the key would uses SignRaw directly.
func (k *SoftKey) SignRaw(t testing.TB, data []byte) []byte {
	t.Helper()
	return k.raw(t, data)
}

// Signing is what a SoftKey signs. The blob that Sign returns says the same,
// so the signature in it is valid for the blob as it stands. A plain key has
// no flags and no counter, and ignores them.
type Signing struct {
	Namespace     string
	Reserved      string
	HashAlgorithm string // "sha512" or "sha256"
	Flags         byte
	Counter       uint32
}

// Good is what ssh-keygen signs in the namespace, with a key that was
// touched.
func Good(namespace string) Signing {
	return Signing{Namespace: namespace, HashAlgorithm: "sha512", Flags: 0x01, Counter: 7}
}

// Sign signs msg and returns the `sshsig` value of a signature entry: the
// base64 of the raw SSHSIG blob.
func (k *SoftKey) Sign(t testing.TB, msg []byte, s Signing) string {
	t.Helper()
	var hash []byte
	switch s.HashAlgorithm {
	case "sha512":
		sum := sha512.Sum512(msg)
		hash = sum[:]
	case "sha256":
		sum := sha256.Sum256(msg)
		hash = sum[:]
	default:
		t.Fatalf("no hash %q", s.HashAlgorithm)
	}
	magic := [6]byte{'S', 'S', 'H', 'S', 'I', 'G'}
	// PROTOCOL.sshsig: the key does not sign the message but this.
	signed := ssh.Marshal(struct {
		Magic         [6]byte
		Namespace     string
		Reserved      string
		HashAlgorithm string
		Hash          []byte
	}{magic, s.Namespace, s.Reserved, s.HashAlgorithm, hash})
	if !k.public.SecurityKey() {
		// A plain key signs that, and the signature field holds the
		// format and the signature proper only.
		return k.blob(s, ssh.Marshal(struct {
			Format string
			Proper []byte
		}{k.public.Type(), k.raw(t, signed)}))
	}

	// PROTOCOL.u2f: and a security key signs this in turn.
	application := sha256.Sum256([]byte(k.application))
	signedDigest := sha256.Sum256(signed)
	data := ssh.Marshal(struct {
		Application [32]byte
		Flags       byte
		Counter     uint32
		Signed      [32]byte
	}{application, s.Flags, s.Counter, signedDigest})

	// The signature field for a security key (PROTOCOL.u2f), inside the
	// SSHSIG blob (PROTOCOL.sshsig).
	signature := ssh.Marshal(struct {
		Format  string
		Proper  []byte
		Flags   byte
		Counter uint32
	}{k.public.Type(), k.raw(t, data), s.Flags, s.Counter})
	return k.blob(s, signature)
}

// blob returns the base64 of the SSHSIG blob around a signature field.
func (k *SoftKey) blob(s Signing, signature []byte) string {
	magic := [6]byte{'S', 'S', 'H', 'S', 'I', 'G'}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(struct {
		Magic         [6]byte
		Version       uint32
		PublicKey     []byte
		Namespace     string
		Reserved      string
		HashAlgorithm string
		Signature     []byte
	}{magic, 1, k.wire, s.Namespace, s.Reserved, s.HashAlgorithm, signature}))
}
