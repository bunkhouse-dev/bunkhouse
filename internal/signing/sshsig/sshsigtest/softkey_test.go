package sshsigtest_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

const (
	domain     = "bunkhouse-admins-v1"
	importPath = "bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// The four types of signing key, the two security keys first.
var allTypes = []string{sshsig.KeyTypeEd25519SK, sshsig.KeyTypeECDSASK, sshsig.KeyTypeEd25519, sshsig.KeyTypeECDSA}

// A key made from a seed is the same key on every run and signs the same
// bytes on every run, and what it signs counts as an admin signature.
func TestSeededKeysAreReproducible(t *testing.T) {
	msg := []byte(`{"domain":"bunkhouse-admins-v1"}`)
	for _, keyType := range allTypes {
		first := sshsigtest.NewSoftKeyFromSeed(t, keyType, "ssh:", "one")
		again := sshsigtest.NewSoftKeyFromSeed(t, keyType, "ssh:", "one")
		other := sshsigtest.NewSoftKeyFromSeed(t, keyType, "ssh:", "two")
		if first.Public().String() != again.Public().String() {
			t.Errorf("%s: one seed gave two keys", keyType)
		}
		if first.Public().String() == other.Public().String() {
			t.Errorf("%s: two seeds gave one key", keyType)
		}
		signature := first.Sign(t, msg, sshsigtest.Good(domain))
		if signature != again.Sign(t, msg, sshsigtest.Good(domain)) {
			t.Errorf("%s: one key signed one message as two different values", keyType)
		}
		if err := sshsig.Verify(first.Public(), domain, msg, signature); err != nil {
			t.Errorf("%s: the signature of a seeded key: %v", keyType, err)
		}
		if err := sshsig.Verify(other.Public(), domain, msg, signature); err == nil {
			t.Errorf("%s: the signature verifies under the key of another seed", keyType)
		}
	}
}

// A key that is not made from a seed is new every time.
func TestRandomKeysDiffer(t *testing.T) {
	for _, keyType := range allTypes {
		a := sshsigtest.NewSoftKey(t, keyType, "ssh:")
		b := sshsigtest.NewSoftKey(t, keyType, "ssh:")
		if a.Public().String() == b.Public().String() {
			t.Errorf("%s: two new keys are the same key", keyType)
		}
	}
}

// Wire is the binary form that the public key was parsed from, and
// WithApplication keeps the key and changes only what a security key signs.
func TestWireAndApplication(t *testing.T) {
	msg := []byte("message")
	for _, keyType := range allTypes {
		key := sshsigtest.NewSoftKeyFromSeed(t, keyType, "ssh:", "wire")
		_, encoded, _ := strings.Cut(key.Public().String(), " ")
		if encoded != base64.StdEncoding.EncodeToString(key.Wire()) {
			t.Errorf("%s: Wire is not the binary form of the public key", keyType)
		}
		moved := key.WithApplication("ssh:other")
		if moved.Public().String() != key.Public().String() {
			t.Errorf("%s: WithApplication changed the public key", keyType)
		}
		// A plain key has no application, and signs the same either way.
		err := sshsig.Verify(key.Public(), domain, msg, moved.Sign(t, msg, sshsigtest.Good(domain)))
		if (err == nil) == key.Public().SecurityKey() {
			t.Errorf("%s: a signature for another application: %v", keyType, err)
		}
	}
}

// "Only test files and other test-support packages import this package." The
// package links testing and holds private keys that anyone can compute, so no
// program may link it, however indirectly.
func TestOnlyTestFilesImportThis(t *testing.T) {
	sshsigtest.OnlyTestsImport(t, importPath)
}
