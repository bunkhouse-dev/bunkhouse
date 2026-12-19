// Package signertest is the signer backend for tests: it signs with a
// function the test gives it, usually a sshsigtest.SoftKey, a security key
// in software. It counts the signatures it was asked for, which for a
// security key is the number of touches.
package signertest

import (
	"context"

	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/signing/sshsig"
)

// Func is a signer that calls Fn.
type Func struct {
	// PublicKey is the key Fn signs with.
	PublicKey *sshsig.PublicKey

	// Fn returns the raw SSHSIG blob of message in namespace.
	Fn func(namespace string, message []byte) ([]byte, error)

	// Calls counts the calls to Sign.
	Calls int
}

var _ signer.Signer = (*Func)(nil)

// Key returns PublicKey.
func (f *Func) Key() *sshsig.PublicKey { return f.PublicKey }

// Sign calls Fn.
func (f *Func) Sign(_ context.Context, namespace string, message []byte) ([]byte, error) {
	f.Calls++
	return f.Fn(namespace, message)
}
