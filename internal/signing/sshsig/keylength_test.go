package sshsig_test

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/signing/sshsig"
)

// C2, "Encodings": an SSH key is at most 1,024 characters. With an
// application string of 677 bytes a security key is 1,023 characters; one
// byte more makes it 1,027.
func TestParsePublicKeyLength(t *testing.T) {
	point := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	key := func(app int) string {
		return keyText(sshsig.KeyTypeEd25519SK, ssh.Marshal(struct {
			Type, Key, App string
		}{sshsig.KeyTypeEd25519SK, string(point), string(bytes.Repeat([]byte("a"), app))}))
	}
	if k := key(677); len(k) != 1023 {
		t.Fatalf("the longest key is %d characters", len(k))
	} else if _, err := sshsig.ParsePublicKey(k); err != nil {
		t.Errorf("a key of 1,023 characters: %v", err)
	}
	if k := key(678); len(k) != 1027 {
		t.Fatalf("the key past the limit is %d characters", len(k))
	} else if _, err := sshsig.ParsePublicKey(k); err == nil {
		t.Error("a key of 1,027 characters was accepted")
	}
}
