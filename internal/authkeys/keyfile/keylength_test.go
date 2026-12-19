package keyfile

import (
	"bytes"
	"testing"
)

// C2, "Encodings": an SSH key is at most 1,024 characters. With an
// application string of 677 bytes a security key is 1,023 characters; one
// byte more makes it 1,027.
func TestCheckKeyLength(t *testing.T) {
	key := func(app int) string {
		return line(TypeEd25519SK, wire([]byte(TypeEd25519SK), ed25519Point(), bytes.Repeat([]byte("a"), app)))
	}
	if k := key(677); len(k) != 1023 {
		t.Fatalf("the longest key is %d characters", len(k))
	} else if _, err := CheckKey(k); err != nil {
		t.Errorf("a key of 1,023 characters: %v", err)
	}
	if k := key(678); len(k) != 1027 {
		t.Fatalf("the key past the limit is %d characters", len(k))
	} else if _, err := CheckKey(k); err == nil {
		t.Error("a key of 1,027 characters was accepted")
	}
}
