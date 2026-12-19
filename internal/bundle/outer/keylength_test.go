package outer

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"bunkhouse.io/internal/signing"
)

// C2, "Encodings": an SSH key is at most 1,024 characters. With an
// application string of 677 bytes a security key is 1,023 characters; one
// byte more makes it 1,027.
func TestLoginKeyLength(t *testing.T) {
	point := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	key := func(app int) string {
		blob := appendWire(nil, []byte(keyEd25519SK))
		blob = appendWire(blob, point)
		blob = appendWire(blob, bytes.Repeat([]byte("a"), app))
		return keyEd25519SK + " " + signing.EncodeBase64(blob)
	}
	if k := key(677); len(k) != 1023 {
		t.Fatalf("the longest key is %d characters", len(k))
	} else if err := checkLoginKey(k); err != nil {
		t.Errorf("a key of 1,023 characters: %v", err)
	}
	if k := key(678); len(k) != 1027 {
		t.Fatalf("the key past the limit is %d characters", len(k))
	} else if err := checkLoginKey(k); err == nil {
		t.Error("a key of 1,027 characters was accepted")
	}
}
