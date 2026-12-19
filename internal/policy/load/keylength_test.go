package load_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/policy/load"
)

// C1, "people/keys/", and C2, "Encodings": an SSH key is at most 1,024
// characters, the comment not counted. With an application string of 677
// bytes a security key is 1,023 characters; one byte more makes it 1,027.
func TestKeyLineLength(t *testing.T) {
	const typ = "sk-ssh-ed25519@openssh.com"
	point := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	key := func(app int) string {
		return typ + " " + base64.StdEncoding.EncodeToString(ssh.Marshal(struct {
			Type, Key, App string
		}{typ, string(point), string(bytes.Repeat([]byte("a"), app))}))
	}
	if k := key(677); len(k) != 1023 {
		t.Fatalf("the longest key is %d characters", len(k))
	} else if _, msg := load.ParseKeyLine(k + " a comment that is not counted"); msg != "" {
		t.Errorf("a key of 1,023 characters: %s", msg)
	}
	if k := key(678); len(k) != 1027 {
		t.Fatalf("the key past the limit is %d characters", len(k))
	} else if _, msg := load.ParseKeyLine(k); msg == "" {
		t.Error("a key of 1,027 characters was accepted")
	}
}
