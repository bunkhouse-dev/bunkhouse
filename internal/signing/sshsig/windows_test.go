package sshsig_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/signing/sshsig"
)

// Windows' OpenSSH reaches a security key through Windows' WebAuthn API and
// still writes the signature in the key's own format, which C2 counts. It
// never writes the WebAuthn format, which C2 refuses. The steps, from
// Microsoft's OpenSSH (sk_sign in sk-usbhid.c and sshsk_sign in ssh-sk.c) and
// libfido2's Windows backend (pack_cd in winhello.c):
//
//  1. OpenSSH hands the API, as the client data, the bytes that
//     PROTOCOL.sshsig says a key signs.
//  2. The API hashes the client data with SHA-256 and does not parse it.
//  3. The authenticator signs its authenticator data (the SHA-256 of the
//     application, the flags and the counter) followed by that hash.
//  4. OpenSSH writes the signature under the key's own type, with the flags
//     and the counter after it.
//
// This builds a signature by those steps, without SoftKey.Sign, and Verify
// must accept it: Windows' OpenSSH signs in the key's own format.
func TestWindowsOpenSSHSignatures(t *testing.T) {
	msg := message(t)
	const (
		application = "ssh:"
		counter     = 42
		webauthn    = "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"
	)
	for _, keyType := range []string{sshsig.KeyTypeECDSASK, sshsig.KeyTypeEd25519SK} {
		// 0x01 is a touch. 0x05 is a touch and a PIN, which Windows asks
		// for when the key was made with -O verify-required.
		for _, flags := range []byte{0x01, 0x05} {
			key := newSoftKey(t, keyType, application)

			// 1. The client data: what the key signs for SSHSIG.
			messageHash := sha512.Sum512(msg)
			clientData := ssh.Marshal(struct {
				Magic         [6]byte
				Namespace     string
				Reserved      string
				HashAlgorithm string
				Hash          []byte
			}{[6]byte{'S', 'S', 'H', 'S', 'I', 'G'}, domain, "", "sha512", messageHash[:]})
			// 2. Windows hashes it.
			clientDataHash := sha256.Sum256(clientData)
			// 3. The authenticator signs its data and that hash.
			authenticatorData := ssh.Marshal(struct {
				Application [32]byte
				Flags       byte
				Counter     uint32
			}{sha256.Sum256([]byte(application)), flags, counter})
			proper := key.SignRaw(t, append(authenticatorData, clientDataHash[:]...))
			// 4. OpenSSH writes it under the key's own type.
			signature := encode(blob{
				Magic:         [6]byte{'S', 'S', 'H', 'S', 'I', 'G'},
				Version:       1,
				PublicKey:     key.Wire(),
				Namespace:     domain,
				HashAlgorithm: "sha512",
				Signature:     ssh.Marshal(inner{keyType, proper, flags, counter}),
			})

			if err := sshsig.Verify(key.Public(), domain, msg, signature); err != nil {
				t.Errorf("%s, flags 0x%02x: a signature made as Windows' OpenSSH makes it: %v", keyType, flags, err)
			}
			// The same bytes under the WebAuthn name do not count: C2
			// counts the key's own format only.
			relabelled := editInner(t, signature, func(in *inner) { in.Format = webauthn })
			if err := sshsig.Verify(key.Public(), domain, msg, relabelled); !errors.Is(err, sshsig.ErrSignatureType) {
				t.Errorf("%s, flags 0x%02x, under the WebAuthn name: got %v, want ErrSignatureType", keyType, flags, err)
			}
		}
	}
}
