package sshsig_test

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
)

// FuzzVerify gives Verify arbitrary bytes as a signature, both as the text of
// an `sshsig` value and as the blob such a value encodes.
//
// Verify must not panic. And it must accept nothing but the six good
// signatures among the fixtures, each under its own key: anything else that
// it accepts is a forgery the fuzzer found.
//
//	go test -fuzz=FuzzVerify -fuzztime=60s -fuzzminimizetime=2s ./internal/signing/sshsig
//
// Without -fuzzminimizetime the fuzzer spends most of a short run shrinking
// inputs it found interesting, up to a minute each, and runs nothing new.
func FuzzVerify(f *testing.F) {
	msg := message(f)
	type signer struct {
		key  *sshsig.PublicKey
		good string // the one signature by this key that counts
	}
	var signers []signer
	for _, name := range []string{"ed25519-sk", "ecdsa-sk", "ed25519-sk-pin", "ecdsa-sk-pin", "plain-ed25519", "plain-ecdsa"} {
		signers = append(signers, signer{fixtureKey(f, name), fixture(f, name+".sshsig")})
	}

	// Seeds: every fixture, as its text and as its blob.
	values, err := filepath.Glob(filepath.Join("testdata", "*.sshsig"))
	if err != nil {
		f.Fatal(err)
	}
	for _, path := range values {
		value := fixture(f, filepath.Base(path))
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			f.Fatal(err)
		}
		f.Add([]byte(value))
		f.Add(raw)
	}
	f.Add([]byte(fixture(f, "ed25519-sk.armored")))
	f.Add([]byte(fixture(f, "ecdsa-sk.armored")))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, value := range []string{string(data), base64.StdEncoding.EncodeToString(data)} {
			for _, s := range signers {
				if err := sshsig.Verify(s.key, domain, msg, value); err == nil && value != s.good {
					t.Fatalf("accepted under %s: %q", s.key.Fingerprint(), value)
				}
			}
		}
	})
}

// FuzzParsePublicKey gives ParsePublicKey arbitrary text. It must not panic,
// and a key it accepts must be in the one accepted form: written out again it
// is the input, and it is of an allowed type.
//
//	go test -fuzz=FuzzParsePublicKey -fuzztime=30s -fuzzminimizetime=2s ./internal/signing/sshsig
func FuzzParsePublicKey(f *testing.F) {
	keys, err := filepath.Glob(filepath.Join("testdata", "*.pub"))
	if err != nil {
		f.Fatal(err)
	}
	for _, path := range keys {
		content, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(content))
		f.Add(strings.TrimSuffix(string(content), "\n"))
	}
	f.Add("")

	f.Fuzz(func(t *testing.T, text string) {
		key, err := sshsig.ParsePublicKey(text)
		if err != nil {
			if key != nil {
				t.Fatalf("an error and a key for %q", text)
			}
			return
		}
		if key.String() != text {
			t.Fatalf("accepted %q, which it writes out as %q", text, key.String())
		}
		if got := key.Type(); got != sshsig.KeyTypeEd25519SK && got != sshsig.KeyTypeECDSASK && got != sshsig.KeyTypeEd25519 && got != sshsig.KeyTypeECDSA {
			t.Fatalf("accepted a key of type %q", got)
		}
		if got := key.Fingerprint(); len(got) != len("SHA256:")+43 || !strings.HasPrefix(got, "SHA256:") {
			t.Fatalf("fingerprint %q", got)
		}
	})
}
