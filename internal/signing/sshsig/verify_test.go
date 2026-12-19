package sshsig_test

import (
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/signing/sshsig"
)

// Every rule is tested twice where it can be: on a signature the real
// ssh-keygen made (the fixtures), and on one a software key made here, which
// can break a single rule and stay valid in every other way. The rules are
// those of C2, "Admin signatures", unless a test names another section.

// The fixtures, each with what ssh-keygen -Y verify said about it (recorded in
// testdata/openssh-verify.txt) and what Verify must say.
func TestOpenSSHFixtures(t *testing.T) {
	msg := message(t)
	for _, c := range []struct {
		signature string // testdata/<signature>
		key       string // testdata/<key>.pub
		want      error
		rule      string
	}{
		// ssh-keygen accepts these, and so must we.
		{"ed25519-sk.sshsig", "ed25519-sk", nil, "a good signature"},
		{"ecdsa-sk.sshsig", "ecdsa-sk", nil, "a good signature"},
		{"ed25519-sk-pin.sshsig", "ed25519-sk-pin", nil, "user verification on top of presence is fine"},
		{"ecdsa-sk-pin.sshsig", "ecdsa-sk-pin", nil, "user verification on top of presence is fine"},
		{"plain-ed25519.sshsig", "plain-ed25519", nil, "a plain key of one of the four allowed types"},
		{"plain-ecdsa.sshsig", "plain-ecdsa", nil, "a plain key of one of the four allowed types"},

		// ssh-keygen refuses these too.
		{"ed25519-sk.other-namespace.sshsig", "ed25519-sk", sshsig.ErrNamespace, "the namespace equals the expected domain"},
		{"ecdsa-sk.other-namespace.sshsig", "ecdsa-sk", sshsig.ErrNamespace, "the namespace equals the expected domain"},
		{"ed25519-sk-other.sshsig", "ed25519-sk", sshsig.ErrWrongKey, "the public key inside is the expected key"},
		{"ecdsa-sk-other.sshsig", "ecdsa-sk", sshsig.ErrWrongKey, "the public key inside is the expected key"},
		{"ed25519-sk.sshsig", "ecdsa-sk", sshsig.ErrWrongKey, "a signature of one type, a key of the other"},
		{"ecdsa-sk.sshsig", "ed25519-sk", sshsig.ErrWrongKey, "a signature of one type, a key of the other"},
		{"ed25519-sk.trailing.sshsig", "ed25519-sk", sshsig.ErrTrailing, "nothing after the last field"},
		{"ecdsa-sk.trailing.sshsig", "ecdsa-sk", sshsig.ErrTrailing, "nothing after the last field"},
		{"plain-ed25519.other-namespace.sshsig", "plain-ed25519", sshsig.ErrNamespace, "the namespace equals the expected domain"},
		{"plain-ecdsa.other-namespace.sshsig", "plain-ecdsa", sshsig.ErrNamespace, "the namespace equals the expected domain"},
		{"plain-ed25519.trailing.sshsig", "plain-ed25519", sshsig.ErrTrailing, "nothing after the last field"},
		{"plain-ecdsa.trailing.sshsig", "plain-ecdsa", sshsig.ErrTrailing, "nothing after the last field"},
		{"plain-ed25519.sshsig", "ed25519-sk", sshsig.ErrWrongKey, "a plain key's signature, a security key"},
		{"plain-ecdsa.sshsig", "ecdsa-sk", sshsig.ErrWrongKey, "a plain key's signature, a security key"},
		{"ed25519-sk.sshsig", "plain-ed25519", sshsig.ErrWrongKey, "a security key's signature, a plain key"},

		// ssh-keygen accepts all of these. C2 does not.
		{"ed25519-sk-notouch.sshsig", "ed25519-sk-notouch", sshsig.ErrUserPresence, "the user-presence flag is set"},
		{"ecdsa-sk-notouch.sshsig", "ecdsa-sk-notouch", sshsig.ErrUserPresence, "the user-presence flag is set"},
		{"ed25519-sk.sha256.sshsig", "ed25519-sk", sshsig.ErrHashAlgorithm, "the hash algorithm is sha512"},
		{"ecdsa-sk.sha256.sshsig", "ecdsa-sk", sshsig.ErrHashAlgorithm, "the hash algorithm is sha512"},
		{"ed25519-sk.reserved.sshsig", "ed25519-sk", sshsig.ErrReserved, "an empty reserved field"},
		{"ecdsa-sk.reserved.sshsig", "ecdsa-sk", sshsig.ErrReserved, "an empty reserved field"},
		{"plain-ed25519.sha256.sshsig", "plain-ed25519", sshsig.ErrHashAlgorithm, "the hash algorithm is sha512"},
		{"plain-ecdsa.sha256.sshsig", "plain-ecdsa", sshsig.ErrHashAlgorithm, "the hash algorithm is sha512"},
		{"plain-ed25519.reserved.sshsig", "plain-ed25519", sshsig.ErrReserved, "an empty reserved field"},
		{"plain-ecdsa.reserved.sshsig", "plain-ecdsa", sshsig.ErrReserved, "an empty reserved field"},
		{"plain-rsa.sshsig", "ecdsa-sk", sshsig.ErrKeyType, "the key is of one of the four allowed types"},
		{"plain-rsa.sshsig", "plain-ed25519", sshsig.ErrKeyType, "the key is of one of the four allowed types"},
		{"ed25519-sk.armored", "ed25519-sk", sshsig.ErrArmored, "sshsig is the base64 of the raw blob"},
		{"ecdsa-sk.armored", "ecdsa-sk", sshsig.ErrArmored, "sshsig is the base64 of the raw blob"},
	} {
		t.Run(c.signature+" under "+c.key, func(t *testing.T) {
			err := sshsig.Verify(fixtureKey(t, c.key), domain, msg, fixture(t, c.signature))
			if !errors.Is(err, c.want) {
				t.Errorf("rule %q: got %v, want %v", c.rule, err, c.want)
			}
		})
	}
}

// testdata/README.md quotes what ssh-keygen said. The quote is the file the
// fixture script wrote.
func TestReadmeQuotesOpenSSH(t *testing.T) {
	if !strings.Contains(fixture(t, "README.md"), "```\n"+fixture(t, "openssh-verify.txt")+"\n```") {
		t.Error("testdata/README.md does not quote testdata/openssh-verify.txt as it is now")
	}
}

// The fixtures are what their names say: the flags that the software security
// key set, and the hash algorithm that ssh-keygen was asked for. A plain
// key's signature field holds the format and the signature proper, and
// nothing after them.
func TestFixturesAreWhatTheyClaim(t *testing.T) {
	for name, want := range map[string]struct {
		flags byte
		hash  string
	}{
		"ed25519-sk.sshsig":         {0x01, "sha512"},
		"ecdsa-sk.sshsig":           {0x01, "sha512"},
		"ed25519-sk-pin.sshsig":     {0x05, "sha512"},
		"ecdsa-sk-pin.sshsig":       {0x05, "sha512"},
		"ed25519-sk-notouch.sshsig": {0x00, "sha512"},
		"ecdsa-sk-notouch.sshsig":   {0x00, "sha512"},
		"ed25519-sk.sha256.sshsig":  {0x01, "sha256"},
		"ecdsa-sk.sha256.sshsig":    {0x01, "sha256"},
	} {
		b := decode(t, fixture(t, name))
		var in inner
		if err := ssh.Unmarshal(b.Signature, &in); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if in.Flags != want.flags || b.HashAlgorithm != want.hash || b.Reserved != "" || b.Version != 1 {
			t.Errorf("%s: flags 0x%02x, hash %q, reserved %q, version %d", name, in.Flags, b.HashAlgorithm, b.Reserved, b.Version)
		}
	}
	for name, want := range map[string]struct{ format, hash string }{
		"plain-ed25519.sshsig":        {sshsig.KeyTypeEd25519, "sha512"},
		"plain-ecdsa.sshsig":          {sshsig.KeyTypeECDSA, "sha512"},
		"plain-ed25519.sha256.sshsig": {sshsig.KeyTypeEd25519, "sha256"},
		"plain-ecdsa.sha256.sshsig":   {sshsig.KeyTypeECDSA, "sha256"},
	} {
		b := decode(t, fixture(t, name))
		var in plainInner
		if err := ssh.Unmarshal(b.Signature, &in); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if in.Format != want.format || b.HashAlgorithm != want.hash || b.Reserved != "" || b.Version != 1 {
			t.Errorf("%s: format %q, hash %q, reserved %q, version %d", name, in.Format, b.HashAlgorithm, b.Reserved, b.Version)
		}
	}
}

// "The signature verifies over the payload bytes."
func TestAlteredMessage(t *testing.T) {
	msg := message(t)
	flipped := append([]byte{}, msg...)
	flipped[len(flipped)/2] ^= 0x01
	for _, name := range fixtureKeys {
		key, signature := fixtureKey(t, name), fixture(t, name+".sshsig")
		for what, altered := range map[string][]byte{
			"one bit changed":    flipped,
			"a byte added":       append(append([]byte{}, msg...), '\n'),
			"the last byte gone": msg[:len(msg)-1],
			"nothing":            nil,
		} {
			if err := sshsig.Verify(key, domain, altered, signature); !errors.Is(err, sshsig.ErrSignature) {
				t.Errorf("%s, message with %s: got %v, want ErrSignature", name, what, err)
			}
		}
	}
}

// No bit of a good signature can change and the signature still count.
func TestEveryBitIsCovered(t *testing.T) {
	msg := message(t)
	for _, name := range fixtureKeys {
		key := fixtureKey(t, name)
		raw, err := base64.StdEncoding.DecodeString(fixture(t, name+".sshsig"))
		if err != nil {
			t.Fatal(err)
		}
		for i := range raw {
			for bit := range 8 {
				raw[i] ^= 1 << bit
				if err := sshsig.Verify(key, domain, msg, base64.StdEncoding.EncodeToString(raw)); err == nil {
					t.Errorf("%s: accepted with bit %d of byte %d changed", name, bit, i)
				}
				raw[i] ^= 1 << bit
			}
		}
	}
}

// "Nothing after the last field", and a blob that is cut short.
func TestTruncatedAndTrailing(t *testing.T) {
	msg := message(t)
	for _, name := range fixtureKeys {
		key := fixtureKey(t, name)
		raw, err := base64.StdEncoding.DecodeString(fixture(t, name+".sshsig"))
		if err != nil {
			t.Fatal(err)
		}
		for n := range len(raw) {
			err := sshsig.Verify(key, domain, msg, base64.StdEncoding.EncodeToString(raw[:n]))
			if !errors.Is(err, sshsig.ErrMalformed) {
				t.Errorf("%s cut to %d bytes: got %v, want ErrMalformed", name, n, err)
			}
		}
		for _, extra := range []string{"\x00", "\x00\x00\x00\x00", "x", string(raw)} {
			err := sshsig.Verify(key, domain, msg, base64.StdEncoding.EncodeToString(append(raw[:len(raw):len(raw)], extra...)))
			if !errors.Is(err, sshsig.ErrTrailing) {
				t.Errorf("%s with %d bytes after it: got %v, want ErrTrailing", name, len(extra), err)
			}
		}

		good := fixture(t, name+".sshsig")
		// Bytes after the counter, or after a plain key's signature proper,
		// inside the signature field. For a plain key flags and a counter
		// are such bytes.
		inside := edit(t, good, func(b *blob) { b.Signature = append(b.Signature, 0) })
		if err := sshsig.Verify(key, domain, msg, inside); !errors.Is(err, sshsig.ErrTrailing) {
			t.Errorf("%s with a byte at the end of the signature field: got %v, want ErrTrailing", name, err)
		}
		if !key.SecurityKey() {
			withFlags := edit(t, good, func(b *blob) { b.Signature = append(b.Signature, 1, 0, 0, 0, 7) })
			if err := sshsig.Verify(key, domain, msg, withFlags); !errors.Is(err, sshsig.ErrTrailing) {
				t.Errorf("%s with flags and a counter: got %v, want ErrTrailing", name, err)
			}
		}
		// The signature field cut short: the counter, or the signature
		// proper, is missing a byte.
		short := edit(t, good, func(b *blob) { b.Signature = b.Signature[:len(b.Signature)-1] })
		if err := sshsig.Verify(key, domain, msg, short); !errors.Is(err, sshsig.ErrMalformed) {
			t.Errorf("%s with a signature field one byte short: got %v, want ErrMalformed", name, err)
		}
		// A byte after the key, inside the public key field. The field is
		// then not the expected key.
		padded := edit(t, good, func(b *blob) { b.PublicKey = append(b.PublicKey, 0) })
		if err := sshsig.Verify(key, domain, msg, padded); !errors.Is(err, sshsig.ErrWrongKey) {
			t.Errorf("%s with a byte after the key: got %v, want ErrWrongKey", name, err)
		}
		// A public key field that holds nothing.
		empty := edit(t, good, func(b *blob) { b.PublicKey = nil })
		if err := sshsig.Verify(key, domain, msg, empty); !errors.Is(err, sshsig.ErrMalformed) {
			t.Errorf("%s with an empty public key field: got %v, want ErrMalformed", name, err)
		}
	}
}

// C2, "Encodings" and "Limits": the value is base64 with padding and no line
// breaks that encodes back to itself, of the raw blob, and at most 4 KiB.
func TestSignatureEncoding(t *testing.T) {
	msg := message(t)
	// With this FIDO application the blob is 235 bytes, so its base64 ends in
	// padding whatever the key.
	key := newSoftKey(t, sshsig.KeyTypeEd25519SK, "ssh:b")
	good := key.Sign(t, msg, good())
	if !strings.HasSuffix(good, "==") {
		t.Fatal("this test needs a signature whose base64 ends in padding")
	}
	unpadded := strings.TrimRight(good, "=")
	last := len(unpadded) - 1 // the last character that carries bits
	// A random signature may have no + or / to swap, so put one character of
	// the URL alphabet in where it has none.
	urlForm := strings.NewReplacer("+", "-", "/", "_").Replace(good)
	if urlForm == good {
		urlForm = good[:10] + "-" + good[11:]
	}
	armored := fixture(t, "ecdsa-sk.armored")
	armorLines := strings.Split(armored, "\n")
	for name, c := range map[string]struct {
		value string
		want  error
	}{
		"nothing":                       {"", sshsig.ErrMalformed},
		"a newline at the end":          {good + "\n", sshsig.ErrEncoding},
		"a line break inside":           {good[:70] + "\n" + good[70:], sshsig.ErrEncoding},
		"the armor lines taken off":     {strings.Join(armorLines[1:len(armorLines)-1], "\n"), sshsig.ErrEncoding},
		"unpadded base64":               {unpadded, sshsig.ErrEncoding},
		"the URL alphabet":              {urlForm, sshsig.ErrEncoding},
		"spare bits that are not 0":     {unpadded[:last] + string(unpadded[last]+1) + "==", sshsig.ErrEncoding},
		"a space at the end":            {good + " ", sshsig.ErrEncoding},
		"hex":                           {"5353485349470000", sshsig.ErrMalformed},
		"armored":                       {armored, sshsig.ErrArmored},
		"armored, with a final newline": {armored + "\n", sshsig.ErrArmored},
		"the base64 of the armored text": {
			base64.StdEncoding.EncodeToString([]byte(armored + "\n")), sshsig.ErrArmored,
		},
		"another kind of blob":   {base64.StdEncoding.EncodeToString([]byte("PGPSIG\x00\x00\x00\x01 and so on")), sshsig.ErrMalformed},
		"4 KiB and one byte":     {strings.Repeat("A", sshsig.MaxSignatureLen+1), sshsig.ErrTooLong},
		"a megabyte":             {strings.Repeat("A", 1<<20), sshsig.ErrTooLong},
		"exactly 4 KiB of zeros": {strings.Repeat("A", sshsig.MaxSignatureLen), sshsig.ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			if c.value == good {
				t.Fatal("the case does not differ from the good signature")
			}
			if err := sshsig.Verify(key.Public(), domain, msg, c.value); !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
		})
	}
	if err := sshsig.Verify(key.Public(), domain, msg, good); err != nil {
		t.Errorf("the good signature: %v", err)
	}
}

// The software key signs the way ssh-keygen does, so Verify accepts it. The
// tests below rely on that. The FIDO application string is part of the key
// and is not constrained by C2, so any is accepted.
func TestSoftKey(t *testing.T) {
	msg := message(t)
	for _, keyType := range allTypes {
		for _, application := range []string{"ssh:", "ssh:bunkhouse", ""} {
			key := newSoftKey(t, keyType, application)
			if err := sshsig.Verify(key.Public(), domain, msg, key.Sign(t, msg, good())); err != nil {
				t.Errorf("%s with application %q: %v", keyType, application, err)
			}
		}
	}
}

// Each rule broken by itself, in a signature that is valid in every other way:
// the key really signed what the blob says.
func TestEachRule(t *testing.T) {
	msg := message(t)
	// The type of the other algorithm, and the type of the same algorithm
	// on the other side of the line between security keys and plain keys.
	otherAlgorithm := map[string]string{
		sshsig.KeyTypeEd25519SK: sshsig.KeyTypeECDSASK, sshsig.KeyTypeECDSASK: sshsig.KeyTypeEd25519SK,
		sshsig.KeyTypeEd25519: sshsig.KeyTypeECDSA, sshsig.KeyTypeECDSA: sshsig.KeyTypeEd25519,
	}
	otherKind := map[string]string{
		sshsig.KeyTypeEd25519SK: sshsig.KeyTypeEd25519, sshsig.KeyTypeEd25519: sshsig.KeyTypeEd25519SK,
		sshsig.KeyTypeECDSASK: sshsig.KeyTypeECDSA, sshsig.KeyTypeECDSA: sshsig.KeyTypeECDSASK,
	}
	for _, keyType := range allTypes {
		t.Run(keyType, func(t *testing.T) {
			key := newSoftKey(t, keyType, "ssh:")
			other := newSoftKey(t, keyType, "ssh:")
			otherType := newSoftKey(t, otherAlgorithm[keyType], "ssh:")
			otherKindKey := newSoftKey(t, otherKind[keyType], "ssh:")
			security := key.Public().SecurityKey()

			signed := func(change func(*signing)) string {
				s := good()
				change(&s)
				return key.Sign(t, msg, s)
			}
			plain := key.Sign(t, msg, good())
			// withFormat returns the good signature with the format in its
			// signature field changed, whatever follows it.
			withFormat := func(format string) string {
				return edit(t, plain, func(b *blob) {
					var field struct {
						Format string
						Rest   []byte `ssh:"rest"`
					}
					if err := ssh.Unmarshal(b.Signature, &field); err != nil {
						t.Fatal(err)
					}
					field.Format = format
					b.Signature = ssh.Marshal(field)
				})
			}

			type ruleCase struct {
				rule      string
				signature string
				want      error
			}
			cases := []ruleCase{
				{"a good signature", plain, nil},

				// "The blob is SSHSIG version 1, with an empty reserved field
				// and nothing after the last field."
				{"version 0", edit(t, plain, func(b *blob) { b.Version = 0 }), sshsig.ErrVersion},
				{"version 2", edit(t, plain, func(b *blob) { b.Version = 2 }), sshsig.ErrVersion},
				{"version 1 in the wrong byte order", edit(t, plain, func(b *blob) { b.Version = 1 << 24 }), sshsig.ErrVersion},
				{"another magic", edit(t, plain, func(b *blob) { b.Magic[5] = 'N' }), sshsig.ErrMalformed},
				{"a reserved field that the key signed", signed(func(s *signing) { s.Reserved = "x" }), sshsig.ErrReserved},
				{"a reserved field that the key did not sign", edit(t, plain, func(b *blob) { b.Reserved = "x" }), sshsig.ErrReserved},
				{"a reserved field of one zero byte", edit(t, plain, func(b *blob) { b.Reserved = "\x00" }), sshsig.ErrReserved},

				// "The namespace equals the domain the verifier expects."
				{"signed for another domain", signed(func(s *signing) { s.Namespace = otherDomain }), sshsig.ErrNamespace},
				{"signed for another domain, relabelled", edit(t, signed(func(s *signing) { s.Namespace = otherDomain }),
					func(b *blob) { b.Namespace = domain }), sshsig.ErrSignature},
				{"the domain with a byte after it", signed(func(s *signing) { s.Namespace = domain + "\x00" }), sshsig.ErrNamespace},
				{"the domain in capitals", signed(func(s *signing) { s.Namespace = strings.ToUpper(domain) }), sshsig.ErrNamespace},
				{"an empty namespace", signed(func(s *signing) { s.Namespace = "" }), sshsig.ErrNamespace},

				// "The hash algorithm is sha512."
				{"sha256, which the key signed", signed(func(s *signing) { s.HashAlgorithm = "sha256" }), sshsig.ErrHashAlgorithm},
				{"sha512 relabelled sha256", edit(t, plain, func(b *blob) { b.HashAlgorithm = "sha256" }), sshsig.ErrHashAlgorithm},
				{"SHA512 in capitals", edit(t, plain, func(b *blob) { b.HashAlgorithm = "SHA512" }), sshsig.ErrHashAlgorithm},
				{"sha256 relabelled sha512", edit(t, signed(func(s *signing) { s.HashAlgorithm = "sha256" }),
					func(b *blob) { b.HashAlgorithm = "sha512" }), sshsig.ErrSignature},

				// "The public key inside the blob ... is listed ... and is of type ..."
				{"signed by another key", other.Sign(t, msg, good()), sshsig.ErrWrongKey},
				{"signed by another key, with the expected key put in its place",
					edit(t, other.Sign(t, msg, good()), func(b *blob) { b.PublicKey = key.Wire() }), sshsig.ErrSignature},
				{"signed by a key of the other type", otherType.Sign(t, msg, good()), sshsig.ErrWrongKey},
				{"signed by a key of the other type, with the expected key put in its place",
					edit(t, otherType.Sign(t, msg, good()), func(b *blob) { b.PublicKey = key.Wire() }), sshsig.ErrSignatureType},
				{"signed by a key of the same algorithm on the other side of the sk- line", otherKindKey.Sign(t, msg, good()), sshsig.ErrWrongKey},
				{"signed by a key of the same algorithm on the other side of the sk- line, with the expected key put in its place",
					edit(t, otherKindKey.Sign(t, msg, good()), func(b *blob) { b.PublicKey = key.Wire() }), sshsig.ErrSignatureType},
				{"the format of the other key type", withFormat(otherType.Public().Type()), sshsig.ErrSignatureType},
				{"the format of the same algorithm on the other side of the sk- line", withFormat(otherKindKey.Public().Type()), sshsig.ErrSignatureType},
				{"the WebAuthn format, which OpenSSH takes for sk-ecdsa keys", withFormat("webauthn-sk-ecdsa-sha2-nistp256@openssh.com"), sshsig.ErrSignatureType},
				{"the format of an RSA key", withFormat("rsa-sha2-512"), sshsig.ErrSignatureType},

				// "The signature verifies over the payload bytes."
				{"a signature over another message", key.Sign(t, append([]byte("x"), msg...), good()), sshsig.ErrSignature},
				{"no signature proper", editProper(t, plain, func([]byte) []byte { return nil }), sshsig.ErrMalformed},
				{"a signature proper with a byte after it", editProper(t, plain, func(p []byte) []byte { return append(p, 0) }), sshsig.ErrMalformed},
			}
			if security {
				withFlags := func(flags byte) string {
					return signed(func(s *signing) { s.Flags = flags })
				}
				cases = append(cases, []ruleCase{
					{"the same key under another FIDO application", key.WithApplication("ssh:other").Sign(t, msg, good()), sshsig.ErrSignature},

					// "For an sk- key, the security key's user-presence flag is set."
					{"flags 0x00: no touch", withFlags(0x00), sshsig.ErrUserPresence},
					{"flags 0x04: a PIN and no touch", withFlags(0x04), sshsig.ErrUserPresence},
					{"flags 0xfe: every bit but presence", withFlags(0xfe), sshsig.ErrUserPresence},
					{"flags 0x05: a touch and a PIN", withFlags(0x05), nil},
					{"flags 0xff: every bit", withFlags(0xff), nil},
					{"no touch, with the flag set afterwards", editInner(t, withFlags(0x00), func(in *inner) { in.Flags = 0x01 }), sshsig.ErrSignature},
					{"a touch, with the PIN flag set afterwards", editInner(t, plain, func(in *inner) { in.Flags = 0x05 }), sshsig.ErrSignature},
					{"another counter than the key signed", editInner(t, plain, func(in *inner) { in.Counter++ }), sshsig.ErrSignature},
					{"the highest counter", signed(func(s *signing) { s.Counter = 1<<32 - 1 }), nil},
					{"the flags and the counter gone", edit(t, plain, func(b *blob) { b.Signature = b.Signature[:len(b.Signature)-5] }), sshsig.ErrMalformed},
				}...)
			} else {
				// "The signature field holds the signature and nothing
				// more": a plain key has no flags, so none is checked, and
				// flags and a counter after the signature are extra bytes.
				cases = append(cases, []ruleCase{
					{"flags 0x00 asked of a plain key, which has none", signed(func(s *signing) { s.Flags = 0x00 }), nil},
					{"flags and a counter after the signature proper", edit(t, plain, func(b *blob) { b.Signature = append(b.Signature, 1, 0, 0, 0, 7) }), sshsig.ErrTrailing},
					{"a field in the layout of an sk- key", editPlainInner(t, plain, func(in *plainInner) {
						in.Proper = append(in.Proper, 1, 0, 0, 0, 7)
					}), sshsig.ErrMalformed},
				}...)
			}
			for _, c := range cases {
				if err := sshsig.Verify(key.Public(), domain, msg, c.signature); !errors.Is(err, c.want) {
					t.Errorf("%s: got %v, want %v", c.rule, err, c.want)
				}
			}

			// The same good signature is refused under every other key and
			// in every other domain.
			if err := sshsig.Verify(other.Public(), domain, msg, plain); !errors.Is(err, sshsig.ErrWrongKey) {
				t.Errorf("under another key: got %v, want ErrWrongKey", err)
			}
			if err := sshsig.Verify(otherType.Public(), domain, msg, plain); !errors.Is(err, sshsig.ErrWrongKey) {
				t.Errorf("under a key of the other type: got %v, want ErrWrongKey", err)
			}
			if err := sshsig.Verify(otherKindKey.Public(), domain, msg, plain); !errors.Is(err, sshsig.ErrWrongKey) {
				t.Errorf("under a key on the other side of the sk- line: got %v, want ErrWrongKey", err)
			}
			for _, expected := range []string{otherDomain, "", domain + " ", "file"} {
				if err := sshsig.Verify(key.Public(), expected, msg, plain); !errors.Is(err, sshsig.ErrNamespace) {
					t.Errorf("expecting domain %q: got %v, want ErrNamespace", expected, err)
				}
			}
			// SSHSIG has no empty namespace, and no object has an empty domain.
			// Expecting one is refused even for a signature made in it.
			inNone := signed(func(s *signing) { s.Namespace = "" })
			if err := sshsig.Verify(key.Public(), "", msg, inNone); !errors.Is(err, sshsig.ErrNamespace) {
				t.Errorf("expecting no domain, signed in none: got %v, want ErrNamespace", err)
			}
			for name, none := range map[string]*sshsig.PublicKey{"nil": nil, "zero": {}} {
				if err := sshsig.Verify(none, domain, msg, plain); !errors.Is(err, sshsig.ErrNoKey) {
					t.Errorf("under a %s key: got %v, want ErrNoKey", name, err)
				}
			}
		})
	}
}

// An ECDSA signature is the numbers r and s. OpenSSH writes each in the
// shortest form, and Verify takes no other: no zeros in front, nothing
// negative, nothing after s.
func TestECDSASignatureForm(t *testing.T) {
	msg := message(t)

	// The order of the curve P-256: the n of ECDSA.
	n, _ := new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

	// str returns b as an SSH string: its length, then its bytes.
	str := func(b []byte) []byte {
		return ssh.Marshal(struct{ B []byte }{b})
	}
	// rs returns the two numbers of the signature proper, as SSH writes them.
	rs := func(in *plainInner) (r, s []byte) {
		var fields struct{ R, S []byte }
		if err := ssh.Unmarshal(in.Proper, &fields); err != nil {
			t.Fatal(err)
		}
		return fields.R, fields.S
	}

	for name, c := range map[string]struct {
		change func(in *plainInner)
		want   error
	}{
		"as it was signed": {func(in *plainInner) {}, nil},
		"a zero byte in front of r": {func(in *plainInner) {
			r, s := rs(in)
			in.Proper = append(str(append([]byte{0}, r...)), str(s)...)
		}, sshsig.ErrMalformed},
		"a zero byte in front of s": {func(in *plainInner) {
			r, s := rs(in)
			in.Proper = append(str(r), str(append([]byte{0}, s...))...)
		}, sshsig.ErrMalformed},
		"r of zero": {func(in *plainInner) {
			_, s := rs(in)
			in.Proper = append(str(nil), str(s)...)
		}, sshsig.ErrMalformed},
		"a negative s": {func(in *plainInner) {
			r, _ := rs(in)
			in.Proper = append(str(r), str([]byte{0x80})...)
		}, sshsig.ErrMalformed},
		"r alone": {func(in *plainInner) {
			r, _ := rs(in)
			in.Proper = str(r)
		}, sshsig.ErrMalformed},
		"r and s swapped": {func(in *plainInner) {
			r, s := rs(in)
			in.Proper = append(str(s), str(r)...)
		}, sshsig.ErrSignature},
		"r as large as the curve's order, which is out of range": {func(in *plainInner) {
			_, s := rs(in)
			in.Proper = append(str(append([]byte{0}, n.Bytes()...)), str(s)...)
		}, sshsig.ErrSignature},
		// Every ECDSA signature (r, s) has a twin (r, n - s) that verifies
		// as well. That is ECDSA, not a fault in either form, and security
		// keys return both. So nothing may treat the bytes of a signature as
		// its identity. C2 does not: it counts admins and keys.
		"the twin with n - s": {func(in *plainInner) {
			var numbers struct{ R, S *big.Int }
			if err := ssh.Unmarshal(in.Proper, &numbers); err != nil {
				t.Fatal(err)
			}
			numbers.S.Sub(n, numbers.S)
			in.Proper = ssh.Marshal(numbers)
		}, nil},
	} {
		for _, keyType := range []string{sshsig.KeyTypeECDSASK, sshsig.KeyTypeECDSA} {
			key := newSoftKey(t, keyType, "ssh:")
			plain := key.Sign(t, msg, good())
			t.Run(keyType+"/"+name, func(t *testing.T) {
				signature := editProper(t, plain, func(p []byte) []byte {
					in := plainInner{Proper: p}
					c.change(&in)
					return in.Proper
				})
				if err := sshsig.Verify(key.Public(), domain, msg, signature); !errors.Is(err, c.want) {
					t.Errorf("got %v, want %v", err, c.want)
				}
			})
		}
	}
}

// The library refuses a signature without user presence by itself, at the
// version go.mod pins. Verify does not rely on that: its own check comes
// first, and TestEachRule shows it. This test is here so that a new version
// of the library that drops the check does not go unnoticed.
func TestLibraryAlsoRequiresUserPresence(t *testing.T) {
	for _, name := range []string{"ed25519-sk-notouch", "ecdsa-sk-notouch"} {
		_, encoded, _ := strings.Cut(fixture(t, name+".pub"), " ")
		binary, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.ParsePublicKey(binary)
		if err != nil {
			t.Fatal(err)
		}
		b := decode(t, fixture(t, name+".sshsig"))
		var signature ssh.Signature
		if err := ssh.Unmarshal(b.Signature, &signature); err != nil {
			t.Fatal(err)
		}
		err = key.Verify([]byte("the check on the flags comes before the signature is looked at"), &signature)
		if err == nil || !strings.Contains(err.Error(), "user presence") {
			t.Errorf("%s: the library said %v, want its user presence error", name, err)
		}
	}
}
