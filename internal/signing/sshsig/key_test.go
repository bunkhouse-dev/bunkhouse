package sshsig_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/signing/sshsig"
)

// keyText returns a key in the form C2 gives it in a payload.
func keyText(keyType string, binary []byte) string {
	return keyType + " " + base64.StdEncoding.EncodeToString(binary)
}

// binaryForm returns the binary form of a key in payload form.
func binaryForm(t *testing.T, text string) []byte {
	t.Helper()
	_, encoded, _ := strings.Cut(text, " ")
	binary, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return binary
}

// C2, "Encodings": a key of each allowed type in its one accepted form. And
// "Value rules": the fingerprint is the one OpenSSH prints, which the fixture
// script recorded from `ssh-keygen -l`.
func TestParsePublicKey(t *testing.T) {
	fingerprints := make(map[string]string)
	for line := range strings.SplitSeq(fixture(t, "fingerprints.txt"), "\n") {
		name, fingerprint, _ := strings.Cut(line, " ")
		fingerprints[name] = fingerprint
	}
	for _, kind := range []struct {
		name, keyType string
		suffixes      []string
	}{
		// A key made with `-O no-touch-required` or `-O verify-required`
		// has the same public form as any other: the option is not in it.
		{"ed25519-sk", sshsig.KeyTypeEd25519SK, []string{"", "-other", "-pin", "-notouch"}},
		{"ecdsa-sk", sshsig.KeyTypeECDSASK, []string{"", "-other", "-pin", "-notouch"}},
		{"plain-ed25519", sshsig.KeyTypeEd25519, []string{""}},
		{"plain-ecdsa", sshsig.KeyTypeECDSA, []string{""}},
	} {
		for _, suffix := range kind.suffixes {
			name := kind.name + suffix
			t.Run(name, func(t *testing.T) {
				text := fixture(t, name+".pub")
				key, err := sshsig.ParsePublicKey(text)
				if err != nil {
					t.Fatal(err)
				}
				if got := key.Type(); got != kind.keyType {
					t.Errorf("Type() = %q, want %q", got, kind.keyType)
				}
				if got, want := key.SecurityKey(), strings.HasPrefix(kind.keyType, "sk-"); got != want {
					t.Errorf("SecurityKey() = %v, want %v", got, want)
				}
				if got := key.String(); got != text {
					t.Errorf("String() = %q, want the input %q", got, text)
				}
				want := fingerprints[name]
				if len(want) != len("SHA256:")+43 {
					t.Fatalf("fingerprints.txt has %q for this key", want)
				}
				if got := key.Fingerprint(); got != want {
					t.Errorf("Fingerprint() = %q, ssh-keygen printed %q", got, want)
				}
			})
		}
	}
}

// C2, "Encodings": admins' signing keys are of the four types allowed for
// login keys. RSA, other curves and certificates are refused.
func TestParsePublicKeyRefusesOtherTypes(t *testing.T) {
	someBase64 := base64.StdEncoding.EncodeToString([]byte("anything"))
	for name, text := range map[string]string{
		"ssh-rsa, made by ssh-keygen":  fixture(t, "plain-rsa.pub"),
		"ecdsa-sha2-nistp384":          "ecdsa-sha2-nistp384 " + someBase64,
		"ssh-dss":                      "ssh-dss " + someBase64,
		"a certificate":                "sk-ssh-ed25519-cert-v01@openssh.com " + someBase64,
		"a certificate of a plain key": "ssh-ed25519-cert-v01@openssh.com " + someBase64,
		"an option in front":           "no-touch-required " + fixture(t, "ed25519-sk.pub"),
		"a space in front":             " " + fixture(t, "ed25519-sk.pub"),
		"the type in capitals":         strings.ToUpper(sshsig.KeyTypeEd25519SK) + " " + someBase64,
	} {
		t.Run(name, func(t *testing.T) {
			if key, err := sshsig.ParsePublicKey(text); !errors.Is(err, sshsig.ErrKeyType) || key != nil {
				t.Errorf("got %v, %v; want ErrKeyType", key, err)
			}
		})
	}
}

// C2, "Encodings": the type, one space and base64 with padding and no line
// breaks, which must encode back to itself. No comment and no options.
func TestParsePublicKeyRefusesOtherForms(t *testing.T) {
	good := fixture(t, "ed25519-sk.pub")
	keyType, encoded, _ := strings.Cut(good, " ")
	if !strings.HasSuffix(encoded, "=") || strings.HasSuffix(encoded, "==") {
		t.Fatal("this test needs a key whose base64 ends in one padding character")
	}
	last := len(encoded) - 2 // the last character that carries bits
	for name, text := range map[string]string{
		"nothing":                     "",
		"the type alone":              keyType,
		"the base64 alone":            encoded,
		"a tab for the space":         keyType + "\t" + encoded,
		"two spaces":                  keyType + "  " + encoded,
		"a comment":                   good + " yubikey-1",
		"a space at the end":          good + " ",
		"a newline at the end":        good + "\n",
		"a second key on a new line":  good + "\n" + good,
		"a line break in the base64":  keyType + " " + encoded[:40] + "\n" + encoded[40:],
		"unpadded base64":             strings.TrimSuffix(good, "="),
		"too much padding":            good + "=",
		"spare bits that are not 0":   keyType + " " + encoded[:last] + string(encoded[last]+1) + "=",
		"a character outside base64":  keyType + " " + encoded[:last] + "*=",
		"a NUL byte after the base64": good + "\x00",
	} {
		t.Run(name, func(t *testing.T) {
			if key, err := sshsig.ParsePublicKey(text); !errors.Is(err, sshsig.ErrKeyForm) || key != nil {
				t.Errorf("got %v, %v; want ErrKeyForm", key, err)
			}
		})
	}
	// The URL alphabet, in a fixture key that has a + or a / to change.
	urlCase := false
	for _, name := range []string{"ed25519-sk", "ecdsa-sk", "plain-ed25519", "plain-ecdsa", "ed25519-sk-other", "ecdsa-sk-other", "ed25519-sk-pin", "ecdsa-sk-pin"} {
		text := fixture(t, name+".pub")
		if !strings.ContainsAny(text, "+/") {
			continue
		}
		urlCase = true
		changed := strings.NewReplacer("+", "-", "/", "_").Replace(text)
		if key, err := sshsig.ParsePublicKey(changed); !errors.Is(err, sshsig.ErrKeyForm) || key != nil {
			t.Errorf("%s in the URL alphabet: got %v, %v; want ErrKeyForm", name, key, err)
		}
	}
	if !urlCase {
		t.Error("no fixture key has a + or a /, so the URL alphabet was not tried")
	}
}

// C2, "Encodings": the binary form is parsed, the type inside must equal the
// type in front, and nothing may follow the key.
func TestParsePublicKeyRefusesMalformedKeys(t *testing.T) {
	ed := binaryForm(t, fixture(t, "ed25519-sk.pub"))
	ec := binaryForm(t, fixture(t, "ecdsa-sk.pub"))
	plainEd := binaryForm(t, fixture(t, "plain-ed25519.pub"))
	plainEc := binaryForm(t, fixture(t, "plain-ecdsa.pub"))

	var edFields struct {
		Type        string
		Key         []byte
		Application string
	}
	var ecFields struct {
		Type        string
		Curve       string
		Point       []byte
		Application string
	}
	if err := ssh.Unmarshal(ed, &edFields); err != nil {
		t.Fatal(err)
	}
	if err := ssh.Unmarshal(ec, &ecFields); err != nil {
		t.Fatal(err)
	}
	shortKey, longKey := edFields, edFields
	shortKey.Key = edFields.Key[:31]
	longKey.Key = append(append([]byte{}, edFields.Key...), 0)
	otherCurve, offCurve, compressed, infinity, asCertificate := ecFields, ecFields, ecFields, ecFields, ecFields
	otherCurve.Curve = "nistp384"
	offCurve.Point = append([]byte{}, ecFields.Point...)
	offCurve.Point[len(offCurve.Point)-1] ^= 1
	compressed.Point = append([]byte{2 + ecFields.Point[64]&1}, ecFields.Point[1:33]...)
	infinity.Point = []byte{0}
	asCertificate.Type = "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"

	cases := map[string]string{
		"an Ed25519 type in front of an ECDSA key": keyText(sshsig.KeyTypeEd25519SK, ec),
		"an ECDSA type in front of an Ed25519 key": keyText(sshsig.KeyTypeECDSASK, ed),
		"a byte after the key":                     keyText(sshsig.KeyTypeEd25519SK, append(append([]byte{}, ed...), 0)),
		"a second key after the key":               keyText(sshsig.KeyTypeECDSASK, append(append([]byte{}, ec...), ec...)),
		"an empty binary form":                     sshsig.KeyTypeEd25519SK + " ",
		"an Ed25519 key of 31 bytes":               keyText(sshsig.KeyTypeEd25519SK, ssh.Marshal(shortKey)),
		"an Ed25519 key of 33 bytes":               keyText(sshsig.KeyTypeEd25519SK, ssh.Marshal(longKey)),
		"another curve":                            keyText(sshsig.KeyTypeECDSASK, ssh.Marshal(otherCurve)),
		"a point that is not on the curve":         keyText(sshsig.KeyTypeECDSASK, ssh.Marshal(offCurve)),
		"a compressed point":                       keyText(sshsig.KeyTypeECDSASK, ssh.Marshal(compressed)),
		"the point at infinity":                    keyText(sshsig.KeyTypeECDSASK, ssh.Marshal(infinity)),
		"a certificate type inside":                keyText(sshsig.KeyTypeECDSASK, ssh.Marshal(asCertificate)),

		// The plain types: the type in front is the type inside, and no
		// application or anything else follows the key.
		"ssh-ed25519 in front of an sk-ssh-ed25519 key": keyText(sshsig.KeyTypeEd25519, ed),
		"sk-ssh-ed25519 in front of an ssh-ed25519 key": keyText(sshsig.KeyTypeEd25519SK, plainEd),
		"ecdsa-sha2-nistp256 in front of an sk- key":    keyText(sshsig.KeyTypeECDSA, ec),
		"an sk- type in front of an ecdsa key":          keyText(sshsig.KeyTypeECDSASK, plainEc),
		"ssh-ed25519 with an application after it":      keyText(sshsig.KeyTypeEd25519, append(append([]byte{}, plainEd...), ssh.Marshal(struct{ A string }{"ssh:"})...)),
		"ecdsa-sha2-nistp256 with a byte after it":      keyText(sshsig.KeyTypeECDSA, append(append([]byte{}, plainEc...), 0)),
		"ecdsa-sha2-nistp256 on another curve": keyText(sshsig.KeyTypeECDSA, ssh.Marshal(struct {
			Type, Curve string
			Point       []byte
		}{sshsig.KeyTypeECDSA, "nistp384", ecFields.Point})),
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if key, err := sshsig.ParsePublicKey(text); !errors.Is(err, sshsig.ErrKeyMalformed) || key != nil {
				t.Errorf("got %v, %v; want ErrKeyMalformed", key, err)
			}
		})
	}

	// Cut short anywhere, a key is refused.
	for _, whole := range []struct {
		keyType string
		binary  []byte
	}{{sshsig.KeyTypeEd25519SK, ed}, {sshsig.KeyTypeECDSASK, ec}, {sshsig.KeyTypeEd25519, plainEd}, {sshsig.KeyTypeECDSA, plainEc}} {
		for n := range len(whole.binary) {
			text := keyText(whole.keyType, whole.binary[:n])
			if key, err := sshsig.ParsePublicKey(text); !errors.Is(err, sshsig.ErrKeyMalformed) || key != nil {
				t.Errorf("%s cut to %d bytes: got %v, %v; want ErrKeyMalformed", whole.keyType, n, key, err)
			}
		}
	}
}

// The zero PublicKey and a nil one are not keys. Nothing panics on them.
func TestZeroPublicKey(t *testing.T) {
	var none *sshsig.PublicKey
	for name, key := range map[string]*sshsig.PublicKey{"nil": none, "zero": {}} {
		if got := key.Type() + key.String() + key.Fingerprint(); got != "" || key.SecurityKey() {
			t.Errorf("%s key: Type, String and Fingerprint gave %q, want nothing", name, got)
		}
	}
}

// Ed25519 gives the point inside an sk-ssh-ed25519 or ssh-ed25519 key, for
// the check of C2, "Encodings": "The same holds for the Ed25519 key inside an
// SSH key of type ssh-ed25519 or sk-ssh-ed25519@openssh.com." Other keys have
// none.
func TestEd25519Point(t *testing.T) {
	for _, name := range []string{"ed25519-sk", "plain-ed25519"} {
		text := fixture(t, name+".pub")
		key, err := sshsig.ParsePublicKey(text)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Type  string
			Point []byte
			Rest  []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(binaryForm(t, text), &wire); err != nil {
			t.Fatal(err)
		}
		if point, ok := key.Ed25519(); !ok || string(point) != string(wire.Point) || len(point) != 32 {
			t.Errorf("%s: Ed25519() = %x, %v, want %x, true", name, point, ok, wire.Point)
		}
	}

	var none *sshsig.PublicKey
	for name, key := range map[string]*sshsig.PublicKey{"ecdsa-sk": fixtureKey(t, "ecdsa-sk"), "plain-ecdsa": fixtureKey(t, "plain-ecdsa"), "nil": none, "zero": {}} {
		if point, ok := key.Ed25519(); ok || point != nil {
			t.Errorf("%s: Ed25519() = %x, %v, want nothing", name, point, ok)
		}
	}
}
