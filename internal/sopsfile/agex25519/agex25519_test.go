package agex25519

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// The X25519 vectors of the C2SP age test kit (testdata/cctv, see its
// README), run through the same decryption that Unwrap uses. A vector that
// "succeeds" gives its payload, "no match" is ErrNotMine, and every failure is
// an error that is not ErrNotMine. Vectors that need an identity other than a
// classic X25519 one are skipped: this package never holds one.
func TestCCTVVectors(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "cctv", "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors under testdata/cctv: %v", err)
	}
	ran := 0
	for _, file := range files {
		name := filepath.Base(file)
		if name == "README.md" {
			continue
		}
		v := readVector(t, file)
		t.Run(name, func(t *testing.T) {
			if len(v.identities) != 1 || v.passphrase {
				t.Skip("needs an identity this package does not use")
			}
			id, err := ParseIdentity(v.identities[0])
			if err != nil {
				t.Skipf("identity is not classic X25519: %v", err)
			}
			ran++
			var src io.Reader = bytes.NewReader(v.file)
			if v.armored {
				src = armor.NewReader(src)
			}
			got, err := id.decrypt(src, 1<<20)
			switch v.expect {
			case "success":
				if err != nil {
					t.Fatalf("decrypt: %v, want success", err)
				}
				if sum := sha256.Sum256(got); hex.EncodeToString(sum[:]) != v.payload {
					t.Errorf("payload hash %x, want %s", sum, v.payload)
				}
			case "no match":
				if !errors.Is(err, ErrNotMine) {
					t.Errorf("decrypt: %v, want ErrNotMine", err)
				}
			default:
				if err == nil || errors.Is(err, ErrNotMine) {
					t.Errorf("decrypt: %v, want a failure that is not ErrNotMine (%s)", err, v.expect)
				}
			}
		})
	}
	if ran < 14 {
		t.Errorf("ran %d vectors, want the 14 with one X25519 identity", ran)
	}
}

type vector struct {
	expect, payload string
	identities      []string
	passphrase      bool
	armored         bool
	file            []byte
}

func readVector(t *testing.T, path string) vector {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	for {
		line, rest, ok := bytes.Cut(b, []byte("\n"))
		if !ok {
			t.Fatalf("%s: no payload", path)
		}
		b = rest
		if len(line) == 0 {
			break
		}
		key, value, _ := strings.Cut(string(line), ": ")
		switch key {
		case "expect":
			v.expect = value
		case "payload":
			v.payload = value
		case "identity":
			v.identities = append(v.identities, value)
		case "passphrase":
			v.passphrase = true
		case "armored":
			v.armored = value == "yes"
		}
	}
	v.file = b
	return v
}

// What CheckEnc says about each vector, read as one wrapping. None is one: no
// vector holds exactly a 32-byte payload under one X25519 stanza, and the
// shape checks name what is wrong before the size does.
func TestCheckEncOnVectors(t *testing.T) {
	want := map[string]string{
		"hybrid_and_x25519":          "bytes; one that holds a data key is", // too long to unarmor
		"scrypt_and_x25519":          "2 stanzas",
		"x25519_grease":              "3 stanzas",
		"x25519_multiple_recipients": "2 stanzas",
		"x25519_identity":            "low order",
		"x25519_low_order":           "low order",
		"x25519_long_share":          "share is not one argument of 32 bytes",
		"x25519_short_share":         "share is not one argument of 32 bytes",
		"x25519_not_canonical_share": "share is not one argument of 32 bytes",
		"x25519_extra_argument":      "share is not one argument of 32 bytes",
		"x25519_not_canonical_body":  "stanza body",
		"x25519_lowercase":           `stanza is "x25519"`,
	}
	for name, msg := range want {
		v := readVector(t, filepath.Join("testdata", "cctv", name))
		err := CheckEnc(armorOf(v.file))
		if err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: CheckEnc: %v, want %q", name, err, msg)
		}
	}
}

func TestWrapUnwrap(t *testing.T) {
	id, other := mustGenerate(t), mustGenerate(t)
	key := make([]byte, DataKeySize)
	rand.Read(key)

	enc, err := Wrap(key, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != EncLen || strings.Count(enc, "\n") != EncLines {
		t.Errorf("Wrap gave %d bytes in %d lines; EncLen is %d and EncLines %d", len(enc), strings.Count(enc, "\n"), EncLen, EncLines)
	}
	if err := CheckEnc(enc); err != nil {
		t.Fatalf("CheckEnc of Wrap's output: %v", err)
	}
	got, err := id.Unwrap(enc)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("Unwrap = %x, %v; want %x", got, err, key)
	}
	if _, err := other.Unwrap(enc); !errors.Is(err, ErrNotMine) {
		t.Errorf("Unwrap with another identity: %v, want ErrNotMine", err)
	}

	// Fresh every time: two wrappings of one key for one recipient differ.
	again, _ := Wrap(key, id.Recipient())
	if again == enc {
		t.Error("two wrappings came out the same")
	}

	// A wrapping that age itself made, with its CLI's defaults, is accepted.
	r := id.id.Recipient()
	var buf bytes.Buffer
	a := armor.NewWriter(&buf)
	w, _ := age.Encrypt(a, r)
	w.Write(key)
	w.Close()
	a.Close()
	if got, err := id.Unwrap(buf.String()); err != nil || !bytes.Equal(got, key) {
		t.Errorf("Unwrap of age's own output = %x, %v", got, err)
	}

	if _, err := Wrap(key[:31], id.Recipient()); err == nil {
		t.Error("Wrap took a 31-byte key")
	}
	if _, err := Wrap(key, "age1pq1"+strings.Repeat("q", 60)); err == nil {
		t.Error("Wrap took a post-quantum recipient")
	}
}

// Changes to a good wrapping that CheckEnc refuses, each with the words its
// error has to use.
func TestCheckEncRefuses(t *testing.T) {
	id := mustGenerate(t)
	enc, err := Wrap(make([]byte, DataKeySize), id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	bin, err := io.ReadAll(armor.NewReader(strings.NewReader(enc)))
	if err != nil {
		t.Fatal(err)
	}
	header, payload, _ := bytes.Cut(bin, []byte("\n--- "))
	lines := strings.Split(string(header), "\n")
	rebuild := func(lines []string, payload []byte) string {
		return armorOf(append([]byte(strings.Join(lines, "\n")+"\n--- "), payload...))
	}
	withLine := func(i int, s string) []string {
		l := append([]string(nil), lines...)
		l[i] = s
		return l
	}
	lowOrder := "-> X25519 " + base64.RawStdEncoding.EncodeToString(mustHex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"))

	// age with a 33-byte payload: right shape, wrong size.
	r := id.id.Recipient()
	var big bytes.Buffer
	a := armor.NewWriter(&big)
	w, _ := age.Encrypt(a, r)
	w.Write(make([]byte, 33))
	w.Close()
	a.Close()

	for _, tt := range []struct {
		name, enc, want string
	}{
		{"CRLF line ends", strings.ReplaceAll(enc, "\n", "\r\n"), "armor"},
		{"a leading space", " " + enc, "not an armored age file"},
		{"a blank line after", enc + "\n", "not an armored age file"},
		{"no final newline", strings.TrimSuffix(enc, "\n"), "not an armored age file"},
		{"lines of 76 columns", rewrap(t, enc, 76), "armor"},
		{"one CRLF line end inside", insertCR(enc), "canonical"},
		{"a grease stanza", rebuild(append(withLine(0, lines[0]), "-> grease x", "AAAA"), payload), "2 stanzas"},
		{"an scrypt stanza", rebuild(withLine(1, "-> scrypt c2FsdHNhbHRzYWx0c2FsdA 10"), payload), `"scrypt"`},
		{"a plugin stanza", rebuild(withLine(1, "-> piv-p256 abc"), payload), `"piv-p256"`},
		{"a low-order share", rebuild(withLine(1, lowOrder), payload), "low order"},
		{"two shares", rebuild(withLine(1, lines[1]+" "+strings.TrimPrefix(lines[1], "-> X25519 ")), payload), "one argument"},
		{"a padded body", rebuild(withLine(2, lines[2]+"="), payload), "stanza body"},
		{"a body of two lines", rebuild(append(withLine(0, lines[0]), ""), payload), "stanza body"},
		{"a short payload", rebuild(lines, payload[:len(payload)-1]), "payload"},
		{"a 33-byte data key", big.String(), "payload"},
		{"no age header", armorOf([]byte("age-encryption.org/v2\n" + strings.Join(lines[1:], "\n") + "\n--- " + string(payload))), "does not start"},
		{"far too long", armorOf(make([]byte, 2*EncLen)), "bytes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckEnc(tt.enc)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("CheckEnc: %v, want an error with %q", err, tt.want)
			}
			if _, err := id.Unwrap(tt.enc); err == nil || errors.Is(err, ErrNotMine) {
				t.Errorf("Unwrap: %v, want CheckEnc's refusal", err)
			}
		})
	}
}

// insertCR turns the line end after the first armored line into CRLF.
func insertCR(enc string) string {
	k := len(armor.Header) + 1 + 64
	return enc[:k] + "\r" + enc[k:]
}

// rewrap re-armors enc with lines of the given width.
func rewrap(t *testing.T, enc string, width int) string {
	t.Helper()
	body := strings.TrimSuffix(strings.TrimPrefix(enc, armor.Header+"\n"), armor.Footer+"\n")
	flat := strings.ReplaceAll(body, "\n", "")
	var b strings.Builder
	b.WriteString(armor.Header + "\n")
	for len(flat) > width {
		b.WriteString(flat[:width] + "\n")
		flat = flat[width:]
	}
	b.WriteString(flat + "\n" + armor.Footer + "\n")
	return b.String()
}

func TestRecipientsAndIdentities(t *testing.T) {
	id := mustGenerate(t)
	if err := ParseRecipient(id.Recipient()); err != nil {
		t.Errorf("ParseRecipient of a fresh recipient: %v", err)
	}
	back, err := ParseIdentity(id.String())
	if err != nil || back.Recipient() != id.Recipient() {
		t.Errorf("ParseIdentity(String()) = %v, %v", back, err)
	}
	if !strings.HasPrefix(id.String(), "AGE-SECRET-KEY-1") {
		t.Errorf("identity %q... is not in age's form", id.String()[:16])
	}

	good := id.Recipient()
	flip := []byte(good)
	if flip[len(flip)-1] == 'q' {
		flip[len(flip)-1] = 'p'
	} else {
		flip[len(flip)-1] = 'q'
	}
	for _, s := range []string{
		strings.ToUpper(good),                 // C1's pattern is lowercase
		string(flip),                          // the Bech32 checksum fails
		good[:len(good)-1],                    // too short
		"age1pq1" + strings.Repeat("q", 1000), // post-quantum
		"ssh-ed25519 AAAA",                    // an SSH key
	} {
		if err := ParseRecipient(s); err == nil {
			t.Errorf("ParseRecipient(%.20q) passed", s)
		}
	}
	// C1's example recipient, 32 bytes of 0x01, has a valid checksum.
	if err := ParseRecipient("age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"); err != nil {
		t.Errorf("ParseRecipient of C1's example: %v", err)
	}
	for _, s := range []string{
		"AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG",
		"AGE-PLUGIN-YUBIKEY-1QQQQQQ",
		good,
	} {
		if _, err := ParseIdentity(s); err == nil {
			t.Errorf("ParseIdentity(%.24q) passed", s)
		}
	}
}

func mustGenerate(t *testing.T) *Identity {
	t.Helper()
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
