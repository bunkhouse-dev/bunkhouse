package identity

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// zeros is a reader of zero bytes, for an identity that is the same on
// every run.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestBech32(t *testing.T) {
	// BIP 173's valid test strings, whose data is what they spell.
	for _, s := range []string{"A12UEL5L", "a12uel5l", "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w"} {
		if _, _, err := bech32Decode(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"a12uel5L", "a12uel5m", "1qzzfhee", "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxx", "a1b2c3d4"} {
		if _, _, err := bech32Decode(s); err == nil {
			t.Errorf("%s decoded", s)
		}
	}
	got, err := bech32Encode("a", nil)
	if err != nil || got != "a12uel5l" {
		t.Errorf("encoded %q %v", got, err)
	}
	data := []byte("any bytes at all, of any length")
	s, err := bech32Encode("age", data)
	if err != nil {
		t.Fatal(err)
	}
	hrp, back, err := bech32Decode(strings.ToUpper(s))
	if err != nil || hrp != "age" || !bytes.Equal(back, data) {
		t.Errorf("round trip %q %q %v", hrp, back, err)
	}
}

func TestIdentity(t *testing.T) {
	at := time.Date(2026, 12, 17, 9, 30, 0, 123, time.UTC)
	id, err := New(rand.Reader, at)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^ed25519:[A-Za-z0-9+/]{43}=$`).MatchString(id.HostKey()) {
		t.Errorf("host key %s", id.HostKey())
	}
	// C2, Value rules: an age recipient "matches
	// ^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$".
	if !regexp.MustCompile(`^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$`).MatchString(id.AgeRecipient()) {
		t.Errorf("age recipient %s", id.AgeRecipient())
	}
	if !strings.HasPrefix(id.AgeIdentity, "AGE-SECRET-KEY-1") || len(id.AgeIdentity) != 74 {
		t.Errorf("age identity %s", id.AgeIdentity)
	}
	back, err := Parse(id.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if back.HostKey() != id.HostKey() || back.AgeRecipient() != id.AgeRecipient() || !back.CreatedAt.Equal(at.Truncate(time.Second)) {
		t.Errorf("read back %+v", back)
	}

	// From zero bytes: the Ed25519 key of the all-zero seed, and an age
	// identity whose recipient is the one `age-keygen -y` (Debian
	// 13) gives for it.
	fixed, err := New(zeros{}, at)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.HostKey() != "ed25519:O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=" {
		t.Errorf("host key of the zero seed %s", fixed.HostKey())
	}
	if fixed.AgeIdentity != "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ8H00W3" {
		t.Errorf("age identity of zeros %s", fixed.AgeIdentity)
	}
	if fixed.AgeRecipient() != "age19ljhmg68e43yx9fgm2k9lwefquc0la5y4lzvlshdjzv47kxt8d6qr9vf4p" {
		t.Errorf("age recipient of zeros %s", fixed.AgeRecipient())
	}

	for _, bad := range []string{
		``,
		`{}`,
		`{"host_key_seed":"AAAA","age_identity":"` + id.AgeIdentity + `","created_at":"2026-12-17T09:30:00Z"}`,
		`{"host_key_seed":"` + id.HostKeySeed + `","age_identity":"` + strings.ToLower(id.AgeIdentity) + `","created_at":"2026-12-17T09:30:00Z"}`,
		`{"host_key_seed":"` + id.HostKeySeed + `","age_identity":"` + id.AgeIdentity + `"}`,
		`{"host_key_seed":"` + id.HostKeySeed + `","age_identity":"` + id.AgeIdentity + `","created_at":"2026-12-17T09:30:00Z","more":1}`,
		string(id.Encode()) + `{}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("parsed %s", bad)
		}
	}
}

func TestFetchKey(t *testing.T) {
	at := time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC)
	id, err := New(rand.Reader, at)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$`).MatchString(id.FetchKey()) {
		t.Errorf("fetch key %q", id.FetchKey())
	}
	if id.FetchKeySeed == id.HostKeySeed {
		t.Error("the fetch key is the identity key")
	}
	signer, err := id.FetchSigner()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))); got != id.FetchKey() {
		t.Errorf("signer's key %s, fetch key %s", got, id.FetchKey())
	}
	back, err := Parse(id.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if back.FetchKey() != id.FetchKey() {
		t.Errorf("read back fetch key %s", back.FetchKey())
	}
	if err := back.AddFetchKey(rand.Reader); err == nil {
		t.Error("added a second fetch key")
	}

	// The fetch key of the zero seed is the SSH form of the zero seed's
	// Ed25519 public key: a string "ssh-ed25519" and a string of the 32
	// bytes.
	fixed, err := New(zeros{}, at)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(fixed.HostKey(), "ed25519:"))
	wire := append([]byte{0, 0, 0, 11}, "ssh-ed25519"...)
	wire = append(append(wire, 0, 0, 0, 32), pub...)
	if want := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire); fixed.FetchKey() != want {
		t.Errorf("fetch key of the zero seed %s, want %s", fixed.FetchKey(), want)
	}

	// A file made before fetch keys has none, and one can be added.
	old := `{"host_key_seed":"` + id.HostKeySeed + `","age_identity":"` + id.AgeIdentity + `","created_at":"2026-12-17T09:30:00Z"}`
	noFetch, err := Parse([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	if noFetch.FetchKey() != "" || strings.Contains(string(noFetch.Encode()), "fetch_key_seed") {
		t.Errorf("an old file has a fetch key: %s", noFetch.Encode())
	}
	if _, err := noFetch.FetchSigner(); err == nil {
		t.Error("a signer without a fetch key")
	}
	if err := noFetch.AddFetchKey(rand.Reader); err != nil || noFetch.FetchKey() == "" || noFetch.HostKey() != id.HostKey() {
		t.Errorf("added fetch key %q, host key %s, %v", noFetch.FetchKey(), noFetch.HostKey(), err)
	}

	for _, bad := range []string{"", "AAAA", strings.Repeat("A", 44)} {
		s := strings.TrimSuffix(old, "}") + `,"fetch_key_seed":"` + bad + `"}`
		if bad == "" {
			// An empty seed is no fetch key, as when it is left out.
			if _, err := Parse([]byte(s)); err != nil {
				t.Errorf("an empty fetch_key_seed: %v", err)
			}
			continue
		}
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("parsed fetch_key_seed %q", bad)
		}
	}
}

func TestLoad(t *testing.T) {
	id, err := New(rand.Reader, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	owner := uint32(os.Getuid())
	good := filepath.Join(dir, "identity.json")
	if err := os.WriteFile(good, id.Encode(), 0o600); err != nil {
		t.Fatal(err)
	}
	back, err := Load(good, owner)
	if err != nil || back.FetchKey() != id.FetchKey() {
		t.Fatalf("loaded %v %v", back, err)
	}
	if _, err := Load(good, owner+1); err == nil {
		t.Error("loaded a file of another owner")
	}
	open := filepath.Join(dir, "open.json")
	if err := os.WriteFile(open, id.Encode(), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(open, owner); err == nil {
		t.Error("loaded a file its group may read")
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link, owner); err == nil {
		t.Error("loaded through a symbolic link")
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, bytes.Repeat([]byte(" "), maxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big, owner); err == nil {
		t.Error("loaded a file too large")
	}
}
