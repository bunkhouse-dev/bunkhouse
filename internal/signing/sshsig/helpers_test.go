package sshsig_test

import (
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// The fixtures in testdata were signed by the real ssh-keygen in this
// namespace, over the file "message". testdata/README.md says how.
const (
	domain      = "bunkhouse-approval-v1"
	otherDomain = "bunkhouse-admins-v1"
)

// The four types of signing key, the two security keys first.
var allTypes = []string{sshsig.KeyTypeEd25519SK, sshsig.KeyTypeECDSASK, sshsig.KeyTypeEd25519, sshsig.KeyTypeECDSA}

// The fixture keys of each of the four types, made by ssh-keygen.
var fixtureKeys = []string{"ed25519-sk", "ecdsa-sk", "plain-ed25519", "plain-ecdsa"}

// fixtureKey parses testdata/<name>.pub, which must be a signing key.
func fixtureKey(t testing.TB, name string) *sshsig.PublicKey {
	t.Helper()
	key, err := sshsig.ParsePublicKey(fixture(t, name+".pub"))
	if err != nil {
		t.Fatalf("%s.pub: %v", name, err)
	}
	return key
}

func message(t testing.TB) []byte {
	t.Helper()
	return []byte(fixture(t, "message"))
}

// blob is the layout of an SSHSIG blob (OpenSSH, PROTOCOL.sshsig).
type blob struct {
	Magic         [6]byte
	Version       uint32
	PublicKey     []byte
	Namespace     string
	Reserved      string
	HashAlgorithm string
	Signature     []byte
}

// inner is the layout of the signature field for a security key
// (OpenSSH, PROTOCOL.u2f). A plain key's field is the first two fields alone
// (plainInner).
type inner struct {
	Format  string
	Proper  []byte
	Flags   byte
	Counter uint32
}

// plainInner is the layout of the signature field for a plain key
// (RFC 8709 and RFC 5656).
type plainInner struct {
	Format string
	Proper []byte
}

func decode(t testing.TB, sshsigValue string) blob {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(sshsigValue)
	if err != nil {
		t.Fatal(err)
	}
	var b blob
	if err := ssh.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func encode(b blob) string {
	return base64.StdEncoding.EncodeToString(ssh.Marshal(b))
}

// edit returns the signature with a field of its blob changed.
func edit(t testing.TB, sshsigValue string, change func(*blob)) string {
	t.Helper()
	b := decode(t, sshsigValue)
	change(&b)
	return encode(b)
}

// editInner returns the signature with a field of its signature field
// changed.
func editInner(t testing.TB, sshsigValue string, change func(*inner)) string {
	t.Helper()
	return edit(t, sshsigValue, func(b *blob) {
		var in inner
		if err := ssh.Unmarshal(b.Signature, &in); err != nil {
			t.Fatal(err)
		}
		change(&in)
		b.Signature = ssh.Marshal(in)
	})
}

// The software security key is in sshsigtest, so that the tests of the layers
// above can sign with it too. These keep the tests below short.
type (
	softKey = sshsigtest.SoftKey
	signing = sshsigtest.Signing
)

func newSoftKey(t testing.TB, keyType, application string) *softKey {
	t.Helper()
	return sshsigtest.NewSoftKey(t, keyType, application)
}

// good is what ssh-keygen signs with a key that was touched.
func good() signing {
	return sshsigtest.Good(domain)
}

// editProper returns the signature with its signature proper changed, for a
// key of any type: what follows the proper, if anything, is kept.
func editProper(t testing.TB, sshsigValue string, change func(proper []byte) []byte) string {
	t.Helper()
	return edit(t, sshsigValue, func(b *blob) {
		var field struct {
			Format string
			Proper []byte
			Rest   []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(b.Signature, &field); err != nil {
			t.Fatal(err)
		}
		field.Proper = change(field.Proper)
		b.Signature = append(ssh.Marshal(plainInner{field.Format, field.Proper}), field.Rest...)
	})
}

// editPlainInner returns the signature of a plain key with a field of its
// signature field changed.
func editPlainInner(t testing.TB, sshsigValue string, change func(*plainInner)) string {
	t.Helper()
	return edit(t, sshsigValue, func(b *blob) {
		var in plainInner
		if err := ssh.Unmarshal(b.Signature, &in); err != nil {
			t.Fatal(err)
		}
		change(&in)
		b.Signature = ssh.Marshal(in)
	})
}
