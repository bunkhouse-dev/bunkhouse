package outer

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"testing"

	"bunkhouse.io/internal/signing"
)

// fixturePath is the outer payload of C2's example under "Outer bundle", with
// the parts C2 cuts short filled in: priya and tim in accounts, three more
// groups, the other two secrets of the snapshot example, real keys, and
// content for every hash. Its privileged payload and the snapshot of its one
// lineage entry are placeholders, because snapshots are parsed at step 8 and
// not here, and its signatures are placeholders too. It is laid out for reading, not in canonical form.
const fixturePath = "testdata/c2-example.json"

func fixture(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fixtureValue decodes the fixture into a value tree that a test may change.
func fixtureValue(t testing.TB) signing.Object {
	t.Helper()
	obj, err := signing.Decode(fixture(t), rules)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

// encode writes a value tree as payload bytes, which need not be valid.
func encode(t testing.TB, v signing.Value) []byte {
	t.Helper()
	b, err := signing.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// update returns v with the value at path replaced by what f returns, or
// removed when f returns false. A path element is a member name or an array
// index. A member that is not there is added when f returns true.
func update(v signing.Value, path []any, f func(signing.Value) (signing.Value, bool)) signing.Value {
	if len(path) == 0 {
		nv, _ := f(v)
		return nv
	}
	switch step := path[0].(type) {
	case string:
		obj := v.(signing.Object)
		out := make(signing.Object, 0, len(obj)+1)
		found := false
		for _, m := range obj {
			if m.Name != step {
				out = append(out, m)
				continue
			}
			found = true
			if len(path) == 1 {
				if nv, keep := f(m.Value); keep {
					out = append(out, signing.Member{Name: step, Value: nv})
				}
				continue
			}
			out = append(out, signing.Member{Name: step, Value: update(m.Value, path[1:], f)})
		}
		if !found && len(path) == 1 {
			if nv, keep := f(nil); keep {
				out = append(out, signing.Member{Name: step, Value: nv})
			}
		}
		return out
	case int:
		arr := v.(signing.Array)
		out := make(signing.Array, 0, len(arr))
		for i, e := range arr {
			if i != step {
				out = append(out, e)
				continue
			}
			if len(path) == 1 {
				if nv, keep := f(e); keep {
					out = append(out, nv)
				}
				continue
			}
			out = append(out, update(e, path[1:], f))
		}
		return out
	}
	panic("bad path")
}

// set, del and get are update for the common cases.
func set(v signing.Value, nv signing.Value, path ...any) signing.Value {
	return update(v, path, func(signing.Value) (signing.Value, bool) { return nv, true })
}

func del(v signing.Value, path ...any) signing.Value {
	return update(v, path, func(signing.Value) (signing.Value, bool) { return nil, false })
}

func get(v signing.Value, path ...any) signing.Value {
	for _, step := range path {
		switch step := step.(type) {
		case string:
			v, _ = v.(signing.Object).Get(step)
		case int:
			v = v.(signing.Array)[step]
		}
	}
	return v
}

// strs makes an array of strings.
func strs(list ...string) signing.Array {
	return stringArray(list)
}

// mustReject checks that err is an *Error whose outcome is Reject.
func mustReject(t testing.TB, err error) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want an *Error, got %T: %v", err, err)
	}
	if e.Outcome != Reject {
		t.Fatalf("want outcome reject, got %s: %v", e.Outcome, err)
	}
	return e
}

// The test keys, made from fixed seeds.

func sshKey(typ string, fields ...[]byte) string {
	blob := appendWire(nil, []byte(typ))
	for _, f := range fields {
		blob = appendWire(blob, f)
	}
	return typ + " " + signing.EncodeBase64(blob)
}

func seed(label string, n int) []byte {
	h := sha256.Sum256([]byte(label + string(rune('a'+n%26)) + string(rune('a'+n/26%26)) + string(rune('a'+n/676%26))))
	return h[:]
}

func ed25519Point(label string, n int) []byte {
	return ed25519.NewKeyFromSeed(seed(label, n)).Public().(ed25519.PublicKey)
}

func p256Point(t testing.TB, label string, n int) []byte {
	k, err := ecdh.P256().NewPrivateKey(seed(label, n))
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func genEd25519(n int) string   { return sshKey(keyEd25519, ed25519Point("ed", n)) }
func genEd25519SK(n int) string { return sshKey(keyEd25519SK, ed25519Point("sked", n), []byte("ssh:")) }
func genECDSA(t testing.TB, n int) string {
	return sshKey(keyECDSA, []byte("nistp256"), p256Point(t, "ec", n))
}
func genECDSASK(t testing.TB, n int) string {
	return sshKey(keyECDSASK, []byte("nistp256"), p256Point(t, "skec", n), []byte("ssh:"))
}
