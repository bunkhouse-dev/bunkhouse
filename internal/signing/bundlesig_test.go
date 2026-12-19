package signing_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

const (
	ruleBundleBytes = `Bundle signatures: "The signature is plain Ed25519 over the 19 bytes bunkhouse-bundle-v1, one zero byte, then the payload bytes."`
	ruleBundlePass  = `Bundle signatures: "A bundle passes with one signature that verifies under a key in the head's bundle_keys whose not_after is later than now."`
	ruleBundleSkip  = `Bundle signatures: "An entry whose key_id the head does not list is passed over, and so is one whose key has expired or whose signature does not verify."`
	ruleBundleEqual = `Bundle signatures: "A key whose not_after equals now has expired."`
	ruleBuilder     = `Outer bundle, what the builder guarantees: "The payload is in canonical form, although hosts do not require it."`
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex in the test: %v", err)
	}
	return b
}

// "Plain Ed25519" is the Ed25519 of RFC 8032, and crypto/ed25519 is what this
// package uses for it. These are the RFC's vectors against the standard
// library of the toolchain in go.mod.
func TestRFC8032Vectors(t *testing.T) {
	if len(rfc8032Vectors) != 5 {
		t.Fatalf("%d vectors, and section 7.1 has 5", len(rfc8032Vectors))
	}
	for _, v := range rfc8032Vectors {
		t.Run(v.name, func(t *testing.T) {
			secret, public := unhex(t, v.secretKey), unhex(t, v.publicKey)
			message, signature := unhex(t, v.message), unhex(t, v.signature)

			key := ed25519.NewKeyFromSeed(secret)
			if got := key.Public().(ed25519.PublicKey); !bytes.Equal(got, public) {
				t.Fatalf("the public key is %x, want %x", got, public)
			}
			if got := ed25519.Sign(key, message); !bytes.Equal(got, signature) {
				t.Errorf("the signature is %x, want %x", got, signature)
			}
			if !ed25519.Verify(public, message, signature) {
				t.Error("the signature of the RFC does not verify")
			}
			if ed25519.Verify(public, append(message[:len(message):len(message)], 0), signature) {
				t.Error("the signature verifies for a longer message")
			}
			signature[0] ^= 1
			if ed25519.Verify(public, message, signature) {
				t.Error("an altered signature verifies")
			}
		})
	}
}

// The key of TEST 1 in RFC 8032, as a bundle key.
func testKey(t *testing.T) (ed25519.PrivateKey, signing.BundleKey) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(unhex(t, rfc8032Vectors[0].secretKey))
	return key, signing.BundleKey{ID: "build-2026-12", Key: key.Public().(ed25519.PublicKey), NotAfter: 1803859200}
}

// A time at which the test key is usable.
const testNow = 1797500100

// Bundle signatures that another implementation of Ed25519 made (OpenSSL,
// through the Python package cryptography), with the key of TEST 1 in RFC
// 8032, over the domain, a zero byte and the payload. Ed25519 signatures are
// deterministic, so SignBundle must give these bytes.
func TestBundleSignatureVectors(t *testing.T) {
	key, bundleKey := testKey(t)
	for _, v := range []struct{ payload, signature string }{
		{
			payload: `{"format":1}`,
			signature: "1770c83b0cd501fae9aebf5ea3a8f321a1f151c69a9151f0943ab27eba1f7f3b" +
				"a0198c1f346642a487a69881be59d08792824e1e971df68aac36ba96cb59d30b",
		},
		{
			// The 127 bytes of the worked scope example in C2. They are not
			// an outer payload, and a bundle signature covers any bytes.
			payload: `{"generation":1,"gid":40107,"group":"ml-research","name":"hf-token","org_id":"org-7f3k2m9xq4","readers":"group","tags":["gpu"]}`,
			signature: "539855a10b642ff8d87134fd705cb94ad94abce79aff4d746ef0187b231bcb9d" +
				"2c18d47ae85f8cc9d5f47f7b77c596474705b4835f9bfe1dafc0f1a680147b01",
		},
	} {
		want := unhex(t, v.signature)
		got, err := signing.SignBundle(key, "build-2026-12", []byte(v.payload))
		if err != nil {
			t.Fatalf("SignBundle(%s) failed: %v", v.payload, err)
		}
		if got.KeyID != "build-2026-12" || !bytes.Equal(got.Signature, want) {
			t.Errorf("SignBundle(%s) = %q, %x\nwant %x\nrule: %s", v.payload, got.KeyID, got.Signature, want, ruleBundleBytes)
		}
		id, err := signing.VerifyBundle([]byte(v.payload), []signing.BundleSignature{{KeyID: "build-2026-12", Signature: want}}, []signing.BundleKey{bundleKey}, testNow)
		if err != nil || id != "build-2026-12" {
			t.Errorf("VerifyBundle(%s) = %q, %v\nrule: %s", v.payload, id, err, ruleBundleBytes)
		}
	}
}

// What is signed, spelled out with nothing from this package but the call.
func TestBundleSignedBytes(t *testing.T) {
	key, bundleKey := testKey(t)
	payload := []byte(`{"format":1,"serial":4812}`)
	sig, err := signing.SignBundle(key, bundleKey.ID, payload)
	if err != nil {
		t.Fatal(err)
	}
	if signing.BundleDomain != "bunkhouse-bundle-v1" || len(signing.BundleDomain) != 19 {
		t.Fatalf("the domain is %q, %d bytes\nrule: %s", signing.BundleDomain, len(signing.BundleDomain), ruleBundleBytes)
	}
	signed := append(append([]byte("bunkhouse-bundle-v1"), 0), payload...)
	if !ed25519.Verify(bundleKey.Key, signed, sig.Signature) {
		t.Errorf("the signature does not verify over the domain, a zero byte and the payload\nrule: %s", ruleBundleBytes)
	}
	for name, other := range map[string][]byte{
		"the payload alone":               payload,
		"the domain and the payload":      append([]byte("bunkhouse-bundle-v1"), payload...),
		"the domain, a newline, payload":  append([]byte("bunkhouse-bundle-v1\n"), payload...),
		"the domain, two zeros, payload":  append([]byte("bunkhouse-bundle-v1\x00\x00"), payload...),
		"the payload and then the domain": append(append(append([]byte(nil), payload...), 0), "bunkhouse-bundle-v1"...),
	} {
		if ed25519.Verify(bundleKey.Key, other, sig.Signature) {
			t.Errorf("the signature verifies over %s\nrule: %s", name, ruleBundleBytes)
		}
	}
}

func TestVerifyBundle(t *testing.T) {
	key, bundleKey := testKey(t)
	otherKey := ed25519.NewKeyFromSeed(unhex(t, rfc8032Vectors[1].secretKey))
	otherBundleKey := signing.BundleKey{ID: "build-2027-03", Key: otherKey.Public().(ed25519.PublicKey), NotAfter: 1811635200}
	head := []signing.BundleKey{bundleKey, otherBundleKey}

	payload := []byte(`{"format":1,"serial":4812}`)
	sign := func(k ed25519.PrivateKey, id string, signed []byte) signing.BundleSignature {
		return signing.BundleSignature{KeyID: id, Signature: ed25519.Sign(k, signed)}
	}
	under := func(domain string) []byte { return append(append([]byte(domain), 0), payload...) }
	good := sign(key, "build-2026-12", under("bunkhouse-bundle-v1"))
	otherGood := sign(otherKey, "build-2027-03", under("bunkhouse-bundle-v1"))
	if viaPackage, err := signing.SignBundle(key, "build-2026-12", payload); err != nil || !reflect.DeepEqual(viaPackage, good) {
		t.Fatalf("SignBundle = %v, %v, want %v", viaPackage, err, good)
	}

	altered := func(change func(sig []byte) []byte) signing.BundleSignature {
		return signing.BundleSignature{KeyID: good.KeyID, Signature: change(bytes.Clone(good.Signature))}
	}
	// The second half of a signature is a number S below the order L of the
	// group. S + L is the same number to the arithmetic, and a verifier that
	// took it would give every signature a second spelling.
	plusL := altered(func(sig []byte) []byte {
		order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
		s := new(big.Int).SetBytes(reversed(sig[32:]))
		copy(sig[32:], reversed(s.Add(s, order).FillBytes(make([]byte, 32))))
		return sig
	})

	tests := []struct {
		name    string
		rule    string
		payload []byte
		sigs    []signing.BundleSignature
		keys    []signing.BundleKey
		now     int64
		wantID  string
		wantErr string
	}{
		{name: "one signature by a listed key", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good}, keys: head, now: testNow, wantID: "build-2026-12"},
		{name: "by the other listed key", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{otherGood}, keys: head, now: testNow, wantID: "build-2027-03"},
		{name: "two signatures that both pass", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good, otherGood}, keys: head, now: testNow, wantID: "build-2026-12"},
		{name: "an empty payload", rule: ruleBundleBytes, payload: nil, sigs: []signing.BundleSignature{sign(key, "build-2026-12", []byte("bunkhouse-bundle-v1\x00"))}, keys: head, now: testNow, wantID: "build-2026-12"},

		// Wrong key.
		{name: "signed by a key the head does not have", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{sign(otherKey, "build-2026-12", under("bunkhouse-bundle-v1"))}, keys: []signing.BundleKey{bundleKey}, now: testNow, wantErr: `the signature by "build-2026-12" does not verify`},
		{name: "signed by one listed key under the id of the other", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{sign(otherKey, "build-2026-12", under("bunkhouse-bundle-v1"))}, keys: head, now: testNow, wantErr: `the signature by "build-2026-12" does not verify`},
		{name: "the head lists another key under the id", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good}, keys: []signing.BundleKey{{ID: "build-2026-12", Key: otherBundleKey.Key, NotAfter: bundleKey.NotAfter}}, now: testNow, wantErr: `the signature by "build-2026-12" does not verify`},

		// Wrong domain. A signature an admin key or a ticket could not have
		// made either, but the bytes are what is checked.
		{name: "signed under the admins domain", rule: ruleBundleBytes, payload: payload, sigs: []signing.BundleSignature{sign(key, "build-2026-12", under("bunkhouse-admins-v1"))}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "signed under the snapshot domain", rule: ruleBundleBytes, payload: payload, sigs: []signing.BundleSignature{sign(key, "build-2026-12", under("bunkhouse-privileged-policy-v1"))}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "signed under the approval domain", rule: ruleBundleBytes, payload: payload, sigs: []signing.BundleSignature{sign(key, "build-2026-12", under("bunkhouse-approval-v1"))}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "signed under a later version of the domain", rule: ruleBundleBytes, payload: payload, sigs: []signing.BundleSignature{sign(key, "build-2026-12", under("bunkhouse-bundle-v2"))}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "signed with no domain", rule: ruleBundleBytes, payload: payload, sigs: []signing.BundleSignature{sign(key, "build-2026-12", payload)}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "signed with no zero byte", rule: ruleBundleBytes, payload: payload, sigs: []signing.BundleSignature{sign(key, "build-2026-12", append([]byte("bunkhouse-bundle-v1"), payload...))}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "the domain moved into the payload", rule: ruleBundleBytes, payload: append([]byte("bunkhouse-bundle-v1\x00"), payload...), sigs: []signing.BundleSignature{good}, keys: head, now: testNow, wantErr: "does not verify"},

		// Altered payload.
		{name: "one bit of the payload changed", rule: ruleBundleBytes, payload: []byte(`{"format":1,"serial":4813}`), sigs: []signing.BundleSignature{good}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "a space added to the payload", rule: ruleSameBytes, payload: []byte(`{"format":1, "serial":4812}`), sigs: []signing.BundleSignature{good}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "a newline added after the payload", rule: ruleSameBytes, payload: append(bytes.Clone(payload), '\n'), sigs: []signing.BundleSignature{good}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "the payload cut short", rule: ruleBundleBytes, payload: payload[:len(payload)-1], sigs: []signing.BundleSignature{good}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "no payload", rule: ruleBundleBytes, payload: nil, sigs: []signing.BundleSignature{good}, keys: head, now: testNow, wantErr: "does not verify"},

		// Altered signature.
		{name: "one bit of the signature changed, first half", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{altered(func(s []byte) []byte { s[0] ^= 1; return s })}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "one bit of the signature changed, second half", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{altered(func(s []byte) []byte { s[40] ^= 0x80; return s })}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "the second half with the group order added", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{plusL}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "a signature of 63 bytes", rule: ruleEd25519Sig, payload: payload, sigs: []signing.BundleSignature{altered(func(s []byte) []byte { return s[:63] })}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "a signature of 65 bytes", rule: ruleEd25519Sig, payload: payload, sigs: []signing.BundleSignature{altered(func(s []byte) []byte { return append(s, 0) })}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "a signature of no bytes", rule: ruleEd25519Sig, payload: payload, sigs: []signing.BundleSignature{{KeyID: "build-2026-12"}}, keys: head, now: testNow, wantErr: "does not verify"},
		{name: "a signature of zeros", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{{KeyID: "build-2026-12", Signature: make([]byte, 64)}}, keys: head, now: testNow, wantErr: "does not verify"},

		// Expired key: not_after must be later than now.
		{name: "one second before not_after", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good}, keys: head, now: bundleKey.NotAfter - 1, wantID: "build-2026-12"},
		{name: "at not_after", rule: ruleBundleEqual, payload: payload, sigs: []signing.BundleSignature{good}, keys: head, now: bundleKey.NotAfter, wantErr: `"build-2026-12" expired at 1803859200, and now is 1803859200`},
		{name: "one second after not_after", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good}, keys: head, now: bundleKey.NotAfter + 1, wantErr: `"build-2026-12" expired at 1803859200, and now is 1803859201`},
		{name: "long after not_after", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good}, keys: head, now: 1 << 40, wantErr: `"build-2026-12" expired`},
		{name: "an expired key and a live one, both signed", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good, otherGood}, keys: head, now: bundleKey.NotAfter, wantID: "build-2027-03"},
		{name: "an expired key that signed and a live one that did not", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good, {KeyID: "build-2027-03", Signature: make([]byte, 64)}}, keys: head, now: bundleKey.NotAfter,
			wantErr: `no bundle signature passes: "build-2026-12" expired at 1803859200, and now is 1803859200; the signature by "build-2027-03" does not verify`},
		{name: "every key expired", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good, otherGood}, keys: head, now: otherBundleKey.NotAfter, wantErr: `"build-2027-03" expired`},
		{name: "a key with not_after 0", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good}, keys: []signing.BundleKey{{ID: "build-2026-12", Key: bundleKey.Key}}, now: 0, wantErr: `"build-2026-12" expired at 0, and now is 0`},

		// Entries the head does not list are passed over: they neither pass
		// nor stop another from passing.
		{name: "an unlisted entry before a good one", rule: ruleBundleSkip, payload: payload, sigs: []signing.BundleSignature{{KeyID: "attacker", Signature: make([]byte, 64)}, good}, keys: head, now: testNow, wantID: "build-2026-12"},
		{name: "an unlisted entry after a good one", rule: ruleBundleSkip, payload: payload, sigs: []signing.BundleSignature{good, {KeyID: "zzz", Signature: make([]byte, 64)}}, keys: head, now: testNow, wantID: "build-2026-12"},
		{name: "only an unlisted entry", rule: ruleBundleSkip, payload: payload, sigs: []signing.BundleSignature{{KeyID: "build-2026-09", Signature: good.Signature}}, keys: head, now: testNow, wantErr: `"build-2026-09" is not a bundle key of the head`},
		{name: "a good signature under an id that differs in case", rule: ruleBundleSkip, payload: payload, sigs: []signing.BundleSignature{{KeyID: "Build-2026-12", Signature: good.Signature}}, keys: head, now: testNow, wantErr: `"Build-2026-12" is not a bundle key of the head`},
		{name: "a bad signature before a good one", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{{KeyID: "build-2026-12", Signature: make([]byte, 64)}, otherGood}, keys: head, now: testNow, wantID: "build-2027-03"},

		{name: "no signatures", rule: ruleBundleSigs, payload: payload, sigs: nil, keys: head, now: testNow, wantErr: "no bundle signature"},
		{name: "a head with no keys", rule: ruleBundlePass, payload: payload, sigs: []signing.BundleSignature{good}, keys: nil, now: testNow, wantErr: "is not a bundle key of the head"},
		// A key of the wrong length would end the process inside
		// crypto/ed25519 if it got that far.
		{name: "a key of 31 bytes", rule: ruleEd25519, payload: payload, sigs: []signing.BundleSignature{good}, keys: []signing.BundleKey{{ID: "build-2026-12", Key: bundleKey.Key[:31], NotAfter: bundleKey.NotAfter}}, now: testNow, wantErr: `"build-2026-12" is not an Ed25519 key`},
		{name: "a key of no bytes", rule: ruleEd25519, payload: payload, sigs: []signing.BundleSignature{good}, keys: []signing.BundleKey{{ID: "build-2026-12", NotAfter: bundleKey.NotAfter}}, now: testNow, wantErr: `"build-2026-12" is not an Ed25519 key`},
		{name: "a key of 64 bytes", rule: ruleEd25519, payload: payload, sigs: []signing.BundleSignature{good}, keys: []signing.BundleKey{{ID: "build-2026-12", Key: ed25519.PublicKey(key), NotAfter: bundleKey.NotAfter}}, now: testNow, wantErr: `"build-2026-12" is not an Ed25519 key`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, err := signing.VerifyBundle(tt.payload, tt.sigs, tt.keys, tt.now)
			switch {
			case tt.wantErr == "" && (err != nil || id != tt.wantID):
				t.Fatalf("VerifyBundle = %q, %v, want %q\nrule: %s", id, err, tt.wantID, tt.rule)
			case tt.wantErr != "" && (err == nil || id != "" || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("VerifyBundle = %q, %v, want an error with %q\nrule: %s", id, err, tt.wantErr, tt.rule)
			}
		})
	}
}

func reversed(b []byte) []byte {
	out := bytes.Clone(b)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// The eight points of small order, in all fourteen byte forms. Under such a
// key a signature that anyone can write down, with no private key, verifies
// for a share of all messages. ParseEd25519Key refuses these keys, and
// VerifyBundle lets nothing pass under one that reached it another way.
func TestVerifyBundleSmallOrderKey(t *testing.T) {
	forged := make([]byte, 64)
	forged[0] = 1 // the neutral point, and the number 0

	for _, public := range smallOrderKeys(t) {
		t.Run(hex.EncodeToString(public), func(t *testing.T) {
			// Whoever forges chooses the payload, so they look for one the
			// fixed signature fits. At worst one in eight does. This is the
			// signature "that would verify without the rule".
			var payload, signed []byte
			for serial := 1; ; serial++ {
				if serial > 1000 {
					t.Fatal("the forged signature fits no payload: this is not a key of small order, or crypto/ed25519 has changed")
				}
				payload = []byte(fmt.Sprintf(`{"format":1,"serial":%d}`, serial))
				signed = append(append([]byte("bunkhouse-bundle-v1"), 0), payload...)
				if ed25519.Verify(public, signed, forged) {
					break
				}
			}
			keys := []signing.BundleKey{{ID: "build-2026-12", Key: public, NotAfter: 1803859200}}
			sigs := []signing.BundleSignature{{KeyID: "build-2026-12", Signature: forged}}
			id, err := signing.VerifyBundle(payload, sigs, keys, testNow)
			if want := `"build-2026-12" is a point of small order, which is not an Ed25519 key`; err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("VerifyBundle(%s) = %q, %v, want an error with %q\nrule: %s", payload, id, err, want, ruleSmall)
			}
		})
	}

	// A real key is not refused. The five of RFC 8032 have both values of
	// the bit that the check sets aside.
	topBits := map[byte]bool{}
	for _, v := range rfc8032Vectors {
		public := unhex(t, v.publicKey)
		topBits[public[31]&0x80] = true
		key := ed25519.NewKeyFromSeed(unhex(t, v.secretKey))
		sig, err := signing.SignBundle(key, "k", []byte(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signing.VerifyBundle([]byte(`{}`), []signing.BundleSignature{sig}, []signing.BundleKey{{ID: "k", Key: public, NotAfter: 1}}, 0); err != nil {
			t.Errorf("%s: a signature by a real key does not pass: %v", v.name, err)
		}
	}
	if len(topBits) != 2 {
		t.Errorf("the real keys tried have only one value of the top bit: %v", topBits)
	}
}

func TestSignBundle(t *testing.T) {
	key, bundleKey := testKey(t)
	payload := []byte(`{"accounts":[{"gecos":"Crème brûlée","uid":10043}],"format":1}`)

	sig, err := signing.SignBundle(key, bundleKey.ID, payload)
	if err != nil {
		t.Fatalf("SignBundle failed: %v", err)
	}
	if len(sig.Signature) != ed25519.SignatureSize || sig.KeyID != bundleKey.ID {
		t.Fatalf("SignBundle = %q and %d bytes", sig.KeyID, len(sig.Signature))
	}
	if id, err := signing.VerifyBundle(payload, []signing.BundleSignature{sig}, []signing.BundleKey{bundleKey}, testNow); err != nil || id != bundleKey.ID {
		t.Errorf("VerifyBundle of what SignBundle made = %q, %v", id, err)
	}

	mismatched := bytes.Clone(key)
	copy(mismatched[32:], unhex(t, rfc8032Vectors[1].publicKey))
	for _, tt := range []struct {
		name    string
		rule    string
		key     ed25519.PrivateKey
		id      string
		payload string
		wantErr string
	}{
		{"key id with a capital", ruleBundleKeyID, key, "Build-2026-12", `{}`, "key id: a bundle key id is"},
		{"key id that is empty", ruleBundleKeyID, key, "", `{}`, "key id: a bundle key id has 1 to 32 characters"},
		{"no key", ruleBundleBytes, nil, "build-2026-12", `{}`, "not an Ed25519 private key"},
		{"a seed in place of a key", ruleBundleBytes, ed25519.PrivateKey(key.Seed()), "build-2026-12", `{}`, "not an Ed25519 private key"},
		{"a key whose halves do not match", ruleBundleBytes, mismatched, "build-2026-12", `{}`, "not an Ed25519 private key"},
		{"payload with a space", ruleBuilder, key, "build-2026-12", `{"format": 1}`, "payload: byte 10: whitespace"},
		{"payload with members out of order", ruleBuilder, key, "build-2026-12", `{"serial":1,"format":1}`, `payload: byte 12: member "format" is out of order`},
		{"payload with a newline at the end", ruleOneObject, key, "build-2026-12", "{}\n", "payload: byte 2: 1 bytes after the object"},
		{"payload with a float", ruleNoFloats, key, "build-2026-12", `{"format":1.0}`, "payload: byte 10: number with a fraction"},
		{"payload with a null", ruleNoNulls, key, "build-2026-12", `{"prev":null}`, "payload: byte 8: null, which is not allowed here"},
		{"payload that is an array", ruleOneObject, key, "build-2026-12", `[]`, "payload: byte 0: does not start with {"},
		{"no payload", ruleOneObject, key, "build-2026-12", ``, "payload: byte 0: does not start with {"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sig, err := signing.SignBundle(tt.key, tt.id, []byte(tt.payload))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("SignBundle = %v, %v, want an error with %q\nrule: %s", sig, err, tt.wantErr, tt.rule)
			}
			if sig.Signature != nil {
				t.Errorf("SignBundle failed and still returned a signature")
			}
		})
	}
}

// A bundle from end to end, as far as this layer goes: sign a payload, write
// bundle.json, read it back as a host does at step 1, and check the signature
// as it does at step 4.
func TestBundleRoundTrip(t *testing.T) {
	key, bundleKey := testKey(t)
	payload, err := signing.Canonical(signing.Object{
		member("format", signing.Int(1)),
		member("serial", signing.Int(4812)),
		member("issued_at", signing.Int(testNow)),
		member("accounts", signing.Array{signing.Object{member("username", signing.String("batch-runner")), member("gecos", signing.String("Batch runner"))}}),
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signing.SignBundle(key, bundleKey.ID, payload)
	if err != nil {
		t.Fatal(err)
	}
	file, err := signing.OuterEnvelope{
		AdminsChain: []signing.Envelope{{Payload: []byte(`{"domain":"bunkhouse-admins-v1"}`)}},
		Payload:     payload,
		Signatures:  []signing.BundleSignature{sig},
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}

	outerEnvelope, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		t.Fatalf("ParseOuterEnvelope: %v", err)
	}
	if !bytes.Equal(outerEnvelope.Payload, payload) {
		t.Fatalf("the payload came back as %s", outerEnvelope.Payload)
	}
	if id, err := signing.VerifyBundle(outerEnvelope.Payload, outerEnvelope.Signatures, []signing.BundleKey{bundleKey}, testNow); err != nil || id != bundleKey.ID {
		t.Errorf("VerifyBundle = %q, %v", id, err)
	}
	if _, err := signing.Decode(outerEnvelope.Payload, signing.Rules{MaxBytes: signing.MaxBundleFile, Unicode: true}); err != nil {
		t.Errorf("Decode of the payload: %v", err)
	}
	if got, want := signing.HashOf(outerEnvelope.Payload), signing.HashOf(payload); got != want {
		t.Errorf("the payload hash is %s, want %s", got, want)
	}
}
