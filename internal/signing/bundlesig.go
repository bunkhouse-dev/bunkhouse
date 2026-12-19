package signing

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
)

// BundleDomain is the domain of a bundle signature. C2, Bundle signatures:
// "The signature is plain Ed25519 over the 19 bytes bunkhouse-bundle-v1, one
// zero byte, then the payload bytes."
const BundleDomain = "bunkhouse-bundle-v1"

// BundleKey is one entry of bundle_keys in the head of the admins chain, as
// far as checking a bundle signature needs it.
type BundleKey struct {
	ID       string            // the bundle key id
	Key      ed25519.PublicKey // 32 bytes
	NotAfter int64             // Unix seconds
}

// bundleMessage returns the bytes a bundle key signs for a payload: the
// domain, one zero byte, and the payload.
func bundleMessage(payload []byte) []byte {
	message := make([]byte, 0, len(BundleDomain)+1+len(payload))
	message = append(message, BundleDomain...)
	message = append(message, 0)
	return append(message, payload...)
}

// SignBundle signs the payload of an outer bundle with a bundle key, and
// returns the signature entry for the outer envelope. keyID is the id the
// admins record gives the key.
//
// It refuses a payload that is not in canonical form or that breaks a value
// rule, so that a bundle key never signs bytes a host would not parse. It
// does not look at what the payload says.
func SignBundle(key ed25519.PrivateKey, keyID string, payload []byte) (BundleSignature, error) {
	if err := checkBundleKeyID(keyID); err != nil {
		return BundleSignature{}, fmt.Errorf("key id: %w", err)
	}
	// Sign trusts the second half of the key to be the public key of the
	// first half, and a key where it is not gives signatures that leak the
	// first half.
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
		return BundleSignature{}, errors.New("not an Ed25519 private key")
	}
	if _, err := Decode(payload, Rules{MaxBytes: MaxBundleFile, Unicode: true, Canonical: true}); err != nil {
		return BundleSignature{}, fmt.Errorf("payload: %w", err)
	}
	return BundleSignature{KeyID: keyID, Signature: ed25519.Sign(key, bundleMessage(payload))}, nil
}

// VerifyBundle checks the signatures of an outer bundle and returns the id of
// the key whose signature passed. It is step 4 of "How a host verifies a
// bundle" in C2: "One signature must verify under a bundle key of the head
// whose not_after is later than now."
//
// keys is bundle_keys of the head, which the caller has checked against its
// table, so no id is in it twice. now is in Unix seconds and the caller
// chooses it; for a host it is the later of the wall clock and the time
// floor (C3). A key is usable while its NotAfter is greater than now. C2,
// Bundle signatures: "A key whose not_after equals now has expired."
//
// A signature entry is passed over, and the next one tried, when its key id
// is not in keys, when its key has expired, and when its signature does not
// verify. If none passes, the error says why for each.
//
// No signature passes under a key that is a point of small order. C2,
// Encodings: "A string that decodes to one of the eight, in any byte form, is
// not an Ed25519 key, and no signature passes under one." ParseEd25519Key
// refuses such a key. The check is made here as well, because a BundleKey can
// be built from bytes that never went through it.
func VerifyBundle(payload []byte, signatures []BundleSignature, keys []BundleKey, now int64) (keyID string, err error) {
	if len(signatures) == 0 {
		return "", errors.New("no bundle signature")
	}
	message := bundleMessage(payload)
	var why []string
	for _, sig := range signatures {
		key, listed := findBundleKey(keys, sig.KeyID)
		switch {
		case !listed:
			why = append(why, fmt.Sprintf("%q is not a bundle key of the head", sig.KeyID))
		case key.NotAfter <= now:
			why = append(why, fmt.Sprintf("%q expired at %d, and now is %d", sig.KeyID, key.NotAfter, now))
		case len(key.Key) != ed25519.PublicKeySize:
			why = append(why, fmt.Sprintf("%q is not an Ed25519 key", sig.KeyID))
		case smallOrder(key.Key):
			why = append(why, fmt.Sprintf("%q is a point of small order, which is not an Ed25519 key", sig.KeyID))
		case !ed25519.Verify(key.Key, message, sig.Signature):
			why = append(why, fmt.Sprintf("the signature by %q does not verify", sig.KeyID))
		default:
			return sig.KeyID, nil
		}
	}
	return "", fmt.Errorf("no bundle signature passes: %s", strings.Join(why, "; "))
}

func findBundleKey(keys []BundleKey, id string) (BundleKey, bool) {
	for _, key := range keys {
		if key.ID == id {
			return key, true
		}
	}
	return BundleKey{}, false
}
