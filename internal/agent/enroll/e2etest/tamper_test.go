package e2etest

import (
	"bytes"
	"os"
	"slices"
	"testing"

	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// TestTamper is for the secrets and dotfiles test
// (packaging/install/container-run-secrets.sh): it stands for a builder
// that went wrong. It does nothing unless E2E_TAMPER is set. It reads the
// bundle E2E_FROM, which bunkhouse build published, changes the content of
// the admin dotfile whose content is the file E2E_CONTENT, signs the
// payload again with the bundle key in the file E2E_BUNDLE_KEY, under the
// key id of the bundle's first signature, and writes the bundle to E2E_TO:
//
//   - E2E_TAMPER=missing leaves that content out of admin_dotfiles, which a
//     host takes, writing none of the account's files (C3: "verified as a
//     set");
//   - E2E_TAMPER=wrong gives it other bytes under the same hash, which a
//     host rejects whole (C2: content that does not hash to its hash).
//
// The serial stays the bundle's own.
func TestTamper(t *testing.T) {
	how := os.Getenv("E2E_TAMPER")
	if how == "" {
		t.Skip("E2E_TAMPER is not set: this runs inside the container test only")
	}
	b, err := os.ReadFile(os.Getenv("E2E_FROM"))
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(os.Getenv("E2E_CONTENT"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := bundlekey.Load(os.Getenv("E2E_BUNDLE_KEY"), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	env, err := signing.ParseOuterEnvelope(b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := outer.Parse(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(p.AdminDotfiles, func(f outer.AdminDotfile) bool { return f.Hash == signing.HashOf(content) })
	if i < 0 {
		t.Fatalf("the bundle carries no admin dotfile with the content of %s", os.Getenv("E2E_CONTENT"))
	}
	if how == "missing" {
		p.AdminDotfiles = slices.Delete(p.AdminDotfiles, i, i+1)
	}
	payload, err := outer.Build(p)
	if err != nil {
		t.Fatal(err)
	}
	switch how {
	case "missing":
	case "wrong":
		// outer.Build refuses content that does not hash to its hash, so
		// the content is changed in the payload's bytes.
		other := append(slices.Clone(content), "# not what was signed\n"...)
		was, now := []byte(signing.EncodeBase64(content)), []byte(signing.EncodeBase64(other))
		if bytes.Count(payload, was) != 1 {
			t.Fatal("the content is not once in the payload")
		}
		payload = bytes.Replace(payload, was, now, 1)
	default:
		t.Fatalf("E2E_TAMPER=%s: missing or wrong", how)
	}
	sig, err := signing.SignBundle(key, env.Signatures[0].KeyID, payload)
	if err != nil {
		t.Fatal(err)
	}
	env.Payload, env.Signatures = payload, []signing.BundleSignature{sig}
	out, err := env.Encode()
	if err != nil {
		t.Fatal(err)
	}
	write(t, os.Getenv("E2E_TO"), out)
}
