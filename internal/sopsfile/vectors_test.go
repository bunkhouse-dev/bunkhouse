package sopsfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"
)

// The SOPS vectors of C2, "Test vectors and adversarial fixtures": a file
// that obeys the profile of C1, with the identity that opens it, its values
// in the clear and its authentication code; and the same values with the
// code computed over them in the other order, which must fail.
const (
	hfTokenValue = "hf_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

	// hfTokenMAC is the SHA-512 of the scope's text and then the value, in
	// upper-case hex: C1, "The SOPS profile".
	hfTokenMAC = "49A033FA3B6FC937812550355F02223CDD91297D9D388B42442CB2F86D226D6709903248D38F913EED3EA9E638B9BBF171F0CC2A0F89FEA7412D9CEA16477757"
)

func TestProfileVectors(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "hf-token.sops.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(golden)
	if err != nil {
		t.Fatal(err)
	}
	id := identity(t, testIdentity1)
	d, err := Open(f, id)
	if err != nil || d.Scope != hfTokenScope || string(d.Value) != hfTokenValue {
		t.Fatalf("the positive vector opens to %v, %v", d, err)
	}
	key, err := id.Unwrap(f.Age[0].Enc)
	if err != nil {
		key, err = id.Unwrap(f.Age[1].Enc)
	}
	if err != nil || len(key) != 32 {
		t.Fatalf("the data key: %d bytes, %v", len(key), err)
	}
	gcm, err := newGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	// The code's additional data is lastmodified as written.
	mac, err := openEnc(gcm, f.MAC, "2026-12-17T09:30:00Z", macSize, macSize)
	if err != nil || string(mac) != hfTokenMAC {
		t.Errorf("the authentication code is %s, %v", mac, err)
	}

	negative := filepath.Join("testdata", "hf-token.mac-order.sops.yaml")
	if *update {
		cryptotest.SetGlobalRandom(t, 2)
		g := *f
		g.MAC = sealEnc(gcm, computeMAC([]byte(hfTokenScope.String()), []byte(hfTokenValue), true), "2026-12-17T09:30:00Z")
		if err := os.WriteFile(negative, render(&g), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(negative)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Parse(b)
	if err != nil {
		t.Fatalf("the negative vector breaks the profile: %v", err)
	}
	if !bytes.Equal([]byte(g.Scope+g.Value), []byte(f.Scope+f.Value)) || g.MAC == f.MAC {
		t.Error("the negative vector is not the positive one with another code")
	}
	if _, err := Open(g, id); !errors.Is(err, ErrMAC) {
		t.Errorf("a code over the values in the other order: %v, want ErrMAC", err)
	}
}
