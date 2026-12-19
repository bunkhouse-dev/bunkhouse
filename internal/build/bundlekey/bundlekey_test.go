package bundlekey_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/signing"
)

var seed = []byte("0123456789abcdef0123456789abcdef")

func encoded() string { return base64.StdEncoding.EncodeToString(seed) }

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestParse(t *testing.T) {
	for _, text := range []string{encoded(), encoded() + "\n"} {
		key, err := bundlekey.Parse([]byte(text))
		if err != nil || !key.Equal(ed25519.NewKeyFromSeed(seed)) {
			t.Errorf("%q: %v", text, err)
		}
	}
	for _, text := range []string{
		"",
		encoded() + "\n\n",
		encoded() + "\r\n",
		" " + encoded(),
		strings.TrimRight(encoded(), "="),
		base64.StdEncoding.EncodeToString(append(seed, 0)),
		base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed)),
		base64.URLEncoding.EncodeToString([]byte("\xff\xff\xff" + string(seed[3:]))),
		encoded()[:43] + "B", // the last digit's spare bits set
	} {
		_, err := bundlekey.Parse([]byte(text))
		if !errors.Is(err, bundlekey.ErrFormat) {
			t.Errorf("%q: %v", text, err)
		}
		if err != nil && len(text) > 8 && strings.Contains(err.Error(), text[:8]) {
			t.Errorf("the error holds the key: %v", err)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte(encoded()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := ed25519.NewKeyFromSeed(seed)
	if key, err := bundlekey.Load(path, env(nil)); err != nil || !key.Equal(want) {
		t.Errorf("file: %v", err)
	}
	if key, err := bundlekey.Load("", env(map[string]string{bundlekey.EnvVar: encoded()})); err != nil || !key.Equal(want) {
		t.Errorf("environment: %v", err)
	}
	// The file wins over the variable, even one that is not a key.
	if key, err := bundlekey.Load(path, env(map[string]string{bundlekey.EnvVar: "something else"})); err != nil || !key.Equal(want) {
		t.Errorf("file and environment: %v", err)
	}
	if _, err := bundlekey.Load("", env(nil)); err == nil {
		t.Error("none was taken")
	}
	// Windows has no group bits; its access lists are refused in
	// internal/localfile's tests.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := bundlekey.Load(path, env(nil)); err == nil {
			t.Error("a group-readable file was taken")
		}
	}
	if _, err := bundlekey.Load(dir, env(nil)); err == nil {
		t.Error("a directory was taken")
	}
	_, err := bundlekey.Load("", env(map[string]string{bundlekey.EnvVar: "not-a-key-but-secret"}))
	if !errors.Is(err, bundlekey.ErrFormat) || strings.Contains(err.Error(), "secret") {
		t.Errorf("a bad key: %v", err)
	}
}

func TestFind(t *testing.T) {
	key := ed25519.NewKeyFromSeed(seed)
	other := ed25519.NewKeyFromSeed([]byte("fedcba9876543210fedcba9876543210"))
	keys := []signing.BundleKey{
		{ID: "a", Key: other.Public().(ed25519.PublicKey), NotAfter: 2000},
		{ID: "b", Key: key.Public().(ed25519.PublicKey), NotAfter: 2000},
	}
	if k, err := bundlekey.Find(key, keys, 1999); err != nil || k.ID != "b" {
		t.Errorf("got %v %v", k, err)
	}
	if _, err := bundlekey.Find(key, keys, 2000); !errors.Is(err, bundlekey.ErrExpired) {
		t.Errorf("at not_after: %v", err)
	}
	if _, err := bundlekey.Find(key, keys[:1], 1000); !errors.Is(err, bundlekey.ErrNotListed) {
		t.Errorf("not listed: %v", err)
	}
	if bundlekey.Public(key) != base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) {
		t.Error("Public")
	}
}
