// Package bundlekey reads the bundle key, the Ed25519 private key that signs
// bundle.json (C2, "Bundle signatures").
//
// # Format
//
// The key is the base64 (RFC 4648 section 4, with padding) of its 32-byte
// Ed25519 seed: 44 characters, optionally followed by one line feed, and
// nothing else. The seed is the private key of RFC 8032; the public half,
// which admins.yaml lists under bundle_keys as ed25519, follows from it, and
// `bunkhouse build --print-public-key` prints it. A new key is 32 random
// bytes:
//
//	head -c 32 /dev/urandom | base64
//
// It comes from a file named on the command line or from the
// BUNKHOUSE_BUNDLE_KEY environment variable. A file named on the command
// line wins over the variable, as an option does over the environment, so
// that a person can build by hand in a shell where the job's variable is
// set. A file must not be
// readable or writable by anyone but its owner, as ssh requires of a private
// key file.
//
// No message of this package holds the key or any part of it.
package bundlekey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"

	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/signing"
)

// EnvVar is the environment variable that may hold the key.
const EnvVar = "BUNKHOUSE_BUNDLE_KEY"

// ErrFormat is a key that is not in the format above.
var ErrFormat = errors.New("bundlekey: not the base64 of a 32-byte Ed25519 seed, with at most one line feed after it")

// Parse reads a key in the format above.
func Parse(text []byte) (ed25519.PrivateKey, error) {
	text = bytes.TrimSuffix(text, []byte("\n"))
	if len(text) != base64.StdEncoding.EncodedLen(ed25519.SeedSize) {
		return nil, ErrFormat
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(string(text))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrFormat
	}
	// The encoding must be the one form of these bytes.
	if subtle.ConstantTimeCompare([]byte(base64.StdEncoding.EncodeToString(seed)), text) != 1 {
		return nil, ErrFormat
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Load reads the key from the file at path, or from the environment when
// path is empty. getenv is os.Getenv, or a stand-in for tests.
func Load(path string, getenv func(string) string) (ed25519.PrivateKey, error) {
	fromEnv := ""
	if path == "" {
		fromEnv = getenv(EnvVar)
	}
	switch {
	case path == "" && fromEnv == "":
		return nil, fmt.Errorf("bundlekey: no bundle key: give a key file, or set %s", EnvVar)
	case path == "":
		key, err := Parse([]byte(fromEnv))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", EnvVar, err)
		}
		return key, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("bundlekey: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("bundlekey: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("bundlekey: %s is not a regular file", path)
	}
	if err := localfile.CheckPrivate(f); err != nil {
		return nil, fmt.Errorf("bundlekey: a key file is readable and writable by its owner only: %w", err)
	}
	text, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil {
		return nil, fmt.Errorf("bundlekey: %w", err)
	}
	key, err := Parse(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// Public returns the public half of key as admins.yaml writes it under
// bundle_keys: the base64 of 32 bytes.
func Public(key ed25519.PrivateKey) string {
	return signing.EncodeBase64(key.Public().(ed25519.PublicKey))
}

// ErrNotListed is a key the head does not list.
var ErrNotListed = errors.New("bundlekey: the bundle key is not in bundle_keys of the last admins record")

// ErrExpired is a key whose not_after is at or before the time it would sign.
var ErrExpired = errors.New("bundlekey: the bundle key has expired")

// Find returns the entry of keys whose public key is key's, and checks that
// it is still usable at at, in Unix seconds. C2, Bundle signatures: "A key
// whose not_after equals now has expired."
func Find(key ed25519.PrivateKey, keys []signing.BundleKey, at int64) (signing.BundleKey, error) {
	public := key.Public().(ed25519.PublicKey)
	for _, k := range keys {
		if !public.Equal(k.Key) {
			continue
		}
		if k.NotAfter <= at {
			return signing.BundleKey{}, fmt.Errorf("%w: %s expired at %d, and the bundle is issued at %d", ErrExpired, k.ID, k.NotAfter, at)
		}
		return k, nil
	}
	return signing.BundleKey{}, fmt.Errorf("%w: its public half is %s", ErrNotListed, Public(key))
}
