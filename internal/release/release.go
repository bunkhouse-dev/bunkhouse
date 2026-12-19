// Package release is what the bunkhouse command knows of Bunkhouse's own
// releases: the names of their files, where they come from, and the check
// that a file is one the release key signed (packaging/release/README.md).
//
// A release's SHA256SUMS is signed with an SSH key in the namespace
// bunkhouse-release, and every other file is checked against SHA256SUMS. The
// public half of the key is pinned in packaging/release/keys/allowed_signers,
// which the command embeds; nothing is used before both checks pass.
//
// Where the files come from is a Source, one package per backend: a plain
// address (httprelease) or GitHub's API with the person's login
// (githubrelease). The package is CLI-only: internal/fence keeps it out of
// bunkhoused.
package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"bunkhouse.io/internal/signing/sshsig"
)

// The fixed names.
const (
	// Repo is the GitHub repository whose releases these are.
	Repo = "bunkhouse-dev/bunkhouse"

	// Namespace is the SSH signature namespace of SHA256SUMS.
	Namespace = "bunkhouse-release"

	// Sums and Sig are the checksum file and its signature.
	Sums = "SHA256SUMS"
	Sig  = "SHA256SUMS.sig"
)

// Size limits of what is read.
const (
	MaxSums    = 64 << 10
	MaxSig     = 16 << 10
	MaxPackage = 256 << 20
)

// DebName is the release file name of the package for a Debian architecture.
func DebName(arch string) string { return "bunkhouse-" + arch + ".deb" }

// RPMName is the release file name of the package for the RHEL family, for
// an architecture as Debian names it: bunkhouse-x86_64.rpm for amd64,
// bunkhouse-aarch64.rpm for arm64, rpm's names.
func RPMName(arch string) string {
	switch arch {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	}
	return "bunkhouse-" + arch + ".rpm"
}

// Source gives the files of one release.
type Source interface {
	// Fetch returns the file name, at most max bytes of it.
	Fetch(ctx context.Context, name string, max int64) ([]byte, error)

	// String says where the files come from, for messages.
	String() string
}

// Signers reads the allowed_signers file of release keys: each line that
// is not a comment names the principal bunkhouse-release, limits it to the
// namespace bunkhouse-release, and gives one key.
func Signers(text []byte) ([]*sshsig.PublicKey, error) {
	var keys []*sshsig.PublicKey
	prefix := Namespace + ` namespaces="` + Namespace + `" `
	for line := range strings.SplitSeq(string(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rest, ok := strings.CutPrefix(line, prefix)
		if !ok {
			return nil, fmt.Errorf("a release key line that is not %s<key>: %q", prefix, line)
		}
		k, err := sshsig.ParsePublicKey(rest)
		if err != nil {
			return nil, fmt.Errorf("a release key: %w", err)
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("this bunkhouse was built with no release key pinned, so it cannot check a release: use a released bunkhouse, or install Bunkhouse on the machine by hand")
	}
	return keys, nil
}

// Check checks that sig is a signature of sums by one of signers, in the
// namespace bunkhouse-release, and that data is the file sums lists under
// name. It returns data's SHA-256, in hex.
func Check(signers []*sshsig.PublicKey, sums, sig []byte, name string, data []byte) (string, error) {
	blob, err := dearmor(sig)
	if err != nil {
		return "", err
	}
	var errs []error
	for _, k := range signers {
		if err := sshsig.Verify(k, Namespace, sums, blob); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = nil
		break
	}
	if errs != nil {
		return "", fmt.Errorf("%s is not signed by Bunkhouse's release key (%w): do not use these files", Sums, errors.Join(errs...))
	}
	want, err := listed(sums, name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != want {
		return "", fmt.Errorf("%s is not the file %s lists: do not use it", name, Sums)
	}
	return got, nil
}

// Fetch fetches name with SHA256SUMS and its signature from src, and
// checks it. It returns the file and its SHA-256, in hex.
func Fetch(ctx context.Context, src Source, signers []*sshsig.PublicKey, name string, max int64) ([]byte, string, error) {
	sums, err := src.Fetch(ctx, Sums, MaxSums)
	if err != nil {
		return nil, "", err
	}
	sig, err := src.Fetch(ctx, Sig, MaxSig)
	if err != nil {
		return nil, "", err
	}
	data, err := src.Fetch(ctx, name, max)
	if err != nil {
		return nil, "", err
	}
	sum, err := Check(signers, sums, sig, name, data)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", src, err)
	}
	return data, sum, nil
}

// listed returns the SHA-256 that sums gives name, as sha256sum writes it.
func listed(sums []byte, name string) (string, error) {
	for line := range strings.SplitSeq(string(sums), "\n") {
		sum, file, ok := strings.Cut(line, "  ")
		if ok && file == name && len(sum) == 64 {
			if _, err := hex.DecodeString(sum); err == nil {
				return sum, nil
			}
		}
	}
	return "", fmt.Errorf("%s does not list %s", Sums, name)
}

const (
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
)

// dearmor returns the base64 of the signature blob in ssh-keygen's armored
// signature file.
func dearmor(sig []byte) (string, error) {
	text := strings.TrimSpace(string(bytes.ReplaceAll(sig, []byte("\r\n"), []byte("\n"))))
	body, ok := strings.CutPrefix(text, armorBegin)
	if ok {
		body, ok = strings.CutSuffix(body, armorEnd)
	}
	if !ok {
		return "", fmt.Errorf("%s is not an SSH signature", Sig)
	}
	return strings.Join(strings.Fields(body), ""), nil
}
