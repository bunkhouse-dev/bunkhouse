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
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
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

	// VersionFile holds the release's version, such as 1.2.3, on one line.
	// SHA256SUMS lists it, so the signature covers which release this is.
	VersionFile = "VERSION"
)

// Size limits of what is read.
const (
	MaxSums    = 64 << 10
	MaxSig     = 16 << 10
	MaxVersion = 64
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

// Fetch fetches name with SHA256SUMS, its signature and VERSION from src,
// and checks them. It returns the file, its SHA-256 in hex, and the
// release's version. A signature alone does not say which release the
// files are of, so whoever serves them could serve an older one; the
// version lets the caller refuse that.
func Fetch(ctx context.Context, src Source, signers []*sshsig.PublicKey, name string, max int64) (data []byte, sum, version string, err error) {
	sums, err := src.Fetch(ctx, Sums, MaxSums)
	if err != nil {
		return nil, "", "", err
	}
	sig, err := src.Fetch(ctx, Sig, MaxSig)
	if err != nil {
		return nil, "", "", err
	}
	v, err := src.Fetch(ctx, VersionFile, MaxVersion)
	if err != nil {
		return nil, "", "", err
	}
	if _, err := Check(signers, sums, sig, VersionFile, v); err != nil {
		return nil, "", "", fmt.Errorf("%s: %w", src, err)
	}
	version = strings.TrimSuffix(string(v), "\n")
	if _, ok := parseVersion(version); !ok {
		return nil, "", "", fmt.Errorf("%s: %s says %q, which is not a version like 1.2.3", src, VersionFile, version)
	}
	if data, err = src.Fetch(ctx, name, max); err != nil {
		return nil, "", "", err
	}
	if sum, err = Check(signers, sums, sig, name, data); err != nil {
		return nil, "", "", fmt.Errorf("%s: %w", src, err)
	}
	return data, sum, version, nil
}

// semver is a version as release.sh accepts one: MAJOR.MINOR.PATCH, with
// an optional pre-release after a hyphen.
type semver struct {
	core [3]uint64
	pre  []string
}

// parseVersion reads a version such as 1.2.3 or 1.2.3-rc.1, with no "v".
func parseVersion(v string) (semver, bool) {
	var s semver
	core, pre, hasPre := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil || p == "" || len(p) > 1 && p[0] == '0' {
			return s, false
		}
		s.core[i] = n
	}
	if hasPre {
		s.pre = strings.Split(pre, ".")
		for _, id := range s.pre {
			if id == "" || strings.ContainsFunc(id, func(r rune) bool {
				return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
			}) {
				return s, false
			}
		}
	}
	return s, true
}

// Older reports whether version a comes before version b, by the order of
// semantic versioning: 1.2.3-rc.1 comes before 1.2.3. Either may start
// with "v". A version that cannot be read is an error.
func Older(a, b string) (bool, error) {
	va, ok := parseVersion(strings.TrimPrefix(a, "v"))
	if !ok {
		return false, fmt.Errorf("%q is not a version like 1.2.3", a)
	}
	vb, ok := parseVersion(strings.TrimPrefix(b, "v"))
	if !ok {
		return false, fmt.Errorf("%q is not a version like 1.2.3", b)
	}
	return compare(va, vb) < 0, nil
}

func compare(a, b semver) int {
	if c := slices.Compare(a.core[:], b.core[:]); c != 0 {
		return c
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		x, xerr := strconv.ParseUint(a.pre[i], 10, 64)
		y, yerr := strconv.ParseUint(b.pre[i], 10, 64)
		var c int
		switch {
		case xerr == nil && yerr == nil:
			c = cmp.Compare(x, y)
		case xerr == nil:
			c = -1 // numbers come before words
		case yerr == nil:
			c = 1
		default:
			c = strings.Compare(a.pre[i], b.pre[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a.pre), len(b.pre))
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
