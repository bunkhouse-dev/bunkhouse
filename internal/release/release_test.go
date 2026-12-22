package release_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/release"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
	"bunkhouse.io/packaging"
)

// Armor writes a signature as ssh-keygen -Y sign does.
func Armor(blob string) []byte {
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(blob) > 70 {
		b.WriteString(blob[:70] + "\n")
		blob = blob[70:]
	}
	b.WriteString(blob + "\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}

func signerLine(k *sshsigtest.SoftKey) string {
	return `bunkhouse-release namespaces="bunkhouse-release" ` + k.Public().String()
}

func sumLine(name string, data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:]) + "  " + name + "\n"
}

// files are a release's SHA256SUMS, its signature by k, and one package.
func files(t *testing.T, k *sshsigtest.SoftKey) (sums, sig, deb []byte) {
	deb = []byte("a package")
	sums = []byte(sumLine("bunkhouse-amd64.tar.gz", []byte("other")) + sumLine("bunkhouse-amd64.deb", deb))
	sig = Armor(k.Sign(t, sums, sshsigtest.Good(release.Namespace)))
	return sums, sig, deb
}

func TestCheck(t *testing.T) {
	k := sshsigtest.NewSoftKey(t, "ssh-ed25519", "")
	old := sshsigtest.NewSoftKey(t, "ssh-ed25519", "")
	signers, err := release.Signers([]byte("# a comment\n\n" + signerLine(old) + "\n" + signerLine(k) + "\n"))
	if err != nil || len(signers) != 2 {
		t.Fatalf("Signers: %v, %d", err, len(signers))
	}
	sums, sig, deb := files(t, k)
	sum, err := release.Check(signers, sums, sig, "bunkhouse-amd64.deb", deb)
	if want := sha256.Sum256(deb); err != nil || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("Check: %q, %v", sum, err)
	}

	other := sshsigtest.NewSoftKey(t, "ssh-ed25519", "")
	for _, c := range []struct {
		name            string
		sums, sig, data []byte
		file, want      string
	}{
		{"another key", sums, Armor(other.Sign(t, sums, sshsigtest.Good(release.Namespace))), deb, "bunkhouse-amd64.deb", "not signed by Bunkhouse's release key"},
		{"another namespace", sums, Armor(k.Sign(t, sums, sshsigtest.Good("file"))), deb, "bunkhouse-amd64.deb", "not signed by Bunkhouse's release key"},
		{"a changed SHA256SUMS", append([]byte("0"), sums[1:]...), sig, deb, "bunkhouse-amd64.deb", "not signed by Bunkhouse's release key"},
		{"a changed package", sums, sig, []byte("a packagf"), "bunkhouse-amd64.deb", "is not the file SHA256SUMS lists"},
		{"a file not listed", sums, sig, deb, "bunkhouse-arm64.deb", "does not list bunkhouse-arm64.deb"},
		{"no signature", sums, []byte("nothing"), deb, "bunkhouse-amd64.deb", "not an SSH signature"},
	} {
		if _, err := release.Check(signers, c.sums, c.sig, c.file, c.data); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestSigners(t *testing.T) {
	k := sshsigtest.NewSoftKey(t, "ssh-ed25519", "")
	for _, text := range []string{
		"# none\n",
		"someone " + k.Public().String() + "\n",
		`bunkhouse-release namespaces="file" ` + k.Public().String() + "\n",
		`bunkhouse-release namespaces="bunkhouse-release" ssh-rsa AAAA` + "\n",
	} {
		if _, err := release.Signers([]byte(text)); err == nil {
			t.Errorf("Signers(%q) took it", text)
		}
	}
}

// The file the command embeds is read the same way: a key, or none and a
// message that says what to do.
func TestPinnedSigners(t *testing.T) {
	_, err := release.Signers(packaging.ReleaseSigners)
	if err != nil && !strings.Contains(err.Error(), "no release key pinned") {
		t.Fatal(err)
	}
}

// What ssh-keygen -Y sign writes, as release.sh signs, is what Check reads.
func TestSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "release")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "x", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	pub, _ := os.ReadFile(key + ".pub")
	fields := strings.Fields(string(pub))
	signers, err := release.Signers([]byte(`bunkhouse-release namespaces="bunkhouse-release" ` + fields[0] + " " + fields[1]))
	if err != nil {
		t.Fatal(err)
	}
	deb := []byte("a package")
	sums := filepath.Join(dir, "SHA256SUMS")
	os.WriteFile(sums, []byte(sumLine("bunkhouse-arm64.deb", deb)), 0o644)
	if out, err := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", "bunkhouse-release", sums).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	s, _ := os.ReadFile(sums)
	sig, _ := os.ReadFile(sums + ".sig")
	if _, err := release.Check(signers, s, sig, "bunkhouse-arm64.deb", deb); err != nil {
		t.Fatal(err)
	}
}

// source is a Source of files in memory.
type source map[string][]byte

func (s source) Fetch(_ context.Context, name string, max int64) ([]byte, error) {
	data, ok := s[name]
	if !ok {
		return nil, errors.New("no " + name)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: too large", name)
	}
	return data, nil
}

func (s source) String() string { return "test" }

// versioned is a release whose SHA256SUMS, signed by k, lists VERSION
// with version and one package.
func versioned(t *testing.T, k *sshsigtest.SoftKey, version string) source {
	deb, v := []byte("a package"), []byte(version+"\n")
	sums := []byte(sumLine("VERSION", v) + sumLine("bunkhouse-amd64.deb", deb))
	return source{release.Sums: sums, release.Sig: Armor(k.Sign(t, sums, sshsigtest.Good(release.Namespace))),
		release.VersionFile: v, "bunkhouse-amd64.deb": deb}
}

func TestFetch(t *testing.T) {
	k := sshsigtest.NewSoftKey(t, "ssh-ed25519", "")
	signers, _ := release.Signers([]byte(signerLine(k)))
	fetch := func(src source) ([]byte, string, error) {
		data, _, version, err := release.Fetch(context.Background(), src, signers, "bunkhouse-amd64.deb", release.MaxPackage)
		return data, version, err
	}
	src := versioned(t, k, "1.2.3-rc.1")
	if data, version, err := fetch(src); err != nil || string(data) != "a package" || version != "1.2.3-rc.1" {
		t.Fatalf("Fetch: %q, %q, %v", data, version, err)
	}
	src["bunkhouse-amd64.deb"] = []byte("tampered")
	if _, _, err := fetch(src); err == nil {
		t.Fatal("Fetch took a tampered package")
	}

	src = versioned(t, k, "1.2.3")
	src[release.VersionFile] = []byte("9.9.9\n")
	if _, _, err := fetch(src); err == nil || !strings.Contains(err.Error(), "VERSION is not the file SHA256SUMS lists") {
		t.Fatalf("Fetch took a VERSION that SHA256SUMS does not list: %v", err)
	}
	src = versioned(t, k, "v1.2")
	if _, _, err := fetch(src); err == nil || !strings.Contains(err.Error(), "not a version like 1.2.3") {
		t.Fatalf("Fetch took a VERSION that is not a version: %v", err)
	}

	// A release from before VERSION, or without a signature, is refused.
	sums, sig, deb := files(t, k)
	if _, _, err := fetch(source{release.Sums: sums, release.Sig: sig, "bunkhouse-amd64.deb": deb}); err == nil {
		t.Fatal("Fetch took a release without VERSION")
	}
	src = versioned(t, k, "1.2.3")
	delete(src, release.Sig)
	if _, _, err := fetch(src); err == nil {
		t.Fatal("Fetch took a release without a signature")
	}
}

func TestOlder(t *testing.T) {
	for _, tt := range []struct {
		a, b  string
		older bool
	}{
		{"1.2.3", "1.2.4", true},
		{"1.2.4", "1.2.3", false},
		{"1.2.3", "1.2.3", false},
		{"v1.9.0", "1.10.0", true},
		{"1.10.0", "2.0.0", true},
		{"1.2.3-rc.1", "1.2.3", true},
		{"1.2.3", "1.2.3-rc.1", false},
		{"1.2.3-rc.2", "1.2.3-rc.10", true},
		{"1.2.3-rc.1", "1.2.3-rc.1.1", true},
		{"1.2.3-1", "1.2.3-alpha", true},
		{"1.2.3-beta", "1.2.3-alpha", false},
	} {
		if got, err := release.Older(tt.a, tt.b); err != nil || got != tt.older {
			t.Errorf("Older(%q, %q) = %v, %v", tt.a, tt.b, got, err)
		}
	}
	for _, bad := range []string{"", "1.2", "1.2.3.4", "1.02.3", "1.2.x", "1.2.3-", "1.2.3-rc..1", "1.2.3-rc_1"} {
		if _, err := release.Older(bad, "1.2.3"); err == nil {
			t.Errorf("Older took %q", bad)
		}
	}
}
