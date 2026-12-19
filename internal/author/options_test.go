package author

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/author/signer/signertest"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// Each command line init cannot run with is refused with the exit code and
// the reason, before anything is written.
func TestInitOptions(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	second := w.key("tom2", sshsig.KeyTypeEd25519)
	bk := bundleKey(t, "build-1")
	twoKeys := filepath.Join(t.TempDir(), "two.pub")
	os.WriteFile(twoKeys, append(mustReadFile(t, key), mustReadFile(t, second)...), 0o644)
	notAKey := filepath.Join(t.TempDir(), "junk.pub")
	os.WriteFile(notAKey, []byte("# a comment\nssh-rsa AAAAB3NzaC1yc2E\n"), 0o644)

	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"help", []string{"-h"}, cli.ExitOK, "usage: bunkhouse init --admin NAME=KEY"},
		{"an unknown option", []string{"--nope"}, cli.ExitUsage, "flag provided but not defined: -nope"},
		{"an argument", []string{"--admin", "tim=" + key, "--bundle-key", bk, "now"}, cli.ExitUsage, `unexpected argument "now"`},
		{"--cosign without --key", []string{"--cosign"}, cli.ExitUsage, "--cosign needs --key"},
		{"no bundle key", []string{"--admin", "tim=" + key}, cli.ExitUsage, "--admin and --bundle-key are required"},
		{"two keys and no --key", []string{"--admin", "tim=" + key, "--admin", "tim=" + second, "--bundle-key", bk}, cli.ExitFailure, "say which one signs here with --key"},
		{"a quorum that is not three numbers", []string{"--admin", "tim=" + key, "--bundle-key", bk, "--quorum", "1,1"}, cli.ExitFailure, `--quorum: "1,1" is not three numbers`},
		{"a quorum of 0", []string{"--admin", "tim=" + key, "--bundle-key", bk, "--quorum", "0,1,1"}, cli.ExitFailure, `--quorum: "0,1,1"`},
		{"a quorum above the most admins", []string{"--admin", "tim=" + key, "--bundle-key", bk, "--quorum", "33,1,1"}, cli.ExitFailure, `--quorum: "33,1,1"`},
		{"a bundle key with no name", []string{"--admin", "tim=" + key, "--bundle-key", "AAAA"}, cli.ExitFailure, "--bundle-key is NAME=KEY"},
		{"a bundle key name that breaks the rule", []string{"--admin", "tim=" + key, "--bundle-key", "Build" + bk[len("build-1"):]}, cli.ExitFailure, `--bundle-key: the name "Build"`},
		{"a bundle key that is not one", []string{"--admin", "tim=" + key, "--bundle-key", "build-1=AAAA"}, cli.ExitFailure, "--bundle-key: Ed25519 key"},
		{"an expiry with no time", []string{"--admin", "tim=" + key, "--bundle-key", bk, "--bundle-key-expires", "2027-03-01"}, cli.ExitFailure, "in UTC"},
		{"an expiry outside UTC", []string{"--admin", "tim=" + key, "--bundle-key", bk, "--bundle-key-expires", "2027-03-01T00:00:00+01:00"}, cli.ExitFailure, "in UTC"},
		{"--admin without a key", []string{"--admin", "tim", "--bundle-key", bk}, cli.ExitFailure, "--admin tim: give NAME=KEY"},
		{"--admin with a bad name", []string{"--admin", "Tim=" + key, "--bundle-key", bk}, cli.ExitFailure, "--admin Tim=" + key + ": the name"},
		{"--admin with no such file", []string{"--admin", "tim=/nonexistent/key", "--bundle-key", bk}, cli.ExitFailure, "/nonexistent/key.pub"},
		{"--admin with two keys in one file", []string{"--admin", "tim=" + twoKeys, "--bundle-key", bk}, cli.ExitFailure, "holds more than one key"},
		{"--admin with a key of a type not allowed", []string{"--admin", "tim=" + notAKey, "--bundle-key", bk}, cli.ExitFailure, "--admin tim=" + notAKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			r := w.run("tim", "", initCommand, append([]string{"init", "--dir", dir}, tc.args...)...)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("exit %d, stderr:\n%s\nwant exit %d and %q", r.code, r.stderr, tc.code, tc.want)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("init wrote %d files", len(entries))
			}
		})
	}

	// admins.yaml is the people's: init does not write over one.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "admins.yaml"), []byte("schema: 1\n"), 0o644)
	if r := w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bk, "--yes"); r.code == 0 || !strings.Contains(r.stderr, "already has admins.yaml") {
		t.Errorf("init over an admins.yaml: %+v", r)
	}
}

// Start and its genesis refuse what would make a bad admins.yaml, whatever
// the caller passes: init's questions in internal/setup come this way.
func TestStartRefuses(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	line := strings.TrimSpace(string(mustReadFile(t, key)))
	good := func() Genesis {
		return Genesis{Admins: map[string][]string{"tim": {line}}, SignWith: key, TTLLogin: "7d", TTLPrivileged: "24h",
			BundleKeyName: "build-1", BundleKeyPublic: strings.TrimPrefix(bundleKey(t, "x"), "x="), Yes: true}
	}
	for _, tc := range []struct {
		name string
		edit func(*Genesis)
		want string
	}{
		{"no admin", func(g *Genesis) { g.Admins = nil }, "no admin was given"},
		{"an admin name that breaks the rule", func(g *Genesis) { g.Admins = map[string][]string{"Tim": {line}} }, `the admin name "Tim"`},
		{"a key line that is not one", func(g *Genesis) { g.Admins = map[string][]string{"tim": {"ssh-ed25519 !!"}} }, "a key of tim"},
		{"two quorums", func(g *Genesis) { g.Quorum = []int{1, 1} }, "three numbers"},
		{"a ttl that is not a duration", func(g *Genesis) { g.TTLPrivileged = "1 day" }, `the ttl "1 day"`},
		{"a key that cannot sign", func(g *Genesis) { g.SignWith = "/nonexistent.pub" }, "--key /nonexistent.pub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := good()
			g.Dir = filepath.Join(t.TempDir(), "policy")
			tc.edit(&g)
			var out bytes.Buffer
			_, err := start(context.Background(), &cli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out}, w.deps("tim"), g)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("start: %v, want an error with %q", err, tc.want)
			}
			if _, err := os.Stat(g.Dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("start made %s", g.Dir)
			}
		})
	}
}

// newOrgID draws each character evenly from 36, so it drops the bytes from
// 252 up, and a failing source of randomness is an error.
func TestNewOrgID(t *testing.T) {
	id, err := newOrgID(bytes.NewReader([]byte{255, 252, 0, 1, 35, 36, 251, 2, 3, 4, 5, 6}))
	if err != nil || id != "org-ab9a9cdefg" {
		t.Errorf("newOrgID = %q, %v", id, err)
	}
	if _, err := newOrgID(bytes.NewReader([]byte{1, 2})); err == nil {
		t.Error("newOrgID with too few bytes: no error")
	}
}

// anyAnchor is an anchor in its right form that names nothing.
var anyAnchor = "bha1:org-aaaaaaaaaa:1:" + strings.Repeat("0", 64) + ":1:" + strings.Repeat("0", 64)

// Each command line sign cannot run with is a usage error, with the
// reason.
func TestSignOptions(t *testing.T) {
	w := newWorld(t)
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"help", []string{"-h"}, cli.ExitOK, "usage: bunkhouse sign"},
		{"an argument", []string{"now"}, cli.ExitUsage, `unexpected argument "now"`},
		{"--cosign and --bump", []string{"--cosign", "--bump"}, cli.ExitUsage, "give one"},
		{"--base and --base-ref", []string{"--base", "a", "--base-ref", "main"}, cli.ExitUsage, "two places for the accepted policy"},
		{"--earlier without --base", []string{"--earlier", "a"}, cli.ExitUsage, "--earlier goes with --base"},
		{"no key", []string{"--base", "a"}, cli.ExitUsage, "--key is required"},
		{"a base that is not there", []string{"--base", "/nonexistent", "--key", "k", "--anchor", anyAnchor}, cli.ExitFailure, "the base:"},
		{"--pr 0", []string{"--pr", "0"}, cli.ExitUsage, `invalid value "0" for flag -pr: not a pull request's number`},
		{"--pr that is not a number", []string{"--pr", "#7"}, cli.ExitUsage, "not a pull request's number"},
		{"--pr with --dir", []string{"--pr", "7", "--dir", "a"}, cli.ExitUsage, "--pr signs the pull request's branch in a copy of its own"},
		{"--pr with --base", []string{"--pr", "7", "--base", "a"}, cli.ExitUsage, "it takes no --dir, --base"},
		{"--pr with --base-ref", []string{"--pr", "7", "--base-ref", "main"}, cli.ExitUsage, "it takes no --dir, --base"},
		{"--pr with --earlier", []string{"--pr", "7", "--earlier", "a"}, cli.ExitUsage, "it takes no --dir, --base"},
		{"--pr with --write-only", []string{"--pr", "7", "--write-only"}, cli.ExitUsage, "it takes no --dir, --base"},
		{"--pr with --trust-anchor", []string{"--pr", "7", "--trust-anchor", anyAnchor}, cli.ExitUsage, "it takes no --dir, --base"},
		{"--pr with --show-anchors", []string{"--pr", "7", "--show-anchors"}, cli.ExitUsage, "it takes no --dir, --base"},
		{"--pr with --cosign and --bump", []string{"--pr", "7", "--cosign", "--bump"}, cli.ExitUsage, "give one"},
		{"--pr without a host", []string{"--pr", "7", "--key", "k"}, cli.ExitUsage, "--pr needs the policy's host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := w.run("tim", "", signCommand, append([]string{"sign"}, tc.args...)...)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("exit %d, stderr:\n%s\nwant exit %d and %q", r.code, r.stderr, tc.code, tc.want)
			}
		})
	}
}

// SignCommand takes what its command line leaves out from the caller's
// defaults, as internal/setup gives them, and cleans up after; a default it
// cannot work out stops it.
func TestSignCommandDefaults(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(w.root, "tim-config"))
	t.Setenv("APPDATA", filepath.Join(w.root, "tim-config"))
	t.Setenv("BUNKHOUSE_ANCHOR", "")
	dir := t.TempDir()
	first := w.printedAnchor(w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes")))
	base := copyDir(t, dir)
	addFirstLogin(t, dir)

	cleaned := 0
	var finished []string
	c := SignCommand(SignConfig{
		Finisher: finisherFunc(func(files []string) { finished = files }),
		Defaults: func(_ context.Context, _ *cli.Env, given string) (SignDefaults, error) {
			if given != "" {
				return SignDefaults{}, errors.New("no settings for " + given)
			}
			return SignDefaults{Dir: dir, Key: key, BaseRef: "unused", Cleanup: func() { cleaned++ }}, nil
		},
		Signer: func(path string) (signer.Signer, error) { return softSigner(w, path) },
	})
	var stdout, stderr bytes.Buffer
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{c}}
	code := p.Run(context.Background(), &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr},
		[]string{"sign", "--base", base, "--anchor", first.String(), "--yes"})
	if code != cli.ExitOK || !strings.Contains(stdout.String(), "Snapshot 2: 1 of the 1") {
		t.Fatalf("sign with defaults: exit %d\n%s%s", code, stdout.String(), stderr.String())
	}
	if cleaned != 1 || strings.Join(finished, ",") != "admins.chain.json,privileged.sig.json" {
		t.Errorf("cleaned up %d times, finished with %v", cleaned, finished)
	}

	stderr.Reset()
	code = p.Run(context.Background(), &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}, []string{"sign", "--dir", "elsewhere"})
	if code != cli.ExitFailure || !strings.Contains(stderr.String(), "no settings for elsewhere") {
		t.Errorf("a default that fails: exit %d, %s", code, stderr.String())
	}
}

// finisherFunc is a Finisher that hands the files written to a function.
type finisherFunc func(files []string)

func (f finisherFunc) Finish(_ context.Context, _ *cli.Env, _ string, files []string, _ string) error {
	f(files)
	return nil
}

// softSigner is the world's key at path as a signer.
func softSigner(w *world, path string) (signer.Signer, error) {
	k, ok := w.keys[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return &signertest.Func{PublicKey: k.Public(), Fn: func(ns string, msg []byte) ([]byte, error) {
		return base64.StdEncoding.DecodeString(k.Sign(w.t, msg, sshsigtest.Good(ns)))
	}}, nil
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
