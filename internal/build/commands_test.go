package build

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/build/publish"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// command runs bunkhouse build with args and returns its exit code and
// output.
func command(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Prog: "bunkhouse build", Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	code := Commands()[0].Run(context.Background(), env, args)
	return code, stdout.String(), stderr.String()
}

// setup makes an organisation, sets the environment the command reads, and
// fixes the command's clock.
func setup(t *testing.T) *buildtest.Org {
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "build/tim")}, "build")
	t.Setenv(bundlekey.EnvVar, base64.StdEncoding.EncodeToString(o.BundleKey.Seed()))
	t.Setenv(AnchorEnv, o.Anchor().String())
	t.Setenv(PublishKeyEnv, "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	clock := buildtest.Now
	now = func() time.Time { clock = clock.Add(time.Minute); return clock }
	t.Cleanup(func() { now = time.Now })
	return o
}

// writeTree writes the files of m under dir, with their modes.
func writeTree(t *testing.T, m *memsource.Mem, dir, at string) {
	t.Helper()
	entries, err := m.ReadDir(at)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		path := e.Name
		if at != "." {
			path = at + "/" + e.Name
		}
		switch e.Kind {
		case source.Dir:
			if err := os.MkdirAll(filepath.Join(dir, path), 0o755); err != nil {
				t.Fatal(err)
			}
			writeTree(t, m, dir, path)
		case source.File:
			data, _ := m.Read(path)
			mode := os.FileMode(0o644)
			if e.Executable {
				mode = 0o755
			}
			if err := os.WriteFile(filepath.Join(dir, path), data, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// host verifies bundle.json as a host does that holds held, or as one that
// enrolls when held is the anchor's snapshot: steps 1, 3, 4, 5, 8 and 10 of
// "How a host verifies a bundle".
func host(t *testing.T, file []byte, anchor signing.Anchor, held signing.SnapshotRef, at int64) *outer.Payload {
	t.Helper()
	env, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		t.Fatalf("step 1: %v", err)
	}
	head, _, err := signing.HostWalk(env.AdminsChain, anchor.Pin(), signing.RetiredKeys{}, at)
	if err != nil {
		t.Fatalf("step 3: %v", err)
	}
	if _, err := signing.VerifyBundle(env.Payload, env.Signatures, head.BundleKeys, at); err != nil {
		t.Fatalf("step 4: %v", err)
	}
	p, err := outer.Parse(env.Payload)
	if err != nil {
		t.Fatalf("step 5: %v", err)
	}
	if err := p.CheckHeader(anchor.OrgID, head.Epoch, head.Hash); err != nil {
		t.Fatalf("step 5: %v", err)
	}
	check := signing.SnapshotCheck{Head: head.AdminsRecord, OrgID: p.OrgID, Epoch: p.Epoch, Held: held}
	s, err := check.Verify(p.Privileged, p.Lineage)
	if err != nil {
		t.Fatalf("step 8: %v", err)
	}
	if err := derive.CheckAgainst(p, s); err != nil {
		t.Fatalf("step 10: %v", err)
	}
	return p
}

// From a plain directory: a first publish, then the same state again, then
// a change that a plain directory cannot show to be accepted after the
// published state.
func TestEndToEndDir(t *testing.T) {
	o := setup(t)
	policy := t.TempDir()
	writeTree(t, o.Tree, policy, ".")
	out := filepath.Join(t.TempDir(), "bundle.json")
	args := []string{"--policy", policy, "--publish", "dir:" + out}

	code, stdout, stderr := command(t, append(args, "--first-publish")...)
	if code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.HasPrefix(stdout, "published dir:"+out+": serial 1 of epoch 1, ") || !strings.Contains(stdout, "snapshot 1, signed with build-2026-12") || !strings.Contains(stdout, "mode: first publish") {
		t.Errorf("output:\n%s", stdout)
	}
	file, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	p := host(t, file, o.Anchor(), o.Anchor().Snapshot(), buildtest.Now.Unix()+600)
	if p.Serial != 1 || !strings.HasPrefix(p.SourceID, "sha256:") || len(p.Accounts) != 1 || p.Accounts[0].Username != "tim" {
		t.Fatalf("payload: %+v", p)
	}

	code, stdout, stderr = command(t, args...)
	if code != cli.ExitOK || !strings.Contains(stdout, "serial 2 of epoch 1") || !strings.Contains(stdout, "replaced serial 1") {
		t.Fatalf("exit %d:\n%s%s", code, stdout, stderr)
	}

	os.WriteFile(filepath.Join(policy, "people", "keys", "tim.pub"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINIzYz2VJOhMcdb+Res4NviRkUjkpfwiNMyeZJTsDxHC\n"), 0o644)
	code, _, stderr = command(t, args...)
	if code != cli.ExitFailure || !strings.Contains(stderr, "stale") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test", "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// From a Git repository: a first publish, then two accepted changes, one of
// them signed, and a host that held the first bundle follows the second
// through its lineage.
func TestEndToEndGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	o := setup(t)
	anchor := o.Anchor()
	repo := t.TempDir()
	writeTree(t, o.Tree, repo, ".")
	git(t, repo, "init", "-q")
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "first login")
	out := filepath.Join(t.TempDir(), "bundle.json")
	args := []string{"--policy", repo, "--publish", "dir:" + out}

	if code, _, stderr := command(t, append(args, "--first-publish")...); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	first, _ := os.ReadFile(out)
	held := host(t, first, anchor, anchor.Snapshot(), buildtest.Now.Unix()+600)
	heldRef := signing.SnapshotRef{PolicySerial: 1, Hash: signing.HashOf(held.Privileged.Payload)}

	o.Edit("people/people.yaml", "name: \"Tim\"", "name: \"Tim B\"")
	writeTree(t, o.Tree, repo, ".")
	git(t, repo, "commit", "-q", "-am", "an unsigned change")
	o.Bump()
	writeTree(t, o.Tree, repo, ".")
	git(t, repo, "commit", "-q", "-am", "a bump")

	code, stdout, stderr := command(t, args...)
	if code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "serial 2 of epoch 1") || !strings.Contains(stdout, "snapshot 2,") || !strings.Contains(stdout, "lineage: 1 snapshots; hosts holding snapshot 1 or later") {
		t.Errorf("output:\n%s", stdout)
	}
	second, _ := os.ReadFile(out)
	p := host(t, second, anchor, heldRef, buildtest.Now.Unix()+600)
	if p.Serial != 2 || len(p.Lineage) != 1 || p.Accounts[0].Gecos != "Tim B" || len(p.SourceID) != 40 {
		t.Fatalf("payload: %+v", p)
	}

	// The commit before the published one is stale.
	code, _, stderr = command(t, append(args, "--rev", "HEAD~2")...)
	if code != cli.ExitFailure || !strings.Contains(stderr, "stale") {
		t.Fatalf("exit %d: %s", code, stderr)
	}

	// Above, with no origin, the build took HEAD. With one, the accepted
	// policy is the branch origin/HEAD names, not a proposed change checked
	// out: the build of a feature branch builds main. With an origin that
	// names no default branch, it is not known.
	git(t, repo, "branch", "-M", "main")
	git(t, repo, "remote", "add", "origin", repo)
	code, _, stderr = command(t, args...)
	if code != cli.ExitUsage || !strings.Contains(stderr, "give --rev") {
		t.Fatalf("an origin with no HEAD: exit %d: %s", code, stderr)
	}
	git(t, repo, "update-ref", "refs/remotes/origin/main", "main")
	git(t, repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	git(t, repo, "checkout", "-q", "-b", "proposed")
	o.Edit("people/people.yaml", "name: \"Tim B\"", "name: \"Tim C\"")
	writeTree(t, o.Tree, repo, ".")
	git(t, repo, "commit", "-q", "-am", "a proposed change")
	if code, stdout, stderr := command(t, args...); code != cli.ExitOK || !strings.Contains(stdout, "serial 3 of epoch 1") {
		t.Fatalf("exit %d: %s%s", code, stdout, stderr)
	}
	third, _ := os.ReadFile(out)
	if p := host(t, third, anchor, heldRef, buildtest.Now.Unix()+600); p.Accounts[0].Gecos != "Tim B" {
		t.Errorf("built the proposed change: %q", p.Accounts[0].Gecos)
	}
}

// With neither the option nor the variable, the anchor comes from the user's
// configuration file, as bunkhouse init wrote it.
func TestAnchorFromConfig(t *testing.T) {
	o := setup(t)
	t.Setenv(AnchorEnv, "")
	store, err := anchors.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Configure(o.Anchor()); err != nil {
		t.Fatal(err)
	}
	policy := t.TempDir()
	writeTree(t, o.Tree, policy, ".")
	out := filepath.Join(t.TempDir(), "bundle.json")
	code, stdout, stderr := command(t, "--policy", policy, "--publish", "dir:"+out, "--first-publish")
	if code != cli.ExitOK || !strings.Contains(stdout, "serial 1 of epoch 1") {
		t.Fatalf("exit %d:\n%s%s", code, stdout, stderr)
	}

	// The variable comes before the file: one that is not an anchor fails.
	t.Setenv(AnchorEnv, "not an anchor")
	if code, _, stderr := command(t, "--policy", policy, "--publish", "dir:"+out); code != cli.ExitUsage || !strings.Contains(stderr, AnchorEnv) {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// The key's public half, as admins.yaml lists it.
func TestPrintPublicKey(t *testing.T) {
	o := setup(t)
	code, stdout, _ := command(t, "--print-public-key")
	if code != cli.ExitOK || stdout != bundlekey.Public(o.BundleKey)+"\n" {
		t.Fatalf("exit %d: %q", code, stdout)
	}
}

func TestHelp(t *testing.T) {
	code, stdout, _ := command(t, "-h")
	if code != cli.ExitOK || !strings.Contains(stdout, "--recover-above N") {
		t.Fatalf("exit %d:\n%s", code, stdout)
	}
}

// Mistakes on the command line, and what is missing from the environment.
func TestUsage(t *testing.T) {
	setup(t)
	out := "dir:" + filepath.Join(t.TempDir(), "bundle.json")
	cases := []struct {
		name string
		env  map[string]string
		args []string
		code int
		want string
	}{
		{"no anchor", map[string]string{AnchorEnv: ""}, []string{"--publish", out}, cli.ExitUsage, "no anchor is configured"},
		{"a bad anchor", nil, []string{"--anchor", "bha1:x", "--publish", out}, cli.ExitUsage, "not an anchor"},
		{"no location", nil, nil, cli.ExitUsage, "no publishing location"},
		{"a bad location", nil, []string{"--publish", "s3://bucket/x"}, cli.ExitUsage, "not dir:PATH or github-ssh:"},
		{"github-ssh without a key", nil, []string{"--publish", "github-ssh:acme/bundles"}, cli.ExitUsage, PublishKeyEnv},
		{"github-ssh with a bad key", map[string]string{PublishKeyEnv: "not a key"}, []string{"--publish", "github-ssh:acme/bundles"}, cli.ExitUsage, "not an OpenSSH private key"},
		{"the contents API", nil, []string{"--publish", "github:acme/bundles/bundle.json"}, cli.ExitUsage, "is not dir:PATH or github-ssh:"},
		{"two modes", nil, []string{"--publish", out, "--first-publish", "--recover-above", "3"}, cli.ExitUsage, "two modes"},
		{"a bad serial", nil, []string{"--publish", out, "--recover-above", "-1"}, cli.ExitUsage, "not a serial"},
		{"an argument", nil, []string{"--publish", out, "extra"}, cli.ExitUsage, "unexpected argument"},
		{"an unknown option", nil, []string{"--nope"}, cli.ExitUsage, "not defined"},
		{"no key", map[string]string{bundlekey.EnvVar: ""}, []string{"--publish", out}, cli.ExitFailure, "no bundle key"},
		{"a bad history", nil, []string{"--publish", out, "--history", "svn"}, cli.ExitFailure, "not git, dir or auto"},
		{"no policy directory", nil, []string{"--publish", out, "--policy", filepath.Join(t.TempDir(), "none"), "--history", "dir"}, cli.ExitFailure, "none: "},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			code, _, stderr := command(t, c.args...)
			if code != c.code || !strings.Contains(stderr, c.want) {
				t.Fatalf("exit %d: %s", code, stderr)
			}
		})
	}
}

func TestExpiryWarning(t *testing.T) {
	day := int64(24 * 60 * 60)
	at := buildtest.Now.Unix()
	for _, tc := range []struct {
		left int64
		want string
	}{
		{90 * day, ""},
		{14*day + 1, ""},
		{14 * day, "in 14 days"},
		{3*day + 5, "in 3 days"},
	} {
		got := expiryWarning(&publish.Result{KeyID: "build-1", IssuedAt: at, KeyNotAfter: at + tc.left})
		if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
			t.Errorf("%d seconds left: %q", tc.left, got)
		}
	}
	if got := expiryWarning(&publish.Result{}); got != "" {
		t.Errorf("no key: %q", got)
	}
}
