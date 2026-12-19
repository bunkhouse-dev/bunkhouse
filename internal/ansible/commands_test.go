package ansible

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// org is C2's example organisation: dev-1 on the delegated tag dev, gpu-3
// on the protected tag gpu, inf-1 on the protected, admin-only tag
// inference; and beside it gpu-4 on gpu and inference, and the protected
// tag db with no machine. The accepted policy is written to a plain
// directory, whose path it returns, and its anchor is in the environment.
func org(t *testing.T) (*buildtest.Org, string) {
	t.Helper()
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "ansible/tim")}, "ansible")
	o.AddSecretsExample()
	o.Sign()

	o.Tree.WriteString("machines/db.yaml", "schema: 1\n")
	appendText(o, "retired-ids", "tag db protected 2026-12-17\n")
	addSigned(t, o, "gpu-4", "gpu", "inference")

	t.Setenv(anchors.EnvAnchor, o.Anchor().String())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	now = func() time.Time { return buildtest.Now }
	t.Cleanup(func() { now = time.Now })

	dir := t.TempDir()
	writeTree(t, o.Tree, dir, ".")
	return o, dir
}

func appendText(o *buildtest.Org, path, text string) {
	data, _ := o.Tree.Read(path)
	o.Tree.WriteString(path, string(data)+text)
}

// addEntry adds a machine's entry to machines/enrolled.yaml and its keys to
// retired-ids, unsigned.
func addEntry(t *testing.T, o *buildtest.Org, name string, tags ...string) {
	t.Helper()
	const day = "2026-12-17"
	id := buildtest.Identity(t, name)
	appendText(o, "machines/enrolled.yaml", fmt.Sprintf("  %s:\n    host_key: %q\n    age_recipient: %s\n    tags: [tag:%s]\n    enrolled_at: %sT09:30:00Z\n",
		name, id.HostKey(), id.AgeRecipient(), strings.Join(tags, ", tag:"), day))
	appendText(o, "retired-ids", fmt.Sprintf("host_key %[2]s %[1]s %[4]s\nage_recipient %[3]s %[1]s %[4]s\n",
		name, id.HostKey(), id.AgeRecipient(), day))
}

// addSigned adds a machine and signs, as bunkhouse machine accept does.
func addSigned(t *testing.T, o *buildtest.Org, name string, tags ...string) {
	t.Helper()
	addEntry(t, o, name, tags...)
	o.Sign()
}

func run(t *testing.T, args ...string) clitest.Result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Prog: "bunkhouse ansible inventory", Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	code := Commands()[0].Subcommands[0].Run(context.Background(), env, args)
	return clitest.Result{Code: code, Stdout: stdout.String(), Stderr: stderr.String()}
}

// golden reads a file of testdata. list.json is also what the container
// test of the Ansible role gives ansible-inventory, so Ansible itself reads
// the form checked here.
func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInventoryList(t *testing.T) {
	_, dir := org(t)
	want := golden(t, "list.json")
	for _, args := range [][]string{{"--dir", dir, "--list"}, {"--dir", dir}, {"--list", "--dir=" + dir}} {
		got := run(t, args...)
		if got.Code != cli.ExitOK || got.Stderr != "" {
			t.Fatalf("%q: exit %d: %s", args, got.Code, got.Stderr)
		}
		if got.Stdout != want {
			t.Errorf("%q:\n%s\nwant:\n%s", args, got.Stdout, want)
		}
	}
}

func TestInventoryHost(t *testing.T) {
	_, dir := org(t)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"--host", "gpu-4"}, "{\n  \"bunkhouse_tags\": [\n    \"gpu\",\n    \"inference\"\n  ]\n}\n"},
		{[]string{"--host", "dev-1", "--domain", "example.ts.net."},
			"{\n  \"ansible_host\": \"dev-1.example.ts.net\",\n  \"bunkhouse_tags\": [\n    \"dev\"\n  ]\n}\n"},
		{[]string{"--host", "nope"}, "{}\n"},
	}
	for _, tt := range tests {
		got := run(t, append([]string{"--dir", dir}, tt.args...)...)
		if got.Code != cli.ExitOK || got.Stderr != "" || got.Stdout != tt.want {
			t.Errorf("%q: exit %d\n%s%s\nwant:\n%s", tt.args, got.Code, got.Stdout, got.Stderr, tt.want)
		}
	}
}

func TestInventoryDomain(t *testing.T) {
	_, dir := org(t)
	got := run(t, "--dir", dir, "--domain", "example.ts.net")
	if got.Code != cli.ExitOK {
		t.Fatalf("exit %d: %s", got.Code, got.Stderr)
	}
	for _, h := range []string{"dev-1", "gpu-3", "gpu-4", "inf-1"} {
		if !strings.Contains(got.Stdout, fmt.Sprintf("\"ansible_host\": \"%s.example.ts.net\",\n", h)) {
			t.Errorf("no ansible_host for %s:\n%s", h, got.Stdout)
		}
	}
}

// The inventory comes from the accepted policy, checked as the build
// checks it: a change to a signed file that nobody signed is refused.
func TestInventoryRefusesUnsigned(t *testing.T) {
	o, _ := org(t)
	o.Edit("machines/gpu.yaml", "schema: 1\n", "schema: 1\nkind: delegated\n")
	dir := t.TempDir()
	writeTree(t, o.Tree, dir, ".")
	got := run(t, "--dir", dir)
	if got.Code != cli.ExitFailure || got.Stdout != "" || !strings.Contains(got.Stderr, "release") {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s", got.Code, got.Stdout, got.Stderr)
	}
}

// A machine that is in machines/enrolled.yaml and that no admin has signed
// is not in the inventory: the snapshot does not have it.
func TestInventoryOnlySigned(t *testing.T) {
	o, _ := org(t)
	addEntry(t, o, "dev-9", "dev")
	dir := t.TempDir()
	writeTree(t, o.Tree, dir, ".")
	got := run(t, "--dir", dir)
	if got.Code == cli.ExitOK || strings.Contains(got.Stdout, "dev-9") {
		t.Errorf("exit %d: an unsigned machine is listed, or the change is not refused:\n%s", got.Code, got.Stdout)
	}
}

func TestInventoryNeedsAnchor(t *testing.T) {
	_, dir := org(t)
	t.Setenv(anchors.EnvAnchor, "")
	got := run(t, "--dir", dir)
	if got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, "no anchor is configured") {
		t.Errorf("%+v", got)
	}
}

func TestInventoryUsage(t *testing.T) {
	for _, args := range [][]string{
		{"extra"}, {"--history", "svn"}, {"--nope"}, {"--list", "--host", "a"}, {"--host", ""}, {"--host"},
		{"--domain", "a b"}, {"--domain", ".ts.net"},
	} {
		if got := run(t, args...); got.Code != cli.ExitUsage {
			t.Errorf("%q: %+v", args, got)
		}
	}
	if got := run(t, "-h"); got.Code != cli.ExitOK || !strings.HasPrefix(got.Stdout, "usage: bunkhouse ansible inventory [--list | --host NAME] [options]") {
		t.Errorf("-h: %+v", got)
	}
}

// A tag named all would be Ansible's group of every host.
func TestInventoryRefusesAll(t *testing.T) {
	p := Policy{Tags: []Tag{{Name: "all", Kind: Delegated}}, Hosts: []Host{{Name: "a", Tags: []string{"all"}}}}
	if _, err := List(p, Options{}); err == nil || !strings.Contains(err.Error(), "rename the tag") {
		t.Errorf("List: %v", err)
	}
	if _, err := HostVars(p, Options{}, "a"); err == nil {
		t.Error("HostVars: no error")
	}
}

func TestInventoryEmpty(t *testing.T) {
	got, err := List(Policy{}, Options{})
	want := "{\n  \"_meta\": {\n    \"hostvars\": {}\n  },\n  \"bunkhouse_delegated\": {},\n  \"bunkhouse_protected\": {}\n}\n"
	if err != nil || string(got) != want {
		t.Errorf("%v\n%s\nwant:\n%s", err, got, want)
	}
}

// In Git, the accepted policy is origin's default branch unless --rev says
// otherwise: a commit on the working branch is not it.
func TestInventoryGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	o, _ := org(t)
	repo := t.TempDir()
	writeTree(t, o.Tree, repo, ".")
	git(t, repo, "init", "-q")
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "accepted")

	got := run(t, "--dir", repo)
	if got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, "give --rev") {
		t.Errorf("no origin: %+v", got)
	}

	git(t, repo, "update-ref", "refs/remotes/origin/main", "HEAD")
	git(t, repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	addSigned(t, o, "dev-9", "dev")
	writeTree(t, o.Tree, repo, ".")
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "proposed: dev-9")

	got = run(t, "--dir", repo)
	if got.Code != cli.ExitOK || got.Stdout != golden(t, "list.json") {
		t.Errorf("origin's default branch: exit %d\n%s%s", got.Code, got.Stdout, got.Stderr)
	}
	got = run(t, "--dir", repo, "--rev", "HEAD", "--host", "dev-9")
	if got.Code != cli.ExitOK || got.Stdout != "{\n  \"bunkhouse_tags\": [\n    \"dev\"\n  ]\n}\n" {
		t.Errorf("--rev HEAD: exit %d\n%s%s", got.Code, got.Stdout, got.Stderr)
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
