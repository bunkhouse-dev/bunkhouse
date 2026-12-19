package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/localfile"
)

// An admin's day on one laptop, through the bunkhouse command as it is
// built, with the system's own git and ssh-keygen: init with the policy in
// a local Git repository, a person, a machine, a secret, a build and a
// check. Git converts line endings here, as Git for Windows does by
// default, and the policy's .gitattributes keeps every file as it is.
func TestEndToEnd(t *testing.T) {
	for _, tool := range []string{"git", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	root := t.TempDir()
	home, config := filepath.Join(root, "home"), filepath.Join(root, "config")
	gitconfig := filepath.Join(root, "gitconfig")
	if err := os.WriteFile(gitconfig, []byte("[core]\n\tautocrlf = true\n[init]\n\tdefaultBranch = main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": config, "APPDATA": config,
		"LOCALAPPDATA": filepath.Join(root, "local"), "USER": "tim", "USERNAME": "tim",
		"BUNKHOUSE_ANCHOR": "", "GIT_CONFIG_GLOBAL": gitconfig, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "Tim Hale", "GIT_AUTHOR_EMAIL": "tim@example.com",
		"GIT_COMMITTER_NAME": "Tim Hale", "GIT_COMMITTER_EMAIL": "tim@example.com",
		"EDITOR": "", "VISUAL": "",
	} {
		t.Setenv(k, v)
	}
	key := sshKey(t, filepath.Join(home, ".ssh", "id_ed25519"))
	samKey := sshKey(t, filepath.Join(root, "sam", "id_ed25519"))
	_, seed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(root, "policy")
	out := bunkhouse(t, root, "", "init", "--yes", "--host", "git", "--admin", "tim="+key+".pub", "--key", key,
		"--dir", dir, "--name", "Tim Hale", "--bundle-key", "build-1="+bundlekey.Public(seed))
	anchor := regexp.MustCompile(`bha1:org-[a-z0-9]{10}:[0-9]+:[0-9a-f]{64}:[0-9]+:[0-9a-f]{64}`).FindString(out)
	if anchor == "" {
		t.Fatalf("init printed no anchor:\n%s", out)
	}
	if got := readFile(t, filepath.Join(dir, ".gitattributes")); !strings.Contains(got, "* -text") {
		t.Errorf(".gitattributes: %q", got)
	}

	bunkhouse(t, dir, "", "person", "add", "sam", "Sam Lee", "--key", samKey+".pub", "--group", "eng")
	writeFile(t, filepath.Join(dir, "machines", "gpu.yaml"), "schema: 1\nkind: protected\nlogin: [group:eng]\n")
	groups := regexp.MustCompile(`(eng:\n    gid: [0-9]+\n    members: \[[^\]]*)\]`).ReplaceAllString(readFile(t, filepath.Join(dir, "groups.yaml")), "$1, user:tim]")
	writeFile(t, filepath.Join(dir, "groups.yaml"), groups)
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "The gpu tag, and tim in eng")
	bunkhouse(t, dir, "", "sign", "--yes")

	id := buildtest.Identity(t, "gpu-1")
	entry := writeFile(t, filepath.Join(root, "gpu-1.entry"), fmt.Sprintf("  gpu-1:\n    host_key: %q\n    age_recipient: %s\n    tags: [tag:gpu]\n    enrolled_at: %s\n",
		id.HostKey(), id.AgeRecipient(), time.Now().UTC().Format(time.RFC3339)))
	bunkhouse(t, dir, "", "machine", "accept", "--from", entry, "--yes")

	bunkhouse(t, dir, "", "secret", "key")
	bunkhouse(t, dir, "hf_value", "secret", "add", "hf-token", "--tags", "gpu", "--group", "eng", "--yes")
	if got := bunkhouse(t, dir, "", "secret", "get", "hf-token"); got != "hf_value" {
		t.Errorf("secret get: %q", got)
	}

	keyFile := filepath.Join(root, "bundle.key")
	f, err := localfile.CreatePrivate(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(base64.StdEncoding.EncodeToString(seed.Seed()))
	f.Close()
	published := filepath.Join(root, "published")
	os.MkdirAll(published, 0o755)
	bunkhouse(t, dir, "", "build", "--policy", dir, "--publish", "dir:"+published, "--first-publish",
		"--anchor", anchor, "--bundle-key-file", keyFile)
	if _, err := os.Stat(filepath.Join(published, "bundle.json")); err != nil {
		t.Errorf("build published nothing: %v", err)
	}

	// The working copy as Git checks it out again, line endings converted
	// where .gitattributes allowed, still passes.
	gitIn(t, dir, "rm", "-q", "-r", "--cached", ".")
	gitIn(t, dir, "reset", "-q", "--hard")
	bunkhouse(t, dir, "", "check", "--base-ref", "main")
	if st := gitIn(t, dir, "status", "--porcelain"); st != "" {
		t.Errorf("the working copy changed:\n%s", st)
	}
}

// bunkhouse runs the command in dir with stdin and returns its standard
// output, failing the test unless it succeeds.
func bunkhouse(t *testing.T, dir, stdin string, args ...string) string {
	t.Helper()
	t.Chdir(dir)
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr}
	if code := program().Run(context.Background(), env, args); code != cli.ExitOK {
		t.Fatalf("bunkhouse %s: exit %d\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), code, stdout.String(), stderr.String())
	}
	return stdout.String()
}

// sshKey makes an Ed25519 key with no passphrase at path, with ssh-keygen.
func sshKey(t *testing.T, path string) string {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o700)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	return path
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
