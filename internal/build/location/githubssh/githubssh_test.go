package githubssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/gitsshsource"
	"bunkhouse.io/internal/build/location"
)

// testEnv keeps the tests' git away from the person's configuration.
var testEnv = []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
	"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid"}

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

// newKey returns a deploy key as ssh-keygen writes it, and its signer.
func newKey(t *testing.T) ([]byte, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block), s
}

func git(t *testing.T, gitDir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"--git-dir", gitDir}, args...)...)
	cmd.Env = append(os.Environ(), testEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// world is a directory of bare repositories, OWNER/REPO.git, reached as
// file URLs.
type world struct {
	t    *testing.T
	root string
	key  []byte
}

func newWorld(t *testing.T) *world {
	t.Helper()
	needGit(t)
	// The sessions' directories go here, so that a test sees what is left.
	t.Setenv("TMPDIR", t.TempDir())
	w := &world{t: t, root: t.TempDir()}
	w.key, _ = newKey(t)
	return w
}

func (w *world) bare(spec string) string {
	w.t.Helper()
	dir := filepath.Join(w.root, spec+".git")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		w.t.Fatal(err)
	}
	git(w.t, dir, "init", "--quiet", "--bare", "--initial-branch=main")
	return dir
}

func (w *world) repo(spec string) *Repo {
	w.t.Helper()
	r, err := New(Config{Spec: spec, Key: w.key, URLs: []string{"file://" + w.root + "/%s.git"}, Env: testEnv})
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

// leftovers fails when a session left a directory behind.
func leftovers(t *testing.T) {
	t.Helper()
	left, _ := filepath.Glob(filepath.Join(os.TempDir(), "bunkhouse-publish-*"))
	if len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestPublish(t *testing.T) {
	w := newWorld(t)
	dir := w.bare("acme/bundles")
	r := w.repo("acme/bundles")
	ctx := context.Background()
	if r.String() != "github-ssh:acme/bundles@main" {
		t.Errorf("String %q", r)
	}

	if _, _, err := r.Read(ctx, 1<<20); !errors.Is(err, location.ErrNotFound) {
		t.Fatalf("read of nothing: %v", err)
	}
	if err := r.Create(ctx, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := r.Create(ctx, []byte("again")); !errors.Is(err, location.ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	data, tok, err := r.Read(ctx, 1<<20)
	if err != nil || string(data) != "one" {
		t.Fatalf("read: %q %v", data, err)
	}
	if string(tok) != git(t, dir, "rev-parse", "main") {
		t.Errorf("the token %s is not the branch's commit", tok)
	}
	if err := r.Replace(ctx, []byte("two"), tok); err != nil {
		t.Fatal(err)
	}
	data, tok2, err := r.Read(ctx, 1<<20)
	if err != nil || string(data) != "two" || tok2 == tok {
		t.Fatalf("read after replace: %q %s %v", data, tok2, err)
	}
	// One commit, with no parent, holding the file alone.
	if n := git(t, dir, "rev-list", "--count", "main"); n != "1" {
		t.Errorf("%s commits on main", n)
	}
	if files := git(t, dir, "ls-tree", "-r", "--name-only", "main"); files != "bundle.json" {
		t.Errorf("files %q", files)
	}
	if err := r.Replace(ctx, []byte("stale"), tok); !errors.Is(err, location.ErrChanged) {
		t.Fatalf("replace with the old token: %v", err)
	}
	if data, _, _ := r.Read(ctx, 1<<20); string(data) != "two" {
		t.Errorf("a refused replace wrote %q", data)
	}
	if _, _, err := r.Read(ctx, 2); !errors.Is(err, location.ErrTooLarge) {
		t.Errorf("read over max: %v", err)
	}
	leftovers(t)
}

// Two builds read the same commit and both publish: one push succeeds and
// the other loses the lease, as C2's step 6 asks.
func TestConcurrentPublishers(t *testing.T) {
	w := newWorld(t)
	w.bare("acme/bundles")
	r := w.repo("acme/bundles")
	ctx := context.Background()
	if err := r.Create(ctx, []byte("serial 100")); err != nil {
		t.Fatal(err)
	}
	_, tok, err := r.Read(ctx, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	const n = 4
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = w.repo("acme/bundles").Replace(ctx, []byte(fmt.Sprintf("serial 101 from build %d", i)), tok)
		}()
	}
	wg.Wait()
	won := -1
	for i, err := range errs {
		switch {
		case err == nil && won >= 0:
			t.Errorf("builds %d and %d both published", won, i)
		case err == nil:
			won = i
		case !errors.Is(err, location.ErrChanged):
			t.Errorf("build %d: %v", i, err)
		}
	}
	if won < 0 {
		t.Fatal("no build published")
	}
	data, _, err := r.Read(ctx, 1<<20)
	if err != nil || string(data) != fmt.Sprintf("serial 101 from build %d", won) {
		t.Errorf("published %q %v", data, err)
	}

	// Two first publishes: one creates, the other finds a bundle there.
	w.bare("acme/fresh")
	errs = make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = w.repo("acme/fresh").Create(ctx, []byte(fmt.Sprintf("first from %d", i)))
		}()
	}
	wg.Wait()
	created := 0
	for i, err := range errs {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, location.ErrExists):
			t.Errorf("first publish %d: %v", i, err)
		}
	}
	if created != 1 {
		t.Errorf("%d first publishes succeeded", created)
	}
	leftovers(t)
}

// A branch without the file has no bundle: Create writes over it, and only
// while it is still that commit.
func TestBranchWithoutFile(t *testing.T) {
	w := newWorld(t)
	dir := w.bare("acme/bundles")
	work := filepath.Join(w.root, "work")
	os.MkdirAll(work, 0o755)
	os.WriteFile(filepath.Join(work, "README.md"), []byte("hi\n"), 0o644)
	for _, args := range [][]string{{"init", "-q", "-b", "main", "."}, {"add", "README.md"}, {"commit", "-q", "-m", "readme"}, {"push", "-q", dir, "main"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = work, append(os.Environ(), testEnv...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	r := w.repo("acme/bundles/out/bundle.json")
	ctx := context.Background()
	if _, _, err := r.Read(ctx, 1<<20); !errors.Is(err, location.ErrNotFound) {
		t.Fatalf("read: %v", err)
	}
	if err := r.Create(ctx, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if files := git(t, dir, "ls-tree", "-r", "--name-only", "main"); files != "out/bundle.json" {
		t.Errorf("files %q", files)
	}
	if data, _, err := r.Read(ctx, 1<<20); err != nil || string(data) != "first" {
		t.Errorf("read %q %v", data, err)
	}
}

func TestNew(t *testing.T) {
	key, _ := newKey(t)
	for spec, want := range map[string]string{
		"acme/bundles":                    "github-ssh:acme/bundles@main",
		"acme/bundles.git":                "github-ssh:acme/bundles@main",
		"acme/bundles/bundle.json@pub":    "github-ssh:acme/bundles@pub",
		"acme/bundles/a/b.json@release/1": "github-ssh:acme/bundles/a/b.json@release/1",
	} {
		r, err := New(Config{Spec: spec, Key: key})
		if err != nil || r.String() != want {
			t.Errorf("%q: %v %v", spec, r, err)
		}
	}
	for _, spec := range []string{"acme", "-x/bundles", "acme/..", "acme/b/../c", "acme/b@", "acme/b@-x", "acme/b@a..b", "acme/b/c d"} {
		if _, err := New(Config{Spec: spec, Key: key}); err == nil {
			t.Errorf("%q accepted", spec)
		}
	}
	for _, k := range []string{"", "not a key", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"} {
		if _, err := New(Config{Spec: "acme/bundles", Key: []byte(k)}); err == nil {
			t.Errorf("key %q accepted", k)
		} else if k != "" && strings.Contains(err.Error(), "AAAA") {
			t.Errorf("the error shows the key: %v", err)
		}
	}
	// A secret store may drop the last line break; ssh needs it.
	r, err := New(Config{Spec: "acme/bundles", Key: bytes.TrimSpace(key)})
	if err != nil || !bytes.HasSuffix(r.key, []byte("-----\n")) {
		t.Errorf("trimmed key: %v", err)
	}
}

func TestSSHCommand(t *testing.T) {
	got := SSHCommand("/tmp/a b/key", "/tmp/a b/known_hosts")
	for _, want := range []string{"-F /dev/null", "-i '/tmp/a b/key'", "IdentitiesOnly=yes", "IdentityAgent=none", "BatchMode=yes",
		"StrictHostKeyChecking=yes", "UserKnownHostsFile='/tmp/a b/known_hosts'", "GlobalKnownHostsFile=/dev/null"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
}

// sshServer runs git's own upload-pack and receive-pack behind an SSH
// server in the test's process, as GitHub runs them, for the one key it
// lets in.
type sshServer struct {
	addr    string
	hostKey ssh.Signer
	mu      sync.Mutex
	cmds    []string
}

func newSSHServer(t *testing.T, allowed ssh.PublicKey, root string) *sshServer {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewSignerFromKey(hk)
	s := &sshServer{hostKey: hostKey}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "git" && bytes.Equal(k.Marshal(), allowed.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("not this key")
	}}
	cfg.AddHostKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s.addr = ln.Addr().String()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(nc, cfg, root)
		}
	}()
	return s
}

func (s *sshServer) serve(nc net.Conn, cfg *ssh.ServerConfig, root string) {
	defer nc.Close()
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, chReqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			env := os.Environ()
			for req := range chReqs {
				switch req.Type {
				case "env":
					var p struct{ Name, Value string }
					ssh.Unmarshal(req.Payload, &p)
					if p.Name == "GIT_PROTOCOL" {
						env = append(env, p.Name+"="+p.Value)
					}
					req.Reply(true, nil)
				case "exec":
					var p struct{ Command string }
					ssh.Unmarshal(req.Payload, &p)
					req.Reply(true, nil)
					s.mu.Lock()
					s.cmds = append(s.cmds, p.Command)
					s.mu.Unlock()
					go func() {
						status := uint32(1)
						prog, arg, _ := strings.Cut(p.Command, " ")
						path := strings.Trim(arg, "'/")
						if (prog == "git-upload-pack" || prog == "git-receive-pack") && !strings.Contains(path, "..") {
							c := exec.Command("git", strings.TrimPrefix(prog, "git-"), filepath.Join(root, path))
							c.Env = env
							c.Stdin, c.Stdout, c.Stderr = ch, ch, ch.Stderr()
							if c.Run() == nil {
								status = 0
							}
						}
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
						ch.Close()
					}()
				default:
					req.Reply(false, nil)
				}
			}
		}()
	}
}

// deadAddr is an address nothing listens on.
func deadAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// The build pushes over SSH with ssh itself, checking the server's host
// key, and falls back to the second address when the first is closed; a
// host reads what was pushed with its own key, through gitsshsource.
func TestOverSSH(t *testing.T) {
	needGit(t)
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh is not installed")
	}
	w := newWorld(t)
	w.bare("acme/bundles")
	buildKey, buildSigner := newKey(t)
	srv := newSSHServer(t, buildSigner.PublicKey(), w.root)
	host, port, _ := net.SplitHostPort(srv.addr)
	known := fmt.Sprintf("[%s]:%s %s", host, port, ssh.MarshalAuthorizedKey(srv.hostKey.PublicKey()))
	urls := []string{"ssh://git@" + deadAddr(t) + "/%s.git", "ssh://git@" + srv.addr + "/%s.git"}
	r, err := New(Config{Spec: "acme/bundles", Key: buildKey, URLs: urls, KnownHosts: []byte(known), Env: testEnv})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := r.Create(ctx, []byte("first")); err != nil {
		t.Fatal(err)
	}
	_, tok, err := r.Read(ctx, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Replace(ctx, []byte("second"), tok); err != nil {
		t.Fatal(err)
	}
	leftovers(t)
	srv.mu.Lock()
	cmds := strings.Join(srv.cmds, "\n")
	srv.mu.Unlock()
	if !strings.Contains(cmds, "git-receive-pack '/acme/bundles.git'") {
		t.Errorf("commands:\n%s", cmds)
	}

	// The host reads it with its own key.
	srv2 := newSSHServer(t, buildSigner.PublicKey(), w.root)
	src, err := gitsshsource.New(gitsshsource.Repo{Owner: "acme", Name: "bundles", Branch: "main", Path: "bundle.json"},
		func() (ssh.Signer, error) { return buildSigner, nil },
		gitsshsource.Options{Addrs: []string{srv2.addr}, HostKeys: []ssh.PublicKey{srv2.hostKey.PublicKey()}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := src.Fetch(ctx, source.Version{})
	if err != nil || string(got.Bundle) != "second" {
		t.Fatalf("the host read %q: %v", got.Bundle, err)
	}

	// A server with another host key is refused, and not passed over.
	bad, err := New(Config{Spec: "acme/bundles", Key: buildKey, URLs: urls[1:], KnownHosts: []byte(fmt.Sprintf("[%s]:%s %s", host, port, mustKeyLine(t))), Env: testEnv})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bad.Read(ctx, 1<<20); err == nil || !strings.Contains(err.Error(), "Host key verification failed") {
		t.Errorf("another host key: %v", err)
	}
	leftovers(t)
}

func mustKeyLine(t *testing.T) string {
	_, s := newKey(t)
	return string(ssh.MarshalAuthorizedKey(s.PublicKey()))
}
