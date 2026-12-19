package gitsshsource

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/source"
	"golang.org/x/crypto/ssh"
)

// server is an SSH server in the test's process that runs a handler for
// each exec request, as GitHub runs git-upload-pack.
type server struct {
	addr    string
	hostKey ssh.Signer
	allowed ssh.PublicKey
	handle  func(env map[string]string, cmd string, ch ssh.Channel) uint32

	conns atomic.Int32
	mu    sync.Mutex
	cmds  []string
	envs  []map[string]string
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newServer(t *testing.T, allowed ssh.PublicKey, handle func(map[string]string, string, ssh.Channel) uint32) *server {
	t.Helper()
	s := &server{hostKey: newSigner(t), allowed: allowed, handle: handle}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "git" && bytes.Equal(k.Marshal(), s.allowed.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("not this key")
		},
	}
	cfg.AddHostKey(s.hostKey)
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
			s.conns.Add(1)
			go s.serve(nc, cfg)
		}
	}()
	return s
}

func (s *server) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	defer nc.Close()
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			nch.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, chReqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			env := map[string]string{}
			for req := range chReqs {
				switch req.Type {
				case "env":
					var p struct{ Name, Value string }
					ssh.Unmarshal(req.Payload, &p)
					env[p.Name] = p.Value
					req.Reply(true, nil)
				case "exec":
					var p struct{ Command string }
					ssh.Unmarshal(req.Payload, &p)
					req.Reply(true, nil)
					s.mu.Lock()
					s.cmds = append(s.cmds, p.Command)
					s.envs = append(s.envs, env)
					s.mu.Unlock()
					go func() {
						status := s.handle(env, p.Command, ch)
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

func (s *server) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...)
}

// fakeUploadPack is enough of git-upload-pack in protocol version 2 for
// these tests: it lists refs, and answers every fetch with pack, which
// holds the whole history of testdata's repository. It records the
// commands it is given.
type fakeUploadPack struct {
	refs map[string]string
	pack []byte

	mu       sync.Mutex
	commands []string
}

func (f *fakeUploadPack) handle(env map[string]string, cmd string, ch ssh.Channel) uint32 {
	if cmd != "git-upload-pack 'acme/bundles.git'" {
		io.WriteString(ch.Stderr(), "ERROR: Repository not found.\n")
		return 1
	}
	if env["GIT_PROTOCOL"] != "version=2" {
		io.WriteString(ch.Stderr(), "this fake speaks only version 2\n")
		return 1
	}
	io.WriteString(ch, pktLine("version 2\n")+pktLine("agent=fake\n")+pktLine("ls-refs=unborn\n")+
		pktLine("fetch=shallow\n")+pktLine("object-format=sha1\n")+flushPkt)
	r := newPktReader(ch)
	for {
		var args []string
		for {
			kind, data, err := r.next()
			if err != nil {
				return 0
			}
			if kind == pktFlush {
				break
			}
			args = append(args, strings.TrimSuffix(string(data), "\n"))
		}
		if len(args) == 0 {
			continue
		}
		f.mu.Lock()
		f.commands = append(f.commands, args[0])
		f.mu.Unlock()
		switch args[0] {
		case "command=ls-refs":
			var out string
			for _, a := range args {
				if p, ok := strings.CutPrefix(a, "ref-prefix "); ok {
					for name, id := range f.refs {
						if strings.HasPrefix(name, p) {
							out += pktLine(id + " " + name + "\n")
						}
					}
				}
			}
			io.WriteString(ch, out+flushPkt)
		case "command=fetch":
			io.WriteString(ch, pktLine("shallow-info\n")+pktLine("shallow "+f.refs["refs/heads/main"]+"\n")+delimPkt+pktLine("packfile\n"))
			for b := f.pack; len(b) > 0; {
				n := min(len(b), 65000)
				io.WriteString(ch, band(2, "progress\n")+band(1, string(b[:n])))
				b = b[n:]
			}
			io.WriteString(ch, flushPkt)
		}
	}
}

func (f *fakeUploadPack) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

// world is a source and a server that accepts its key.
type world struct {
	key  ssh.Signer
	srv  *server
	fake *fakeUploadPack
	src  *Source
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{key: newSigner(t)}
	w.fake = &fakeUploadPack{
		refs: map[string]string{"refs/heads/main": commitOf(t, "3").String(), "refs/heads/old": commitOf(t, "1").String(), "HEAD": commitOf(t, "2").String()},
		pack: testdata(t, "history-ofs.pack"),
	}
	w.srv = newServer(t, w.key.PublicKey(), w.fake.handle)
	w.src = w.source(t, Repo{Owner: "acme", Name: "bundles", Branch: "main", Path: "bundle.json"}, Options{})
	return w
}

// source returns a source for repo that trusts the world's server.
func (w *world) source(t *testing.T, repo Repo, opts Options) *Source {
	t.Helper()
	if opts.Addrs == nil {
		opts.Addrs = []string{w.srv.addr}
	}
	if opts.HostKeys == nil {
		opts.HostKeys = []ssh.PublicKey{w.srv.hostKey.PublicKey()}
	}
	s, err := New(repo, func() (ssh.Signer, error) { return w.key, nil }, opts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFetch(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r, err := w.src.Fetch(ctx, source.Version{})
	if err != nil {
		t.Fatal(err)
	}
	if r.NotModified || r.Version.Commit != commitOf(t, "3").String() || !bytes.Equal(r.Bundle, testdata(t, "bundle3.json")) {
		t.Errorf("got %v %+v, %d bytes", r.NotModified, r.Version, len(r.Bundle))
	}
	if cmds := w.srv.commands(); len(cmds) != 1 || cmds[0] != "git-upload-pack 'acme/bundles.git'" {
		t.Errorf("commands %q", cmds)
	}
	if got := strings.Join(w.fake.seen(), " "); got != "command=ls-refs command=fetch" {
		t.Errorf("upload-pack commands %s", got)
	}

	// The same commit: not modified, and no fetch.
	r2, err := w.src.Fetch(ctx, r.Version)
	if err != nil || !r2.NotModified || r2.Bundle != nil || r2.Version != r.Version {
		t.Errorf("again: %+v %v", r2, err)
	}
	if got := strings.Join(w.fake.seen(), " "); got != "command=ls-refs command=fetch command=ls-refs" {
		t.Errorf("upload-pack commands %s", got)
	}

	// Another commit: fetched.
	r3, err := w.src.Fetch(ctx, source.Version{Commit: commitOf(t, "1").String()})
	if err != nil || r3.NotModified || !bytes.Equal(r3.Bundle, testdata(t, "bundle3.json")) {
		t.Errorf("from commit 1: %v %v", r3.NotModified, err)
	}

	// The default branch is HEAD; another branch is its own commit.
	for branch, n := range map[string]string{"": "2", "old": "1"} {
		s := w.source(t, Repo{Owner: "acme", Name: "bundles", Branch: branch, Path: "bundle.json"}, Options{})
		r, err := s.Fetch(ctx, source.Version{})
		if err != nil || !bytes.Equal(r.Bundle, testdata(t, "bundle"+n+".json")) {
			t.Errorf("branch %q: %v", branch, err)
		}
	}
	s := w.source(t, Repo{Owner: "acme", Name: "bundles", Branch: "gone", Path: "bundle.json"}, Options{})
	if _, err := s.Fetch(ctx, source.Version{}); !errors.Is(err, errNoRef) {
		t.Errorf("a missing branch: %v", err)
	}
}

func TestHostKeyRefused(t *testing.T) {
	w := newWorld(t)
	s := w.source(t, w.src.repo, Options{HostKeys: GitHubHostKeys()})
	_, err := s.Fetch(context.Background(), source.Version{})
	if !errors.Is(err, errHostKey) {
		t.Fatalf("got %v", err)
	}
	if cmds := w.srv.commands(); len(cmds) != 0 {
		t.Errorf("ran %q on a server with the wrong key", cmds)
	}
}

// deadAddr is an address where nothing listens.
func deadAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestFallback(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	// Port 22 refuses: the source tries the next address.
	s := w.source(t, w.src.repo, Options{Addrs: []string{deadAddr(t), w.srv.addr}})
	if r, err := s.Fetch(ctx, source.Version{}); err != nil || len(r.Bundle) == 0 {
		t.Errorf("after a refused port: %v", err)
	}

	// The first address presents a key that is not pinned: refused,
	// and the next one, which has a pinned key, is used.
	impostor := newServer(t, w.key.PublicKey(), w.fake.handle)
	s = w.source(t, w.src.repo, Options{Addrs: []string{impostor.addr, w.srv.addr}})
	if r, err := s.Fetch(ctx, source.Version{}); err != nil || len(r.Bundle) == 0 {
		t.Errorf("after a wrong host key: %v", err)
	}
	if len(impostor.commands()) != 0 {
		t.Error("ran a command on the impostor")
	}

	// A port that accepts and says nothing falls back too, when the
	// handshake's time is up; here the fetch's timeout ends it first.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	s = w.source(t, w.src.repo, Options{Addrs: []string{silent.Addr().String()}, Timeout: 300 * time.Millisecond})
	start := time.Now()
	if _, err := s.Fetch(ctx, source.Version{}); err == nil {
		t.Error("fetched from a silent port")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}

	// Nothing answers: an error that names both addresses.
	a, b := deadAddr(t), deadAddr(t)
	s = w.source(t, w.src.repo, Options{Addrs: []string{a, b}})
	if _, err := s.Fetch(ctx, source.Version{}); err == nil || !strings.Contains(err.Error(), a) || !strings.Contains(err.Error(), b) {
		t.Errorf("nothing answers: %v", err)
	}
}

func TestNoAccess(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	// GitHub refuses a key that is no deploy key of any repository at the
	// handshake. The other address would refuse it alike, so it is not
	// tried.
	other := newSigner(t)
	s, err := New(w.src.repo, func() (ssh.Signer, error) { return other, nil },
		Options{Addrs: []string{w.srv.addr, w.srv.addr}, HostKeys: []ssh.PublicKey{w.srv.hostKey.PublicKey()}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Fetch(ctx, source.Version{}); !errors.Is(err, ErrNoAccess) || !strings.Contains(err.Error(), ssh.FingerprintSHA256(other.PublicKey())) {
		t.Errorf("an unknown key: %v", err)
	}
	if n := w.srv.conns.Load(); n != 1 {
		t.Errorf("%d connections", n)
	}

	// A deploy key of another repository: GitHub says the repository is
	// not found.
	s = w.source(t, Repo{Owner: "acme", Name: "other", Path: "bundle.json"}, Options{})
	if _, err := s.Fetch(ctx, source.Version{}); !errors.Is(err, ErrNoAccess) || !strings.Contains(err.Error(), "Repository not found") {
		t.Errorf("another repository: %v", err)
	}

	// The key cannot be read.
	s, err = New(w.src.repo, func() (ssh.Signer, error) { return nil, errors.New("no key file") }, Options{Addrs: []string{w.srv.addr}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Fetch(ctx, source.Version{}); err == nil || !strings.Contains(err.Error(), "no key file") {
		t.Errorf("no key: %v", err)
	}
}

func TestTooLarge(t *testing.T) {
	w := newWorld(t)
	// A server that sends more than the bound is cut off at the bound.
	w.fake.pack = bytes.Repeat([]byte("x"), 3<<20)
	w.src.maxRead = 1 << 20
	if _, err := w.src.Fetch(context.Background(), source.Version{}); !errors.Is(err, errTooLarge) {
		t.Errorf("got %v", err)
	}
	// The production bound is the bundle's and a margin.
	if s := w.source(t, w.src.repo, Options{}); s.maxRead != source.MaxBundle+8<<20 {
		t.Errorf("bound %d", s.maxRead)
	}

	// A pack whose bundle says it is larger than a bundle may be is
	// refused from its header, before its data.
	big := makePack(t, []packObject{{typ: objBlob, data: []byte("{}"), size: source.MaxBundle + 1}})
	w.fake.pack = big
	w.src.maxRead = maxRead
	if _, err := w.src.Fetch(context.Background(), source.Version{}); err == nil || !strings.Contains(err.Error(), "an object of 67108865 bytes") {
		t.Errorf("got %v", err)
	}
}

func TestTimeout(t *testing.T) {
	w := newWorld(t)
	w.srv = newServer(t, w.key.PublicKey(), func(_ map[string]string, _ string, ch ssh.Channel) uint32 {
		io.Copy(io.Discard, ch)
		return 0
	})
	s := w.source(t, w.src.repo, Options{Timeout: 300 * time.Millisecond})
	start := time.Now()
	_, err := s.Fetch(context.Background(), source.Version{})
	if err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
		t.Errorf("got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

// TestRealGit puts real git-upload-pack behind the test's SSH server, in
// protocol version 2 and, by not passing GIT_PROTOCOL on, version 0. It
// needs git, and is skipped without it.
func TestRealGit(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	repo := filepath.Join(dir, "bundles")
	env := append(os.Environ(), "HOME="+dir, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitPath, args...)
		cmd.Dir, cmd.Env = repo, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	current := ""
	publish := func(name string) {
		t.Helper()
		current = name
		if err := os.WriteFile(filepath.Join(repo, "bundle.json"), testdata(t, name), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "bundle.json")
		git("commit", "-q", "-m", name)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	git("init", "-q", "-b", "main")
	publish("bundle1.json")
	publish("bundle2.json")

	for _, v := range []string{"version=2", ""} {
		t.Run("protocol "+cmpOr(v, "0"), func(t *testing.T) {
			key := newSigner(t)
			srv := newServer(t, key.PublicKey(), func(env map[string]string, cmd string, ch ssh.Channel) uint32 {
				if cmd != "git-upload-pack 'acme/bundles.git'" {
					return 1
				}
				c := exec.Command(gitPath, "upload-pack", repo)
				c.Env = env0(env, v)
				c.Stdin, c.Stdout, c.Stderr = ch, ch, ch.Stderr()
				if err := c.Run(); err != nil {
					return 1
				}
				return 0
			})
			s, err := New(Repo{Owner: "acme", Name: "bundles", Branch: "main", Path: "bundle.json"},
				func() (ssh.Signer, error) { return key, nil },
				Options{Addrs: []string{srv.addr}, HostKeys: []ssh.PublicKey{srv.hostKey.PublicKey()}})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			r, err := s.Fetch(ctx, source.Version{})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(r.Bundle, testdata(t, current)) {
				t.Errorf("not %s", current)
			}
			if r2, err := s.Fetch(ctx, r.Version); err != nil || !r2.NotModified {
				t.Errorf("again: %v %v", r2.NotModified, err)
			}
			publish(map[string]string{"version=2": "bundle3.json", "": "copy.json"}[v])
			r3, err := s.Fetch(ctx, r.Version)
			if err != nil || r3.NotModified || r3.Version == r.Version {
				t.Fatalf("after a publish: %v %v", r3.NotModified, err)
			}
			want := map[string]string{"version=2": "bundle3.json", "": "copy.json"}[v]
			if !bytes.Equal(r3.Bundle, testdata(t, want)) {
				t.Errorf("not %s", want)
			}
		})
	}
}

// env0 is the environment of git-upload-pack: the test's, with
// GIT_PROTOCOL as the client asked for it when v is set.
func env0(asked map[string]string, v string) []string {
	env := os.Environ()
	if v != "" && asked["GIT_PROTOCOL"] != "" {
		env = append(env, "GIT_PROTOCOL="+asked["GIT_PROTOCOL"])
	}
	return env
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func TestNew(t *testing.T) {
	key := func() (ssh.Signer, error) { return nil, nil }
	if _, err := New(Repo{Owner: "acme", Name: "b'"}, key, Options{}); err == nil {
		t.Error("a bad repository")
	}
	if _, err := New(Repo{Owner: "acme", Name: "b", Path: "bundle.json"}, nil, Options{}); err == nil {
		t.Error("no key")
	}
	if _, err := New(Repo{Owner: "acme", Name: "b", Path: "bundle.json"}, key, Options{Addrs: []string{}}); err == nil {
		t.Error("no address")
	}
	s, err := New(Repo{Owner: "acme", Name: "b", Path: "bundle.json"}, key, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.addrs, " ") != "github.com:22 ssh.github.com:443" || len(s.hostKeys) != 3 || s.timeout != DefaultTimeout || s.dial != DefaultDialTimeout {
		t.Errorf("defaults %+v", s)
	}
}
