// Package gitsshsource is the bundle source for a bundle in a private GitHub
// repository, read over SSH with the host's own fetch key, which the
// repository holds as a read-only deploy key. Each host has its own key, so
// one host can be cut off without touching the others; nothing expires.
//
// It speaks Git's protocol itself, with golang.org/x/crypto/ssh, so a host
// needs no git program:
//
//  1. It connects to github.com on port 22 as the user git, and to
//     ssh.github.com on port 443 when that fails. The server must present
//     one of GitHub's host keys, which are pinned here (GitHubHostKeys).
//  2. It runs git-upload-pack for the repository, asking for protocol
//     version 2 with the environment variable GIT_PROTOCOL, and speaks
//     version 0 to a server that answers in it.
//  3. It asks for the branch's commit. When that is the commit it read
//     last, the answer is "not modified" and nothing more is fetched.
//  4. Else it asks for that commit with a depth of 1, so that the pack
//     holds the commit, its trees and its blobs and nothing older; it
//     checks the pack, resolves its deltas, follows the commit to its tree
//     and the tree to the bundle file, and returns the file.
//
// Everything the server sends is bounded: the bytes read, the objects in
// the pack, their size once inflated, the length of a chain of deltas, and
// the time the fetch takes. Nothing it returns is trusted: the bytes go to
// verification, as from every source. The version is the commit's name.
package gitsshsource

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"bunkhouse.io/internal/agent/source"
	"golang.org/x/crypto/ssh"
)

// DefaultAddrs are the addresses a source tries, in order: GitHub's SSH
// port, and its SSH service on port 443 for networks that block port 22.
var DefaultAddrs = []string{"github.com:22", "ssh.github.com:443"}

// The defaults of Options.
const (
	DefaultTimeout     = 5 * time.Minute
	DefaultDialTimeout = 20 * time.Second

	// stderrWait is how long a failed fetch waits for the server's last
	// words on its standard error.
	stderrWait = 2 * time.Second

	// handshakeTimeout bounds the SSH handshake with one address, so that
	// a port that accepts and then says nothing falls back to the next.
	handshakeTimeout = 30 * time.Second
)

// maxRead is the most bytes read from the server: the bundle, which zlib
// may make a little larger, and room for the rest of a pack of one commit.
const maxRead = source.MaxBundle + 8<<20

// maxStderr is the most bytes read from the server's standard error. The
// first stderrKept of them are kept to explain a failure.
const (
	maxStderr  = 64 << 10
	stderrKept = 4 << 10
)

// ErrNoAccess is a fetch that the server refused for its key: the key is
// not a deploy key of the repository, or the repository is not there.
// GitHub does not tell the two apart.
var ErrNoAccess = errors.New("gitsshsource: this host's fetch key may not read the repository")

// Repo is where the bundle is: a file in a branch of a GitHub repository.
type Repo struct {
	Owner, Name string

	// Branch is "" for the repository's default branch.
	Branch string

	// Path is the file's path in the repository, such as "bundle.json".
	Path string
}

// DefaultPath is the file read when a spec names none.
const DefaultPath = "bundle.json"

var (
	ownerName   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	repoName    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	pathElement = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)
	branchName  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,255}$`)
)

// ParseRepo reads OWNER/REPO[/PATH][@BRANCH]. PATH defaults to
// bundle.json, and no BRANCH means the default branch.
func ParseRepo(spec string) (Repo, error) {
	where, branch, _ := strings.Cut(spec, "@")
	parts := strings.Split(where, "/")
	if len(parts) < 2 {
		return Repo{}, fmt.Errorf("gitsshsource: %q is not OWNER/REPO[/PATH][@BRANCH]", spec)
	}
	r := Repo{Owner: parts[0], Name: strings.TrimSuffix(parts[1], ".git"), Branch: branch, Path: strings.Join(parts[2:], "/")}
	if len(parts) == 2 {
		r.Path = DefaultPath
	}
	if strings.Contains(spec, "@") && branch == "" {
		return Repo{}, fmt.Errorf("gitsshsource: %q names an empty branch", spec)
	}
	return r, r.Check()
}

// Check checks each part of r. Each is a name GitHub or Git allows, and
// none can break out of the command that names the repository.
func (r Repo) Check() error {
	if !ownerName.MatchString(r.Owner) {
		return fmt.Errorf("gitsshsource: %q is not a GitHub owner", r.Owner)
	}
	if !repoName.MatchString(r.Name) || r.Name == "." || r.Name == ".." {
		return fmt.Errorf("gitsshsource: %q is not a GitHub repository name", r.Name)
	}
	for _, e := range strings.Split(r.Path, "/") {
		if !pathElement.MatchString(e) || e == "." || e == ".." {
			return fmt.Errorf("gitsshsource: %q is not a path in a repository", r.Path)
		}
	}
	if r.Branch != "" {
		b := r.Branch
		if !branchName.MatchString(b) || strings.Contains(b, "..") || strings.Contains(b, "//") ||
			strings.HasPrefix(b, "/") || strings.HasPrefix(b, "-") || strings.HasSuffix(b, "/") ||
			strings.HasSuffix(b, ".") || strings.HasSuffix(b, ".lock") || strings.Contains(b, "/.") || strings.HasPrefix(b, ".") {
			return fmt.Errorf("gitsshsource: %q is not a branch name", b)
		}
	}
	return nil
}

// String is the spec ParseRepo reads, with the default path left out.
func (r Repo) String() string {
	s := r.Owner + "/" + r.Name
	if r.Path != DefaultPath {
		s += "/" + r.Path
	}
	if r.Branch != "" {
		s += "@" + r.Branch
	}
	return s
}

// Options change how a Source connects. The zero value is GitHub.
type Options struct {
	// Addrs are the addresses tried in order. Nil means DefaultAddrs.
	Addrs []string

	// HostKeys are the keys a server may present. Nil means
	// GitHubHostKeys.
	HostKeys []ssh.PublicKey

	// Timeout bounds a fetch, and DialTimeout one attempt to connect.
	// Zero means the defaults.
	Timeout, DialTimeout time.Duration
}

// Source reads the bundle from a repository.
type Source struct {
	repo     Repo
	key      func() (ssh.Signer, error)
	addrs    []string
	hostKeys []ssh.PublicKey
	timeout  time.Duration
	dial     time.Duration

	// maxRead is the most bytes read from the server: maxRead, except in
	// tests.
	maxRead int64
}

// New returns a source for the file in repo, authenticated with the key
// that key returns. key is called at every fetch, so that a key replaced
// on disk is used without a restart.
func New(repo Repo, key func() (ssh.Signer, error), opts Options) (*Source, error) {
	if err := repo.Check(); err != nil {
		return nil, err
	}
	if key == nil {
		return nil, errors.New("gitsshsource: no key")
	}
	s := &Source{repo: repo, key: key, addrs: opts.Addrs, hostKeys: opts.HostKeys, timeout: opts.Timeout, dial: opts.DialTimeout, maxRead: maxRead}
	if s.addrs == nil {
		s.addrs = DefaultAddrs
	}
	if s.hostKeys == nil {
		s.hostKeys = GitHubHostKeys()
	}
	if len(s.addrs) == 0 || len(s.hostKeys) == 0 {
		return nil, errors.New("gitsshsource: no address or no host key")
	}
	if s.timeout <= 0 {
		s.timeout = DefaultTimeout
	}
	if s.dial <= 0 {
		s.dial = DefaultDialTimeout
	}
	return s, nil
}

// Fetch reads the bundle, or answers "not modified" when the branch is
// still at since.Commit.
func (s *Source) Fetch(ctx context.Context, since source.Version) (source.Result, error) {
	signer, err := s.key()
	if err != nil {
		return source.Result{}, fmt.Errorf("gitsshsource: the fetch key: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var errs []error
	for _, addr := range s.addrs {
		conn, err := s.connect(ctx, addr, signer)
		if err != nil {
			if strings.Contains(err.Error(), "unable to authenticate") {
				// Every address is GitHub, and would refuse the key alike.
				return source.Result{}, fmt.Errorf("%w (%s, key %s): %v", ErrNoAccess, s.repo, ssh.FingerprintSHA256(signer.PublicKey()), err)
			}
			errs = append(errs, fmt.Errorf("%s: %w", addr, err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		defer conn.Close()
		r, err := s.fetchOver(conn.client, since)
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("%w (%v)", err, context.Cause(ctx))
		}
		return r, err
	}
	return source.Result{}, fmt.Errorf("gitsshsource: cannot reach %s: %w", s.repo, errors.Join(errs...))
}

// conn is an SSH connection that is closed when the fetch's context ends.
type conn struct {
	client *ssh.Client
	stop   func() bool
}

func (c *conn) Close() error {
	c.stop()
	return c.client.Close()
}

// connect opens an SSH connection to addr and authenticates.
func (s *Source) connect(ctx context.Context, addr string, signer ssh.Signer) (*conn, error) {
	d := net.Dialer{Timeout: s.dial}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	nc.SetDeadline(time.Now().Add(handshakeTimeout))
	cfg := &ssh.ClientConfig{
		User:              "git",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   pinned(s.hostKeys),
		HostKeyAlgorithms: hostKeyAlgorithms(s.hostKeys),
	}
	c, chans, reqs, err := ssh.NewClientConn(nc, addr, cfg)
	if err != nil {
		stop()
		nc.Close()
		return nil, err
	}
	nc.SetDeadline(time.Time{})
	return &conn{client: ssh.NewClient(c, chans, reqs), stop: stop}, nil
}

// fetchOver runs git-upload-pack on the connection and reads the bundle.
func (s *Source) fetchOver(client *ssh.Client, since source.Version) (source.Result, error) {
	sess, err := client.NewSession()
	if err != nil {
		return source.Result{}, fmt.Errorf("gitsshsource: %w", err)
	}
	defer sess.Close()
	// GitHub honours GIT_PROTOCOL; a server that refuses it answers in
	// version 0, which conversation speaks too.
	_ = sess.Setenv("GIT_PROTOCOL", "version=2")
	stdin, err := sess.StdinPipe()
	if err != nil {
		return source.Result{}, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return source.Result{}, err
	}
	stderr := &firstBytes{keep: stderrKept, max: maxStderr}
	sess.Stderr = stderr
	// The repository's parts match patterns with no quote in them.
	if err := sess.Start("git-upload-pack '" + s.repo.Owner + "/" + s.repo.Name + ".git'"); err != nil {
		return source.Result{}, fmt.Errorf("gitsshsource: git-upload-pack: %w", err)
	}
	out := &limitedReader{r: stdout, n: s.maxRead}
	a, err := s.converse(out, stdin, since.Commit)
	stdin.Close()
	if err != nil {
		// What the server wrote on its standard error explains a
		// failure. It has all come once the command has exited, which
		// is soon after a failure, or never from a server that hangs.
		// The rest of its standard output is read to let it exit, within
		// the same bound as the conversation.
		go io.Copy(io.Discard, out)
		exited := make(chan struct{})
		go func() {
			sess.Wait()
			close(exited)
		}()
		select {
		case <-exited:
		case <-time.After(stderrWait):
		}
		return source.Result{}, s.explain(err, stderr.String())
	}
	if a.notModified {
		return source.Result{NotModified: true, Version: since}, nil
	}
	return source.Result{Bundle: a.bundle, Version: source.Version{Commit: a.commit}}, nil
}

// answer is what a conversation came to.
type answer struct {
	notModified bool
	commit      string
	bundle      []byte
}

// converse speaks to git-upload-pack: it reads the branch's commit, and
// unless that is since, fetches it and reads the bundle from it. The
// context's end closes the connection, which ends a read or write that
// waits.
func (s *Source) converse(r io.Reader, w io.Writer, since string) (answer, error) {
	c, err := start(r, w)
	if err != nil {
		return answer{}, err
	}
	ref := "HEAD"
	if s.repo.Branch != "" {
		ref = "refs/heads/" + s.repo.Branch
	}
	id, err := c.ref(ref)
	if err != nil {
		return answer{}, err
	}
	if id.String() == since {
		return answer{notModified: true, commit: since}, c.end()
	}
	raw, err := c.fetch(id)
	if err != nil {
		return answer{}, err
	}
	p, err := parsePack(raw, packLimits)
	if err != nil {
		return answer{}, err
	}
	b, err := p.file(id, strings.Split(s.repo.Path, "/"))
	if err != nil {
		return answer{}, err
	}
	if len(b) > source.MaxBundle {
		return answer{}, fmt.Errorf("gitsshsource: the bundle is larger than %d bytes", source.MaxBundle)
	}
	return answer{commit: id.String(), bundle: b}, nil
}

// explain adds what the server wrote on its standard error to a failure,
// and says ErrNoAccess when GitHub refused the repository.
func (s *Source) explain(err error, stderr string) error {
	msg := printable([]byte(stderr))
	low := strings.ToLower(msg)
	if strings.Contains(low, "repository not found") || strings.Contains(low, "permission denied") ||
		strings.Contains(low, "access denied") || strings.Contains(low, "not authorized") {
		return fmt.Errorf("%w (%s): %s", ErrNoAccess, s.repo, msg)
	}
	if msg != "" {
		return fmt.Errorf("%w; the server says: %s", err, msg)
	}
	return err
}

// firstBytes keeps the first keep bytes written to it, and fails once more
// than max have been written. The session then stops reading the server's
// standard error, and SSH's flow control stops the server sending.
type firstBytes struct {
	mu      sync.Mutex
	keep    int
	max     int
	written int
	b       bytes.Buffer
}

func (t *firstBytes) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if room := t.keep - t.b.Len(); room > 0 {
		t.b.Write(p[:min(len(p), room)])
	}
	if t.written += len(p); t.written > t.max {
		return 0, errTooLarge
	}
	return len(p), nil
}

func (t *firstBytes) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.b.String()
}
