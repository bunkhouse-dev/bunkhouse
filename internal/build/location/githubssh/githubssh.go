// Package githubssh publishes bundle.json by pushing it to a branch of a
// GitHub repository over SSH, with the build job's own deploy key, which the
// repository holds with write access. Hosts read the same branch with their
// read-only deploy keys (internal/agent/source/gitsshsource).
//
// It runs the git program, which the build job's runner has, and git runs
// ssh. What C2, "Publishing", asks of a publishing location maps onto Git
// like this:
//
//   - The version token is the commit the branch points to.
//   - Read lists the branch, fetches that one commit with a depth of 1 and
//     reads the file from it.
//   - Replace makes one commit that holds only the file and has no parent,
//     so that the repository keeps one small commit and no history, and
//     pushes it with --force-with-lease=<branch>:<token>. The server moves
//     the branch only if it still points to token, so of two builds that
//     read the same commit one push succeeds and the other is refused.
//   - Create pushes with an empty lease, which the server takes only while
//     the branch does not exist; or, when the branch exists and its commit
//     holds no file, with that commit as the lease.
//
// SSH accepts only GitHub's host keys (internal/githubkeys), from a
// known_hosts file written for the purpose, and offers only the deploy key.
// It connects to github.com on port 22, and to ssh.github.com on port 443
// when port 22 cannot be reached.
//
// The key comes from the caller, which takes it from the environment
// (BUNKHOUSE_PUBLISH_KEY). ssh reads a key only from a file or an agent, so
// for each operation the key is written to a file readable by the build's
// user only, in a directory of its own, and removed when the operation
// ends. No message or error of this package includes it.
//
// It is CLI-only (internal/fence: internal/build).
package githubssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/githubkeys"
	"bunkhouse.io/internal/localfile"
)

// DefaultPath is the file written when a spec names none.
const DefaultPath = "bundle.json"

// DefaultBranch is the branch written when a spec names none.
const DefaultBranch = "main"

// DefaultURLs are GitHub's SSH addresses, in the order tried, with %s for
// OWNER/REPO.
var DefaultURLs = []string{"ssh://git@github.com/%s.git", "ssh://git@ssh.github.com:443/%s.git"}

// Config says where to publish and with what key.
type Config struct {
	// Spec is OWNER/REPO[/PATH][@BRANCH]. PATH defaults to bundle.json and
	// BRANCH to main.
	Spec string

	// Key is the deploy key's private half: an OpenSSH private key, as
	// ssh-keygen writes it.
	Key []byte

	// URLs, when set, are the Git URLs tried in order in place of
	// DefaultURLs, each with %s for OWNER/REPO. For tests.
	URLs []string

	// KnownHosts, when set, is the known_hosts file in place of GitHub's
	// pinned keys. For tests.
	KnownHosts []byte

	// Git is the git program. Empty means "git" on the PATH.
	Git string

	// Env is added to the environment of every git command. For tests.
	Env []string
}

// Repo is one file on a branch of a repository.
type Repo struct {
	owner, name, path, branch string
	key                       []byte // OpenSSH PEM
	urls                      []string
	knownHosts                []byte
	git                       string
	env                       []string
}

var _ location.Location = (*Repo)(nil)

var (
	ownerRule  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	repoRule   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	elemRule   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)
	branchRule = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,255}$`)
	hashRule   = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

// New returns the location c names. It checks the key, and writes nothing.
func New(c Config) (*Repo, error) {
	where, branch, hasBranch := strings.Cut(c.Spec, "@")
	parts := strings.Split(where, "/")
	if len(parts) < 2 {
		return nil, fmt.Errorf("github-ssh: %q is not OWNER/REPO[/PATH][@BRANCH]", c.Spec)
	}
	r := &Repo{owner: parts[0], name: strings.TrimSuffix(parts[1], ".git"), path: strings.Join(parts[2:], "/"), branch: branch,
		urls: c.URLs, knownHosts: c.KnownHosts, git: c.Git, env: c.Env}
	if len(parts) == 2 {
		r.path = DefaultPath
	}
	if !hasBranch {
		r.branch = DefaultBranch
	}
	if !ownerRule.MatchString(r.owner) {
		return nil, fmt.Errorf("github-ssh: %q is not a GitHub owner", r.owner)
	}
	if !repoRule.MatchString(r.name) || r.name == "." || r.name == ".." {
		return nil, fmt.Errorf("github-ssh: %q is not a repository name", r.name)
	}
	for _, e := range strings.Split(r.path, "/") {
		if !elemRule.MatchString(e) || e == "." || e == ".." {
			return nil, fmt.Errorf("github-ssh: %q is not a path in a repository", r.path)
		}
	}
	b := r.branch
	if !branchRule.MatchString(b) || strings.Contains(b, "..") || strings.Contains(b, "//") || strings.HasPrefix(b, "/") ||
		strings.HasPrefix(b, "-") || strings.HasPrefix(b, ".") || strings.HasSuffix(b, "/") || strings.HasSuffix(b, ".") ||
		strings.HasSuffix(b, ".lock") || strings.Contains(b, "/.") {
		return nil, fmt.Errorf("github-ssh: %q is not a branch name", b)
	}
	key, err := openSSHKey(c.Key)
	if err != nil {
		return nil, err
	}
	r.key = key
	if r.urls == nil {
		r.urls = DefaultURLs
	}
	if r.knownHosts == nil {
		r.knownHosts = githubkeys.KnownHosts()
	}
	if r.git == "" {
		r.git = "git"
	}
	return r, nil
}

// openSSHKey checks the key, an OpenSSH private key, and returns it with
// the line break at its end that ssh needs and a secret store may drop.
func openSSHKey(data []byte) ([]byte, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, errors.New("github-ssh: no deploy key")
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		return nil, errors.New("github-ssh: the deploy key is not an OpenSSH private key")
	}
	if _, err := ssh.ParsePrivateKey(data); err != nil {
		// The parser's error names no part of the key.
		return nil, fmt.Errorf("github-ssh: the deploy key: %v", err)
	}
	// A copy: the caller's bytes are not written to.
	return append(bytes.Clone(data), '\n'), nil
}

// String names the file. It holds no secret.
func (r *Repo) String() string {
	s := "github-ssh:" + r.owner + "/" + r.name
	if r.path != DefaultPath {
		s += "/" + r.path
	}
	return s + "@" + r.branch
}

// ref is the branch's full name.
func (r *Repo) ref() string { return "refs/heads/" + r.branch }

// session is one operation: a private directory with the key, the known
// hosts and a bare repository to work in.
type session struct {
	r       *Repo
	dir     string
	gitDir  string
	sshCmd  string
	urlUsed int // the index of the URL that last answered

	// index, when set, is the index file git uses: while a commit is made.
	index string
}

// open makes a session; close removes everything it wrote.
func (r *Repo) open(ctx context.Context) (*session, error) {
	dir, err := os.MkdirTemp("", "bunkhouse-publish-")
	if err != nil {
		return nil, err
	}
	s := &session{r: r, dir: dir, gitDir: filepath.Join(dir, "repo.git")}
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	if err := localfile.PrivateDir(dir); err != nil {
		return nil, err
	}
	keyFile, hostsFile := filepath.Join(dir, "deploy-key"), filepath.Join(dir, "known_hosts")
	for _, f := range []struct {
		name string
		data []byte
	}{{keyFile, r.key}, {hostsFile, r.knownHosts}} {
		if err := writePrivate(f.name, f.data); err != nil {
			return nil, err
		}
	}
	s.sshCmd = SSHCommand(keyFile, hostsFile)
	if _, err := s.run(ctx, nil, "init", "--quiet", "--bare", s.gitDir); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

func (s *session) close() { os.RemoveAll(s.dir) }

// writePrivate writes a new file that its owner alone may read: ssh
// refuses a key that others can.
func writePrivate(name string, data []byte) error {
	f, err := localfile.CreatePrivate(name)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// SSHCommand is the ssh that git runs: no configuration file and no agent,
// only the deploy key, and only the host keys in hostsFile. Git runs it
// with a shell, its own on Windows, where /dev/null is understood by Git's
// ssh and by Windows' OpenSSH alike.
func SSHCommand(keyFile, hostsFile string) string {
	return strings.Join([]string{
		"ssh", "-F", "/dev/null",
		"-i", shellQuote(keyFile),
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + shellQuote(hostsFile),
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "UpdateHostKeys=no",
		"-o", "ConnectTimeout=20",
	}, " ")
}

// shellQuote quotes s for the shell that git runs GIT_SSH_COMMAND with.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// run runs git with the session's environment, in its bare repository
// once that exists, and returns its standard output. The error holds what
// git wrote on its standard error, which names no key.
func (s *session) run(ctx context.Context, stdin []byte, args ...string) (string, error) {
	full := args
	if _, err := os.Stat(s.gitDir); err == nil {
		full = append([]string{"--git-dir", s.gitDir}, args...)
	}
	cmd := exec.CommandContext(ctx, s.r.git, full...)
	cmd.Env = append(os.Environ(),
		"GIT_SSH_COMMAND="+s.sshCmd,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		// Git for Windows reads /dev/null as NUL.
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=bunkhouse build", "GIT_AUTHOR_EMAIL=bunkhouse-build@users.noreply.github.com",
		"GIT_COMMITTER_NAME=bunkhouse build", "GIT_COMMITTER_EMAIL=bunkhouse-build@users.noreply.github.com",
		"LC_ALL=C",
	)
	cmd.Env = append(cmd.Env, s.r.env...)
	if s.index != "" {
		cmd.Env = append(cmd.Env, "GIT_INDEX_FILE="+s.index)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2000 {
			msg = msg[:2000] + "..."
		}
		return stdout.String(), &gitError{args: args[0], err: err, stderr: msg}
	}
	return stdout.String(), nil
}

// gitError is a git command that failed.
type gitError struct {
	args   string
	err    error
	stderr string
}

func (e *gitError) Error() string {
	if e.stderr == "" {
		return fmt.Sprintf("git %s: %v", e.args, e.err)
	}
	return fmt.Sprintf("git %s: %v: %s", e.args, e.err, e.stderr)
}

// unreachable reports whether git failed because ssh could not reach the
// server at all, so that the next address is worth trying.
func unreachable(err error) bool {
	var g *gitError
	if !errors.As(err, &g) {
		return false
	}
	return strings.Contains(g.stderr, "ssh: connect to host") || strings.Contains(g.stderr, "Could not resolve hostname") ||
		strings.Contains(g.stderr, "Connection timed out during banner exchange")
}

// remote runs a git command that talks to the repository, with each URL in
// turn while the server cannot be reached. args holds "%u" where the URL
// goes.
func (s *session) remote(ctx context.Context, args ...string) (string, error) {
	var errs []error
	for i := s.urlUsed; i < len(s.r.urls); i++ {
		u := fmt.Sprintf(s.r.urls[i], s.r.owner+"/"+s.r.name)
		full := make([]string, len(args))
		for j, a := range args {
			full[j] = strings.ReplaceAll(a, "%u", u)
		}
		out, err := s.run(ctx, nil, full...)
		if err == nil || !unreachable(err) {
			s.urlUsed = i
			return out, err
		}
		errs = append(errs, err)
	}
	return "", fmt.Errorf("github-ssh: cannot reach %s: %w", s.r, errors.Join(errs...))
}

// head returns the commit the branch points to on the server, or "" when
// there is no such branch.
func (s *session) head(ctx context.Context) (string, error) {
	out, err := s.remote(ctx, "ls-remote", "--refs", "%u", s.r.ref())
	if err != nil {
		return "", fmt.Errorf("github-ssh: list %s: %w", s.r, err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		hash, name, ok := strings.Cut(line, "\t")
		if ok && name == s.r.ref() {
			if !hashRule.MatchString(hash) {
				return "", fmt.Errorf("github-ssh: list %s: %q is not a commit", s.r, hash)
			}
			return hash, nil
		}
	}
	return "", nil
}

// fetch fetches the branch's commit, with a depth of 1, and returns it.
func (s *session) fetch(ctx context.Context) (string, error) {
	const local = "refs/bunkhouse/published"
	if _, err := s.remote(ctx, "fetch", "--quiet", "--depth=1", "--no-tags", "--no-write-fetch-head", "%u", "+"+s.r.ref()+":"+local); err != nil {
		return "", fmt.Errorf("github-ssh: fetch %s: %w", s.r, err)
	}
	out, err := s.run(ctx, nil, "rev-parse", "--verify", local+"^{commit}")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// file reads the file at commit, or reports that the commit has none.
func (s *session) file(ctx context.Context, commit string, max int64) (data []byte, found bool, err error) {
	obj := commit + ":" + s.r.path
	kind, err := s.run(ctx, nil, "cat-file", "-t", obj)
	if err != nil {
		return nil, false, nil
	}
	if strings.TrimSpace(kind) != "blob" {
		return nil, false, fmt.Errorf("github-ssh: read %s: %s is a %s, not a file", s.r, s.r.path, strings.TrimSpace(kind))
	}
	size, err := s.run(ctx, nil, "cat-file", "-s", obj)
	if err != nil {
		return nil, false, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(size), 10, 64)
	if err != nil {
		return nil, false, fmt.Errorf("github-ssh: read %s: the size %q", s.r, size)
	}
	if n > max {
		return nil, true, fmt.Errorf("%w: %s holds %d bytes", location.ErrTooLarge, s.r, n)
	}
	out, err := s.run(ctx, nil, "cat-file", "blob", obj)
	if err != nil {
		return nil, true, err
	}
	if int64(len(out)) != n {
		return nil, true, fmt.Errorf("github-ssh: read %s: %d bytes, and git said %d", s.r, len(out), n)
	}
	return []byte(out), true, nil
}

// Read returns the file and the commit it was read from.
func (r *Repo) Read(ctx context.Context, max int64) ([]byte, location.Token, error) {
	s, err := r.open(ctx)
	if err != nil {
		return nil, "", err
	}
	defer s.close()
	head, err := s.head(ctx)
	if err != nil {
		return nil, "", err
	}
	if head == "" {
		return nil, "", fmt.Errorf("%w: %s has no branch %s", location.ErrNotFound, r, r.branch)
	}
	commit, err := s.fetch(ctx)
	if err != nil {
		return nil, "", err
	}
	data, found, err := s.file(ctx, commit, max)
	if err != nil {
		return nil, "", err
	}
	if !found {
		return nil, "", fmt.Errorf("%w: the commit %s of %s holds no %s", location.ErrNotFound, commit, r, r.path)
	}
	return data, location.Token(commit), nil
}

// commit makes a commit with no parent that holds only data at the path.
func (s *session) commit(ctx context.Context, data []byte) (string, error) {
	blob, err := s.run(ctx, data, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", err
	}
	s.index = filepath.Join(s.dir, "index")
	defer func() { s.index = "" }()
	if _, err := s.run(ctx, nil, "update-index", "--add", "--cacheinfo", "100644,"+strings.TrimSpace(blob)+","+s.r.path); err != nil {
		return "", err
	}
	tree, err := s.run(ctx, nil, "write-tree")
	if err != nil {
		return "", err
	}
	out, err := s.run(ctx, nil, "commit-tree", strings.TrimSpace(tree), "-m", "bunkhouse build: publish "+s.r.path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// push moves the branch to commit only if it is at lease on the server,
// "" meaning that the branch must not exist. It reports whether the server
// refused because the branch was not at lease.
func (s *session) push(ctx context.Context, commit, lease string) (refused bool, err error) {
	_, err = s.remote(ctx, "push", "--quiet", "--porcelain", "--force-with-lease="+s.r.ref()+":"+lease, "%u", commit+":"+s.r.ref())
	if err == nil {
		return false, nil
	}
	// Whatever git said, the branch now tells whether the lease failed.
	now, herr := s.head(ctx)
	if herr != nil {
		return false, fmt.Errorf("github-ssh: push %s: %w", s.r, err)
	}
	if now != lease && now != commit {
		return true, nil
	}
	if now == commit {
		// The push went through and only its report was lost.
		return false, nil
	}
	return false, fmt.Errorf("github-ssh: push %s: %w", s.r, err)
}

// Replace pushes data in place of the file if the branch is still at the
// commit token.
func (r *Repo) Replace(ctx context.Context, data []byte, token location.Token) error {
	if !hashRule.MatchString(string(token)) {
		return fmt.Errorf("github-ssh: replace %s without a commit as the version token", r)
	}
	s, err := r.open(ctx)
	if err != nil {
		return err
	}
	defer s.close()
	commit, err := s.commit(ctx, data)
	if err != nil {
		return err
	}
	refused, err := s.push(ctx, commit, string(token))
	if refused {
		return fmt.Errorf("%w: %s", location.ErrChanged, r)
	}
	return err
}

// Create pushes data if no file is published: when there is no branch, or
// its commit holds no file.
func (r *Repo) Create(ctx context.Context, data []byte) error {
	s, err := r.open(ctx)
	if err != nil {
		return err
	}
	defer s.close()
	lease, err := s.head(ctx)
	if err != nil {
		return err
	}
	if lease != "" {
		commit, err := s.fetch(ctx)
		if err != nil {
			return err
		}
		if _, err := s.run(ctx, nil, "cat-file", "-e", commit+":"+r.path); err == nil {
			return fmt.Errorf("%w: %s", location.ErrExists, r)
		}
		lease = commit
	}
	commit, err := s.commit(ctx, data)
	if err != nil {
		return err
	}
	refused, err := s.push(ctx, commit, lease)
	if refused {
		return fmt.Errorf("%w: %s", location.ErrExists, r)
	}
	return err
}
