package setup

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/author/signer/signertest"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/policyhost/github/fakegithub"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

const adminToken = "gho_admin"

// identity is a committer for the tests' git.
var identity = []string{
	"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
	"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
	"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
}

// world is one test's machines and GitHub.
type world struct {
	t     *testing.T
	gh    *fakegithub.Server
	root  string
	env   map[string]string
	keys  map[string]*sshsigtest.SoftKey // by key, as sshsig writes it
	agent []string                       // what ssh-add -L lists
	// person is whose configuration and home the next run uses.
	person string
	// clock, when set, is the time in place of the fixed one: a test
	// that builds runs on the real clock, as build and sign do.
	clock func() time.Time
	// version is bunkhouse's: a development build unless a test says.
	version string
	// remote stands in for ssh to a machine, and releaseSigners for the
	// pinned release key: machine add --ssh.
	remote         remoteRun
	releaseSigners []byte
	// tailscaleAPI is the fake Tailscale API, for init --tailscale.
	tailscaleAPI string
	// random, when set, is where approval and request ids are drawn
	// from.
	random io.Reader
	// approveNow, when set, is the clock approve issues tickets by.
	approveNow func() time.Time
	// wd is the test's working directory before chdir first changed it,
	// or "".
	wd string
	// gitEnv, when non-nil, overrides identity for git commands.
	gitEnv []string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	gh := fakegithub.New()
	t.Cleanup(gh.Close)
	w := &world{t: t, gh: gh, root: t.TempDir(), env: map[string]string{}, keys: map[string]*sshsigtest.SoftKey{}, person: "tim", version: "0.1.0-dev"}
	gh.Tokens[adminToken] = &fakegithub.Token{Login: "tim", Scopes: []string{"repo", "workflow"}}
	gh.Plans["tim"] = "pro"
	gh.Keys["tim"] = nil
	// The Bunkhouse source, private, which tim administers: a development
	// build's build job installs from it.
	gh.Orgs["bunkhouse-dev"] = true
	gh.AddRepo(fakegithub.NewRepo("bunkhouse-dev", "bunkhouse", true))
	// The policy repository is a bare repository that init pushes to;
	// the publishing one holds files the test puts there.
	bare := filepath.Join(w.root, "github", "bunkhouse-policy.git")
	w.git(w.root, "init", "--quiet", "--bare", "--initial-branch=main", bare)
	gh.GitDirs["tim/bunkhouse-policy"] = bare
	w.env["GITHUB_TOKEN"] = adminToken
	w.env["USER"] = "tim"
	t.Setenv("BUNKHOUSE_ANCHOR", "")
	return w
}

// home and config are a person's directories.
func (w *world) home() string   { return filepath.Join(w.root, w.person, "home") }
func (w *world) config() string { return filepath.Join(w.root, w.person, "config") }

// key makes a key of a person, writes its .pub in their ~/.ssh, and returns
// the path.
func (w *world) key(person, name, keyType string) (string, *sshsigtest.SoftKey) {
	w.t.Helper()
	k := sshsigtest.NewSoftKey(w.t, keyType, "ssh:")
	w.keys[k.Public().String()] = k
	dir := filepath.Join(w.root, person, "home", ".ssh")
	os.MkdirAll(dir, 0o700)
	path := filepath.Join(dir, name+".pub")
	if err := os.WriteFile(path, []byte(k.Public().String()+" "+person+"@laptop\n"), 0o644); err != nil {
		w.t.Fatal(err)
	}
	return path, k
}

func (w *world) git(dir string, args ...string) string {
	w.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), identity...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		w.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func (w *world) deps(terminal bool) deps {
	return deps{
		now: func() time.Time {
			if w.clock != nil {
				return w.clock()
			}
			return time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
		},
		getenv:    func(k string) string { return w.env[k] },
		configDir: func() (string, error) { return w.config(), nil },
		home:      func() (string, error) { return w.home(), nil },
		lookPath: func(p string) (string, error) {
			if p == "ssh-add" {
				return "/usr/bin/ssh-add", nil
			}
			return "", errors.New("not found")
		},
		run: func(_ context.Context, program string, args ...string) (string, error) {
			if strings.HasSuffix(program, "ssh-add") {
				return strings.Join(w.agent, "\n"), nil
			}
			return "", errors.New("not here")
		},
		terminal: func(*cli.Env) bool { return terminal },
		signer: func(path string) (signer.Signer, error) {
			line, _, err := readKeyArg(path)
			if err != nil {
				return nil, err
			}
			key, _, err := signer.ParseKeyLine(line)
			if err != nil {
				return nil, err
			}
			k := w.keys[key.String()]
			if k == nil {
				return nil, errors.New("no such test key")
			}
			return &signertest.Func{PublicKey: k.Public(), Fn: func(ns string, msg []byte) ([]byte, error) {
				return base64.StdEncoding.DecodeString(k.Sign(w.t, msg, sshsigtest.Good(ns)))
			}}, nil
		},
		githubAPI: w.gh.URL,
		http:      loopbackOnly,
		gitURL:    func(owner, repo string) string { return w.gh.GitDirs[strings.ToLower(owner+"/"+repo)] },
		gitEnv:    w.effectiveGitEnv(),
		wait:      time.Millisecond,
		version:   w.version,
		remote:    w.remote,

		releaseSigners: w.releaseSigners,
		browser:        w.browser,
		tailscaleAPI:   w.tailscaleAPI,
		random:         w.random,
		approveNow:     w.approveNow,
	}
}

func (w *world) effectiveGitEnv() []string {
	if w.gitEnv != nil {
		return w.gitEnv
	}
	return identity
}

// browser stands in for the person in their browser when init makes the
// sync job's GitHub App: it follows the manifest flow from its start page,
// creates the app, and installs it on the policy repository alone.
func (w *world) browser(start string) error {
	form := regexp.MustCompile(`action="([^"]*)"><input type="hidden" name="manifest" value="([^"]*)"`)
	resp, err := http.Get(start)
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := form.FindStringSubmatch(string(page))
	if m == nil {
		return fmt.Errorf("the start page has no form:\n%s", page)
	}
	resp, err = http.PostForm(html.UnescapeString(m[1]), url.Values{"manifest": {html.UnescapeString(m[2])}})
	if err != nil {
		return err
	}
	resp.Body.Close()
	slug, _ := strings.CutPrefix(resp.Request.URL.Path, "/apps/")
	slug, _, _ = strings.Cut(slug, "/")
	resp, err = http.PostForm(w.gh.URL+"/apps/"+slug+"/installations", url.Values{"repository": {"tim/bunkhouse-policy"}})
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// loopbackOnly sends requests to this machine only, so that no test can
// reach GitHub itself.
var loopbackOnly = &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
	if host := r.URL.Hostname(); host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, fmt.Errorf("a test tried to reach %s", host)
	}
	return http.DefaultTransport.RoundTrip(r)
})}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// result is one run of init.
type result struct {
	code           int
	stdout, stderr string
}

func (r result) String() string {
	return fmt.Sprintf("exit %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
}

// run runs bunkhouse init as w.person, with stdin.
func (w *world) run(terminal bool, stdin string, args ...string) result {
	w.t.Helper()
	w.t.Setenv("XDG_CONFIG_HOME", w.config())
	w.t.Setenv("APPDATA", w.config())
	w.t.Setenv("HOME", w.home())
	w.t.Setenv("USERPROFILE", w.home())
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{initCommand(w.deps(terminal))}}
	code := p.Run(context.Background(), env, append([]string{"init"}, args...))
	return result{code, stdout.String(), stderr.String()}
}

// command runs "bunkhouse ARGS" as w.person, with every command of the
// package, in the directory cwd ("" for the test's own).
func (w *world) command(cwd, stdin string, args ...string) result {
	w.t.Helper()
	return w.commandIn(context.Background(), cwd, strings.NewReader(stdin), args...)
}

// commandIn is command with a context and a standard input of the test's.
func (w *world) commandIn(ctx context.Context, cwd string, stdin io.Reader, args ...string) result {
	w.t.Helper()
	w.t.Setenv("XDG_CONFIG_HOME", w.config())
	w.t.Setenv("APPDATA", w.config())
	w.t.Setenv("HOME", w.home())
	w.t.Setenv("USERPROFILE", w.home())
	if cwd != "" {
		w.chdir(cwd)
	}
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: stdin, Stdout: &stdout, Stderr: &stderr}
	d := w.deps(false)
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{initCommand(d), personCommand(d), groupCommand(d), serviceAccountCommand(d), tagCommand(d), folderCommand(d), machineCommand(d), nfsCommand(d), signCommand(d), bundleKeyCommand(d), approveCommand(d), requestCommand(d)}}
	code := p.Run(ctx, env, args)
	return result{code, stdout.String(), stderr.String()}
}

// chdir makes dir the working directory, until the test ends. Unlike
// t.Chdir it holds nothing open: t.Chdir keeps the directory it leaves open
// until the test ends, and Windows removes no directory that is open, so a
// test could not remove a working copy it had run a command in.
func (w *world) chdir(dir string) {
	w.t.Helper()
	if w.wd == "" {
		wd, err := os.Getwd()
		if err != nil {
			w.t.Fatal(err)
		}
		w.wd = wd
		w.t.Cleanup(func() {
			if err := os.Chdir(wd); err != nil {
				panic("cannot go back to the working directory: " + err.Error())
			}
		})
	}
	if err := os.Chdir(dir); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) must(r result) result {
	w.t.Helper()
	if r.code != 0 {
		w.t.Fatalf("%s", r)
	}
	return r
}

var anchorRE = regexp.MustCompile(`bha1:org-[a-z0-9]{10}:[0-9]+:[0-9a-f]{64}:[0-9]+:[0-9a-f]{64}`)

// lines joins answers, one a line.
func lines(answers ...string) string { return strings.Join(answers, "\n") + "\n" }

// writeFile writes a file in the world.
func (w *world) writeFile(name, content string) string {
	path := filepath.Join(w.root, name)
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return path
}

// keyLine is the line of a soft key with a comment.
func keyLine(k *sshsigtest.SoftKey, comment string) string {
	return k.Public().String() + " " + comment
}

// private is nil when only its owner can read path: mode 0600, or on
// Windows an access list that grants nobody else.
func private(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return err
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return fmt.Errorf("mode %v", info.Mode())
	}
	return localfile.CheckPrivate(f)
}

// removeAll is os.RemoveAll, tried again for a few seconds on Windows,
// where a virus scanner may still hold a file just written.
func removeAll(dir string) error {
	err := os.RemoveAll(dir)
	for i := 0; err != nil && runtime.GOOS == "windows" && i < 20; i++ {
		time.Sleep(250 * time.Millisecond)
		err = os.RemoveAll(dir)
	}
	return err
}
