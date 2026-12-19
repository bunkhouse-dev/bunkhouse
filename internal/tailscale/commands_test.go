package tailscale

import (
	"bytes"
	"context"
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
	"bunkhouse.io/internal/tailscale/tailnet/tsapi/faketailscale"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// org is C2's example organisation with emails: priya and sarah have one
// and tim has none. All three may log in on the delegated tag dev; priya
// and sarah on the protected tag gpu; inference is admin-only. The
// accepted policy is written to a plain directory, whose path it returns,
// and its anchor is in the environment.
func org(t *testing.T) (*buildtest.Org, string) {
	t.Helper()
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "tailscale/tim")}, "tailscale")
	o.AddSecretsExample()
	o.Sign()
	o.Edit("people/people.yaml", `name: "Priya"`, "name: \"Priya\"\n    email: \"priya@example.com\"")
	o.Edit("people/people.yaml", `name: "Sarah"`, "name: \"Sarah\"\n    email: \"Sarah@Example.com\"")
	o.Edit("groups.yaml", "members: [user:tim]", "members: [user:priya, user:sarah, user:tim]")
	o.Policy() // the unsigned changes pass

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

func run(t *testing.T, args ...string) clitest.Result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Prog: "bunkhouse tailscale ssh-rules", Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	code := Commands()[0].Subcommands[0].Run(context.Background(), env, args)
	return clitest.Result{Code: code, Stdout: stdout.String(), Stderr: stderr.String()}
}

const wantRules = `// Delegated tags: dev
// Protected tags, with no rule: gpu, inference
//
// Left out:
//   tim: no email in people/people.yaml
"ssh": [
	{"action": "accept", "src": ["priya@example.com"], "dst": ["tag:dev"], "users": ["priya"]},
	{"action": "accept", "src": ["sarah@example.com"], "dst": ["tag:dev"], "users": ["sarah"]},
],
`

func TestSSHRules(t *testing.T) {
	_, dir := org(t)
	got := run(t, "--policy", dir)
	if got.Code != cli.ExitOK || got.Stderr != "" {
		t.Fatalf("exit %d: %s", got.Code, got.Stderr)
	}
	if !strings.HasPrefix(got.Stdout, "// Tailscale SSH rules, made by bunkhouse tailscale ssh-rules from the\n// accepted policy: snapshot 3, state ") {
		t.Errorf("header:\n%s", got.Stdout)
	}
	if !strings.Contains(got.Stdout, "Never generated: rules for protected tags, admin accounts, root,\n// autogroup:nonroot or localpart:.") {
		t.Errorf("the header does not say what is never generated:\n%s", got.Stdout)
	}
	if !strings.HasSuffix(got.Stdout, wantRules) {
		t.Errorf("got:\n%s\nwant it to end:\n%s", got.Stdout, wantRules)
	}
	if strings.Contains(got.Stdout, "tim-admin") || strings.Contains(got.Stdout, "\"root\"") {
		t.Errorf("an admin account or root in the rules:\n%s", got.Stdout)
	}
}

func TestSSHRulesCheck(t *testing.T) {
	_, dir := org(t)
	file := filepath.Join(t.TempDir(), "policy.hujson")

	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The printed section pasted into a policy file passes.
	printed := run(t, "--policy", dir).Stdout
	write("{\n  \"tagOwners\": {\"tag:dev\": [], \"tag:gpu\": [], \"tag:inference\": []},\n" + printed + "}\n")
	got := run(t, "--policy", dir, "--check", file)
	if got.Code != cli.ExitOK || got.Stdout != "no warnings: the ssh rules match the accepted policy\n" || got.Stderr != "" {
		t.Errorf("a matching file: %+v", got)
	}

	// Tailscale's default policy and a rule on the protected tag.
	write(`{
  "tagOwners": {"tag:dev": []},
  "ssh": [
    {"action": "check", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["autogroup:nonroot", "root"]},
    {"action": "accept", "src": ["priya@example.com"], "dst": ["tag:gpu", "tag:dev"], "users": ["priya", "root"]},
  ],
}`)
	got = run(t, "--policy", dir, "--check", file)
	want := `warning: ssh rule 2 reaches tag:gpu, which is protected: Tailscale SSH must not reach protected machines, which keep OpenSSH
warning: ssh rule 2 grants root on tag:dev and tag:gpu: never on Bunkhouse machines
warning: machine gpu-3: tag:gpu is not in tagOwners
warning: machine inf-1: tag:inference is not in tagOwners
warning: missing: no rule lets sarah@example.com log in as sarah on tag:dev
5 warnings
`
	if got.Code != cli.ExitFailure || got.Stdout != want {
		t.Errorf("exit %d, output:\n%s\nwant:\n%s", got.Code, got.Stdout, want)
	}

	write(`{"ssh": [`)
	got = run(t, "--policy", dir, "--check", file)
	if got.Code != cli.ExitFailure || !strings.Contains(got.Stderr, "the policy file: line 1: ") {
		t.Errorf("an unreadable file: %+v", got)
	}
	got = run(t, "--policy", dir, "--check", filepath.Join(dir, "missing"))
	if got.Code != cli.ExitFailure || got.Stderr == "" {
		t.Errorf("a missing file: %+v", got)
	}
}

// The rules come from the accepted policy, checked as the build checks it:
// a change to a signed file that nobody signed is refused.
func TestSSHRulesRefusesUnsigned(t *testing.T) {
	o, _ := org(t)
	o.Edit("machines/gpu.yaml", "schema: 1\n", "schema: 1\nkind: delegated\n")
	dir := t.TempDir()
	writeTree(t, o.Tree, dir, ".")
	got := run(t, "--policy", dir)
	if got.Code != cli.ExitFailure || got.Stdout != "" || !strings.Contains(got.Stderr, "release") {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s", got.Code, got.Stdout, got.Stderr)
	}
}

func TestSSHRulesNeedsAnchor(t *testing.T) {
	_, dir := org(t)
	t.Setenv(anchors.EnvAnchor, "")
	got := run(t, "--policy", dir)
	if got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, "no anchor is configured") {
		t.Errorf("%+v", got)
	}
}

func TestSSHRulesUsage(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"--history", "svn"}, {"--nope"}} {
		if got := run(t, args...); got.Code != cli.ExitUsage {
			t.Errorf("%q: %+v", args, got)
		}
	}
	if got := run(t, "-h"); got.Code != cli.ExitOK || !strings.HasPrefix(got.Stdout, "usage: bunkhouse tailscale ssh-rules [options]") {
		t.Errorf("-h: %+v", got)
	}
}

// In Git, the accepted policy is origin's default branch unless --rev says
// otherwise: a commit on the working branch is not it.
func TestSSHRulesGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	o, _ := org(t)
	repo := t.TempDir()
	writeTree(t, o.Tree, repo, ".")
	git(t, repo, "init", "-q")
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "accepted")

	got := run(t, "--policy", repo)
	if got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, "give --rev") {
		t.Errorf("no origin: %+v", got)
	}

	git(t, repo, "update-ref", "refs/remotes/origin/main", "HEAD")
	git(t, repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	o.Edit("groups.yaml", "members: [user:priya, user:sarah, user:tim]", "members: [user:tim]")
	writeTree(t, o.Tree, repo, ".")
	git(t, repo, "commit", "-q", "-am", "proposed: only tim on dev")

	got = run(t, "--policy", repo)
	if got.Code != cli.ExitOK || !strings.HasSuffix(got.Stdout, wantRules) {
		t.Errorf("origin's default branch: exit %d\n%s%s", got.Code, got.Stdout, got.Stderr)
	}
	got = run(t, "--policy", repo, "--rev", "HEAD")
	if got.Code != cli.ExitOK || !strings.HasSuffix(got.Stdout, "\"ssh\": [],\n") {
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

func runSync(t *testing.T, stdin string, args ...string) clitest.Result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Prog: "bunkhouse tailscale sync", Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr}
	code := Commands()[0].Subcommands[1].Run(context.Background(), env, args)
	return clitest.Result{Code: code, Stdout: stdout.String(), Stderr: stderr.String()}
}

// fakeTailnet starts the fake API with policy and points the command at
// it, with no credential in the environment.
func fakeTailnet(t *testing.T, policy string) *faketailscale.Server {
	t.Helper()
	s := faketailscale.New(t, policy)
	old := apiBase
	apiBase = s.URL
	t.Cleanup(func() { apiBase = old })
	for _, e := range []string{EnvOAuthClientID, EnvOAuthClientSecret, EnvAPIToken, EnvTailnet} {
		t.Setenv(e, "")
	}
	return s
}

const tailnetPolicy = `{
  "tagOwners": {"tag:dev": [], "tag:gpu": [], "tag:inference": []},
  "ssh": [
    // Our laptops.
    {"action": "check", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]},
  ],
}
`

func TestSync(t *testing.T) {
	_, dir := org(t)
	s := fakeTailnet(t, tailnetPolicy)

	// No credential.
	got := runSync(t, "", "--policy", dir)
	if got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, "no Tailscale credential: set BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID") {
		t.Fatalf("no credential: %+v", got)
	}
	t.Setenv(EnvOAuthClientID, faketailscale.ClientID)
	got = runSync(t, "", "--policy", dir)
	if got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, "needs both") {
		t.Fatalf("half a client: %+v", got)
	}
	t.Setenv(EnvOAuthClientSecret, faketailscale.ClientSecret)

	// A dry run shows the block and writes nothing.
	got = runSync(t, "", "--policy", dir, "--dry-run")
	if got.Code != cli.ExitOK || s.Writes != 0 {
		t.Fatalf("dry run: %+v", got)
	}
	for _, want := range []string{
		"+    // bunkhouse: begin, generated, do not edit\n",
		"+    // Left out: tim: no email in people/people.yaml\n",
		"+    {\"action\": \"accept\", \"src\": [\"priya@example.com\"], \"dst\": [\"tag:dev\"], \"users\": [\"priya\"]},\n",
		"+    {\"action\": \"accept\", \"src\": [\"sarah@example.com\"], \"dst\": [\"tag:dev\"], \"users\": [\"sarah\"]},\n",
		"+    // bunkhouse: end\n",
		"Dry run: the change above, 2 rules for the delegated tags (dev), would be written; nothing was.\n",
		"Left out: tim: no email in people/people.yaml\n",
	} {
		if !strings.Contains(got.Stdout, want) {
			t.Errorf("dry run lacks %q:\n%s", want, got.Stdout)
		}
	}

	// Not a terminal, no --yes: the first block is not added.
	got = runSync(t, "", "--policy", dir)
	if got.Code != cli.ExitFailure || !strings.Contains(got.Stderr, "adding one is asked first") || s.Writes != 0 {
		t.Fatalf("not asked: %+v", got)
	}

	// --yes adds it, after the laptops' rule, which stays.
	got = runSync(t, "", "--policy", dir, "--yes")
	if got.Code != cli.ExitOK || s.Writes != 1 || !strings.Contains(got.Stdout, "Added Bunkhouse's block to the tailnet policy file: 2 rules for the delegated tags (dev).\n") {
		t.Fatalf("--yes: %+v", got)
	}
	if !strings.HasPrefix(s.Policy(), strings.TrimSuffix(tailnetPolicy, "  ],\n}\n")+"    // bunkhouse: begin") {
		t.Errorf("the file:\n%s", s.Policy())
	}
	for _, bad := range []string{"tag:gpu\"]", "tag:inference\"]", "\"root\"", "tim-admin"} {
		if strings.Contains(s.Policy()[strings.Index(s.Policy(), "bunkhouse: begin"):], bad) {
			t.Errorf("the block holds %s:\n%s", bad, s.Policy())
		}
	}

	// Again: nothing to write.
	got = runSync(t, "", "--policy", dir)
	if got.Code != cli.ExitOK || s.Writes != 1 || got.Stdout != "The tailnet policy file already holds Bunkhouse's 2 rules for the delegated tags (dev): nothing to write.\nLeft out: tim: no email in people/people.yaml\n" {
		t.Fatalf("up to date: %+v", got)
	}

	// Someone adds a rule that lets priya in as root on dev: the sync
	// keeps it, as it keeps everything outside its block, and warns.
	s.Edit(func(p string) string {
		return strings.Replace(p, "    // Our laptops.\n", "    // Our laptops.\n    {\"action\": \"accept\", \"src\": [\"priya@example.com\"], \"dst\": [\"tag:dev\"], \"users\": [\"root\"]},\n", 1)
	})
	got = runSync(t, "", "--policy", dir)
	if got.Code != cli.ExitFailure || !strings.Contains(got.Stdout, "warning: ssh rule 1 grants root on tag:dev: never on Bunkhouse machines\n1 warning\n") || s.Writes != 1 {
		t.Errorf("a root rule outside the block: %+v", got)
	}
}

func TestSyncAPIToken(t *testing.T) {
	_, dir := org(t)
	s := fakeTailnet(t, "{\n\t\"tagOwners\": {\"tag:dev\": [], \"tag:gpu\": [], \"tag:inference\": []}\n}")
	t.Setenv(EnvAPIToken, faketailscale.APIToken)
	got := runSync(t, "", "--policy", dir, "--yes")
	if got.Code != cli.ExitOK || s.Writes != 1 || !strings.Contains(s.Policy(), "[]},\n\t\"ssh\": [\n\t\t// bunkhouse: begin") {
		t.Fatalf("%+v\n%s", got, s.Policy())
	}
	// Both kinds at once is a mistake.
	t.Setenv(EnvOAuthClientID, faketailscale.ClientID)
	if got := runSync(t, "", "--policy", dir); got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, "give one") {
		t.Errorf("both: %+v", got)
	}
}
