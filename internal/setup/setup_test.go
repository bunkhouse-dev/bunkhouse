package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
	"bunkhouse.io/internal/policy/checkcmd"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/signing/sshsig"
)

// A team of one on GitHub, every question answered with its default but
// the team, the domain and the directory.
func TestInteractiveGitHub(t *testing.T) {
	w := newWorld(t)
	pub, k := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	w.agent = []string{keyLine(k, "tim@laptop")}
	dir := filepath.Join(w.root, "work", "policy")

	r := w.must(w.run(true, lines(
		"Acme Research", // team
		"example.com",   // domain
		"",              // directory: none
		"",              // GitHub
		"", "", "", "",  // owner, repo, publishing repo, branch
		dir,    // working copy
		"",     // admin name: tim, from USER
		"",     // the first key found
		"",     // no further admin
		"n",    // no second key
		"",     // security keys not required
		"",     // mergers: tim
		"",     // approvals: 0
		"", "", // ttls
		"y", // create
	)))
	for _, want := range []string{
		"Using the GitHub token from GITHUB_TOKEN, which is tim's.",
		"the private repository tim/bunkhouse-policy",
		"Warning: one admin with one key",
		"Created the private repository tim/bunkhouse-bundles.",
		"Protected main of tim/bunkhouse-policy",
		"Started the first build",
		"The bundle key build-2026-12 expires on 2027-03-17",
		"Made the build job a deploy key",
		"each with a read-only deploy key of its own",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the output lacks %q:\n%s", want, r.stdout)
		}
	}
	for _, want := range []string{"Team name [", "Approvals a merge needs [0]", "Nobody else can merge"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the questions lack %q:\n%s", want, r.stderr)
		}
	}
	anchor := anchorRE.FindString(r.stdout)
	if anchor == "" {
		t.Fatalf("no anchor:\n%s", r.stdout)
	}

	// The working copy: one commit, pushed, with every file.
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]
	head := w.git(dir, "rev-parse", "HEAD")
	if got := w.git(bare, "rev-parse", "refs/heads/main"); got != head {
		t.Errorf("GitHub's main is %s, the working copy's %s", got, head)
	}
	files := w.git(dir, "ls-tree", "-r", "--name-only", "HEAD")
	for _, f := range []string{".github/CODEOWNERS", ".github/workflows/bunkhouse-build.yml", ".github/workflows/bunkhouse-check.yml",
		".gitattributes", ".gitignore", "README.md", "admins.chain.json", "admins.yaml", "privileged.sig.json"} {
		if !strings.Contains("\n"+files+"\n", "\n"+f+"\n") {
			t.Errorf("the first commit lacks %s:\n%s", f, files)
		}
	}
	if msg := w.git(dir, "log", "-1", "--format=%B"); !strings.Contains(msg, "[skip ci]") {
		t.Errorf("the commit message:\n%s", msg)
	}
	// The required check passes on what init wrote, or no pull request
	// could ever merge.
	if got := clitest.Run(t, []cli.Command{checkcmd.Command()}, "check", "--dir", dir, "--base-ref", "origin/main"); got.Code != cli.ExitOK {
		t.Errorf("bunkhouse check on the new repository: %+v", got)
	}
	readme, _ := os.ReadFile(filepath.Join(dir, "README.md"))
	if !strings.Contains(string(readme), "# Acme Research") || !strings.Contains(string(readme), "example.com") {
		t.Errorf("README:\n%s", readme)
	}

	// GitHub.
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	if rp.Variables[github.AnchorVariable] != anchor {
		t.Errorf("the anchor variable %q, printed %q", rp.Variables[github.AnchorVariable], anchor)
	}
	if len(rp.Rulesets) != 1 || len(rp.Dispatches) != 1 {
		t.Errorf("%d rulesets, %d dispatches", len(rp.Rulesets), len(rp.Dispatches))
	}
	if !strings.Contains(string(mustRead(t, filepath.Join(dir, ".github/workflows/bunkhouse-build.yml"))), "BUNKHOUSE_VERSION: main") {
		t.Error("a development build does not install from main")
	}

	// The build job's write key: a deploy key on the bundle's
	// repository, its private half only in the sealed secret.
	keys := w.gh.DeployKeysOf("tim", "bunkhouse-bundles")
	if len(keys) != 1 || keys[0].ReadOnly || keys[0].Title != github.WriteKeyTitle {
		t.Errorf("deploy keys: %+v", keys)
	}
	if _, ok := w.gh.Open("tim", "bunkhouse-policy", github.Environment, github.PublishKeySecret); !ok {
		t.Error("no publishing key in the environment")
	}
	if got := w.gh.Repo("tim", "bunkhouse-policy").Envs[github.Environment].Variables[github.PublishVariable]; got != "github-ssh:tim/bunkhouse-bundles/bundle.json@main" {
		t.Errorf("the publishing location %q", got)
	}

	// The settings, the admin's only, with no secret in them; nothing
	// else is kept.
	setup := filepath.Join(w.config(), "bunkhouse", "setup")
	org := strings.Split(anchor, ":")[1]
	entries, _ := os.ReadDir(setup)
	if len(entries) != 1 || entries[0].Name() != org+".json" {
		t.Errorf("the setup directory holds %v", entries)
	}
	if err := private(filepath.Join(setup, org+".json")); err != nil {
		t.Errorf("the settings: %v", err)
	}
	settings := string(mustRead(t, filepath.Join(setup, org+".json")))
	if strings.Contains(settings, "PRIVATE KEY") || strings.Contains(settings, adminToken) || !strings.Contains(settings, `"fetch_url": "github:tim/bunkhouse-bundles"`) {
		t.Errorf("the settings:\n%s", settings)
	}
	if out := r.stdout + r.stderr; strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, adminToken) || strings.Contains(strings.ToLower(out), "fine-grained") {
		t.Error("a secret or a token was printed")
	}
	_ = pub

	// --check: the first build has not published yet, a warning.
	r = w.must(w.run(false, "", "--check"))
	if !strings.Contains(r.stdout, "Warning: nothing is published yet") {
		t.Errorf("check:\n%s", r.stdout)
	}
	w.gh.Lock()
	w.gh.Repos["tim/bunkhouse-bundles"].Files["bundle.json"] = []byte("{}")
	w.gh.Unlock()
	r = w.must(w.run(false, "", "--check"))
	if !strings.Contains(r.stdout, "Nothing has drifted") {
		t.Errorf("check:\n%s", r.stdout)
	}

	// Drift: a weaker ruleset and a writing Actions token.
	w.gh.Lock()
	for _, rs := range rp.Rulesets {
		rs["enforcement"] = "disabled"
	}
	rp.WorkflowPermission = "write"
	w.gh.Unlock()
	r = w.run(false, "", "--check")
	if r.code != 1 || !strings.Contains(r.stdout, "not enforced") || !strings.Contains(r.stdout, "Actions' default token can write") {
		t.Errorf("check after drift: %s", r)
	}
	// Saying no repairs nothing.
	if r := w.run(true, "n\n", "--repair"); r.code != 1 || rp.WorkflowPermission != "write" {
		t.Errorf("repair after no: %s", r)
	}
	r = w.must(w.run(true, "y\n", "--repair"))
	if !strings.Contains(r.stdout, "Put back the ruleset") || !strings.Contains(r.stdout, "After repair:\nNothing has drifted") {
		t.Errorf("repair:\n%s", r.stdout)
	}

	// init refuses to start a second organisation here.
	r = w.run(false, "", "--yes", "--admin", "tim="+pub)
	if r.code == 0 || !strings.Contains(r.stderr, "an anchor is configured") {
		t.Errorf("a second init: %s", r)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
