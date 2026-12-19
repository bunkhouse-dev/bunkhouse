package setup

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/policyhost/github/fakegithub"
	"bunkhouse.io/internal/signing/sshsig"
)

// Two admins, from options: tim starts, priya's keys come from GitHub, she
// co-signs in a clone, and tim's --repair finishes.
func TestTwoAdminsCosign(t *testing.T) {
	w := newWorld(t)
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	priyaPub, priyaKey := w.key("priya", "id_ecdsa_sk", sshsig.KeyTypeECDSASK)
	w.gh.Keys["priya"] = []string{
		priyaKey.Public().String(),
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7",
	}
	dir := filepath.Join(w.root, "tim", "policy")
	r := w.must(w.run(false, "", "--yes", "--admin", "tim="+tomPub, "--admin-github", "priya=priya", "--dir", dir))
	if anchorRE.MatchString(r.stdout) || !strings.Contains(r.stdout, "The first record has 1 of the 2 signatures") || !strings.Contains(r.stdout, "stays open") {
		t.Errorf("before priya signs:\n%s", r.stdout)
	}
	yaml := string(mustRead(t, filepath.Join(dir, "admins.yaml")))
	if !strings.Contains(yaml, "github:priya") || strings.Contains(yaml, "ssh-rsa") || !strings.Contains(yaml, "admins: 2\n  privileged: 1\n  approval: 1") {
		t.Errorf("admins.yaml:\n%s", yaml)
	}
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	if len(rp.Rulesets) != 0 || !rp.Invited["priya"] || len(rp.Dispatches) != 0 {
		t.Errorf("before priya signs: %d rulesets, invited %v, %d dispatches", len(rp.Rulesets), rp.Invited, len(rp.Dispatches))
	}
	if owners := string(mustRead(t, filepath.Join(dir, github.CodeOwners))); !strings.Contains(owners, "/admins.yaml @tim @priya\n") {
		t.Errorf("CODEOWNERS:\n%s", owners)
	}

	// --check says what waits.
	r = w.run(false, "", "--check")
	if !strings.Contains(r.stdout, "stays open for the co-signers") || !strings.Contains(r.stdout, "No anchor is configured here yet") {
		t.Errorf("check before priya signs: %s", r)
	}

	// priya co-signs in her clone and pushes.
	w.gh.Accept("tim", "bunkhouse-policy", "priya")
	clone := filepath.Join(w.root, "priya", "policy")
	w.git(w.root, "clone", "--quiet", w.gh.GitDirs["tim/bunkhouse-policy"], clone)
	w.person = "priya"
	r = w.must(w.run(false, "", "--cosign", "--dir", clone, "--key", priyaPub, "--yes"))
	anchor := anchorRE.FindString(r.stdout)
	if anchor == "" || !strings.Contains(r.stdout, "Pushed the commit") {
		t.Fatalf("priya's co-signature:\n%s", r.stdout)
	}
	// The first record, tim as a person, and priya's co-signature.
	if n := w.git(w.gh.GitDirs["tim/bunkhouse-policy"], "rev-list", "--count", "main"); n != "3" {
		t.Errorf("main has %s commits", n)
	}

	// tim repairs: his working copy catches up, his tool takes the anchor,
	// and the branch is protected and the first build started.
	w.person = "tim"
	r = w.must(w.run(false, "", "--repair", "--yes"))
	if !strings.Contains(r.stdout, anchor) || !strings.Contains(r.stdout, "Put back the ruleset") || !strings.Contains(r.stdout, "Started the first build") {
		t.Errorf("tim's repair:\n%s", r.stdout)
	}
	if rp.Variables[github.AnchorVariable] != anchor || len(rp.Rulesets) != 1 || len(rp.Dispatches) != 1 {
		t.Errorf("after repair: anchor %q, %d rulesets, %d dispatches", rp.Variables[github.AnchorVariable], len(rp.Rulesets), len(rp.Dispatches))
	}
	for _, rs := range rp.Rulesets {
		for _, rule := range rs["rules"].([]any) {
			if m := rule.(map[string]any); m["type"] == "pull_request" {
				if p := m["parameters"].(map[string]any); p["required_approving_review_count"] != float64(1) || p["require_code_owner_review"] != true {
					t.Errorf("two people merge: %v", p)
				}
			}
		}
	}
}

// A local Git repository only: nothing on GitHub, the bundle key shown once.
func TestLocalGit(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	pub2, _ := w.key("tim", "id_backup", sshsig.KeyTypeEd25519SK)
	dir := filepath.Join(w.root, "policy")
	r := w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--admin", "tim="+pub2, "--key", pub, "--dir", dir, "--branch", "trunk"))
	if strings.Count(r.stdout, "BUNKHOUSE_BUNDLE_KEY") != 1 || !anchorRE.MatchString(r.stdout) || strings.Contains(r.stdout, "Warning: one admin with one key") {
		t.Errorf("output:\n%s", r.stdout)
	}
	if len(w.gh.Calls) != 0 {
		t.Errorf("GitHub was called: %v", w.gh.Calls)
	}
	// The genesis commit has no person; the next one adds tim, with his
	// signing keys as his login keys, and the last the starter kind of
	// machine, signed against trunk.
	if log := w.git(dir, "log", "--format=%s", "trunk"); !strings.HasPrefix(log, "Add the delegated tag dev and the group team\nAdd the person tim\n") || strings.Count(log, "\n") != 2 {
		t.Errorf("log:\n%s", log)
	}
	if people := string(mustRead(t, filepath.Join(dir, "people/people.yaml"))); !strings.Contains(people, "tim:") || !strings.Contains(people, "uid: 10000") {
		t.Errorf("people.yaml:\n%s", people)
	}
	if keys := string(mustRead(t, filepath.Join(dir, "people/keys/tim.pub"))); strings.Count(keys, "\n") != 2 {
		t.Errorf("tim.pub:\n%s", keys)
	}
	if b := w.git(dir, "symbolic-ref", "--short", "HEAD"); b != "trunk" {
		t.Errorf("branch %s", b)
	}
	files := w.git(dir, "ls-tree", "-r", "--name-only", "HEAD")
	if strings.Contains(files, ".github") || !strings.Contains(files, "admins.chain.json") {
		t.Errorf("files:\n%s", files)
	}
	if r := w.must(w.run(false, "", "--check")); !strings.Contains(r.stdout, "Nothing has drifted") {
		t.Errorf("check:\n%s", r.stdout)
	}
}

// A plain directory: the files, committed nowhere, as before there was Git.
func TestPlainDirectory(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	// A README of the person's own is never written over.
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("ours\n"), 0o644)
	if r := w.run(false, "", "--yes", "--host", "dir", "--admin", "tim="+pub, "--dir", dir); r.code == 0 || !strings.Contains(r.stderr, "README.md of its own") {
		t.Errorf("over a README: %s", r)
	}
	os.Remove(filepath.Join(dir, "README.md"))
	r := w.must(w.run(false, "", "--yes", "--host", "dir", "--admin", "tim="+pub, "--dir", dir))
	if !strings.Contains(r.stdout, "Commit them with the change") || !anchorRE.MatchString(r.stdout) {
		t.Errorf("output:\n%s", r.stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		t.Error("a plain directory became a Git repository")
	}
}

// The summary comes before anything is created, and no creates nothing.
func TestSummaryThenNo(t *testing.T) {
	w := newWorld(t)
	_, k := w.key("tim", "id_ed25519_sk", sshsig.KeyTypeEd25519SK)
	_, priya := w.key("priya", "id", sshsig.KeyTypeEd25519SK)
	w.gh.Keys["priya"] = []string{priya.Public().String()}
	w.agent = []string{keyLine(k, "tim@laptop")}
	dir := filepath.Join(w.root, "work", "policy")
	r := w.run(true, lines(
		"", "", "", "", "", "", "", "", dir, // team to directory
		"",      // tim
		"",      // his key
		"priya", // another admin
		"priya", // by her GitHub account
		"y",     // take her key
		"",      // no more admins
		"y",     // require security keys: every key is one
		"n",     // log in with the hardware key too
		"2",     // quorums 2,2,2
		"",      // mergers: tim, priya
		"",      // approvals: 1
		"", "",  // ttls
		"n", // do not create
	))
	if r.code == 0 || !strings.Contains(r.stderr, "nothing was created") {
		t.Errorf("%s", r)
	}
	for _, want := range []string{"admin priya, GitHub priya, 1 signing key(s)", "quorums: 2 to change the admins, 2 to sign policy, 2 to approve", "security keys: required", "who can merge: tim, priya"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the summary lacks %q:\n%s", want, r.stdout)
		}
	}
	if !strings.Contains(r.stderr, "Approvals a merge needs [1]") {
		t.Errorf("questions:\n%s", r.stderr)
	}
	if n := w.gh.CallCount("POST ") + w.gh.CallCount("PUT ") + w.gh.CallCount("PATCH "); n != 0 {
		t.Errorf("%d changes on GitHub after no", n)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the working copy was made after no")
	}
}

func TestRefusals(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	args := func(dir string, more ...string) []string {
		return slices.Concat([]string{"--yes", "--admin", "tim=" + pub, "--dir", filepath.Join(w.root, dir)}, more)
	}

	// A public repository of the same name: nothing is created.
	w.gh.AddRepo(fakegithub.NewRepo("tim", "bunkhouse-bundles", false))
	r := w.run(false, "", args("a")...)
	if r.code == 0 || !strings.Contains(r.stderr, "is public") || w.gh.CallCount("POST ") != 0 {
		t.Errorf("a public repository: %s", r)
	}
	delete(w.gh.Repos, "tim/bunkhouse-bundles")

	// GitHub Free, without --allow-unprotected: stopped once GitHub says
	// it refuses a ruleset, before any key or secret is made.
	w.gh.Plans["tim"] = "free"
	if r := w.run(false, "", args("b")...); r.code == 0 || !strings.Contains(r.stderr, "refuses a ruleset") || !strings.Contains(r.stderr, "--allow-unprotected") {
		t.Errorf("GitHub Free: %s", r)
	}
	if keys := w.gh.DeployKeysOf("tim", "bunkhouse-bundles"); len(keys) != 0 {
		t.Errorf("deploy keys after the stop: %+v", keys)
	}
	w.gh.Plans["tim"] = "pro"
	delete(w.gh.Repos, "tim/bunkhouse-bundles")

	// A private publishing repository there already, with a key that
	// writes: refused, naming it, and nothing is made. Without it, init
	// takes the repository, and the build job's key is the only one that
	// writes to it. A key that only reads stays, for --check to report.
	bundles := fakegithub.NewRepo("tim", "bunkhouse-bundles", true)
	bundles.DeployKeys = []*fakegithub.DeployKey{
		{ID: 7, Title: "laptop", Key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"},
		{ID: 8, Title: "reader", Key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNy7/mbQV0xwToBMyXR4qhK1BHwlappNDmGLf6Kssr2", ReadOnly: true},
	}
	w.gh.AddRepo(bundles)
	posts := w.gh.CallCount("POST ")
	if r := w.run(false, "", args("c")...); r.code == 0 || !strings.Contains(r.stderr, `"laptop"`) || w.gh.CallCount("POST ") != posts {
		t.Errorf("a publishing repository with a key that writes: %s", r)
	}
	bundles.DeployKeys = bundles.DeployKeys[1:]
	r = w.must(w.run(false, "", args("c")...))
	if !anchorRE.MatchString(r.stdout) || len(w.gh.Repo("tim", "bunkhouse-policy").Rulesets) != 1 {
		t.Errorf("an existing publishing repository:\n%s", r.stdout)
	}
	keys := w.gh.DeployKeysOf("tim", "bunkhouse-bundles")
	if len(keys) != 2 || keys[0].Title != "reader" || keys[1].Title != github.WriteKeyTitle || keys[1].ReadOnly {
		t.Errorf("deploy keys: %+v", keys)
	}
	w2 := newWorld(t)

	// Usage.
	for _, a := range [][]string{{"--check", "--cosign", "--key", "k"}, {"--host", "gitlab"}, {"--cosign"}, {"extra"}} {
		if r := w2.run(false, "", a...); r.code != cli.ExitUsage {
			t.Errorf("%v: %s", a, r)
		}
	}
	if r := w2.run(false, "", "--check"); r.code != 1 || !strings.Contains(r.stderr, "set nothing up") {
		t.Errorf("check with nothing set up: %s", r)
	}
}

// Every question's default, and the option that answers it.
func TestDefaultsAndOptions(t *testing.T) {
	w := newWorld(t)
	tim, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	tomSK, _ := w.key("tim", "id_sk", sshsig.KeyTypeEd25519SK)
	_, priya := w.key("priya", "id", sshsig.KeyTypeEd25519)
	w.gh.Keys["priya"] = []string{priya.Public().String()}
	w.t.Setenv("XDG_CONFIG_HOME", w.config())
	w.t.Setenv("APPDATA", w.config())

	gatherWith := func(args ...string) (*plan, error) {
		var out, errOut bytes.Buffer
		env := &cli.Env{Prog: "bunkhouse init", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
		o, _ := parse(env, args)
		if o == nil {
			t.Fatalf("%v: %s", args, errOut.String())
		}
		o.githubAPI = w.gh.URL
		d := w.deps(false)
		return gather(context.Background(), env, d, o, newPrompter(env, d), false)
	}

	p, err := gatherWith("--admin", "tim="+tim)
	if err != nil {
		t.Fatal(err)
	}
	if p.host != "github" || p.owner != "tim" || p.repo != "bunkhouse-policy" || p.publishRepo != "bunkhouse-bundles" || p.branch != "main" ||
		p.dir != "bunkhouse-policy" || !slices.Equal(p.quorum, []int{1, 1, 1}) || !slices.Equal(p.mergers, []string{"tim"}) || p.approvals != 0 ||
		p.ttlLogin != "7d" || p.ttlPrivileged != "24h" || p.requireSK || p.version != "main" || p.versionPinned || p.devSource != "bunkhouse-dev/bunkhouse" ||
		p.admins[0].github != "tim" || p.signWith != tim || p.team == "" {
		t.Errorf("defaults: %+v", p)
	}

	p, err = gatherWith("--admin", "tim="+tim, "--admin-github", "priya=priya")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.quorum, []int{2, 1, 1}) || !slices.Equal(p.mergers, []string{"tim", "priya"}) || p.approvals != 1 || !slices.Equal(p.codeOwners(), []string{"tim", "priya"}) {
		t.Errorf("two admins: %+v", p)
	}

	p, err = gatherWith("--admin", "tim="+tim, "--admin", "tim="+tomSK, "--key", tomSK, "--admin-github", "priya=priya",
		"--team", "Acme", "--domain", "acme.example", "--owner", "tim", "--repo", "pol", "--publish-repo", "pub", "--branch", "trunk",
		"--dir", "/x", "--quorum", "1,1,1", "--merger", "priya", "--merger", "sam", "--approvals", "2", "--ttl-login", "3d",
		"--ttl-privileged", "1h", "--bunkhouse-version", "v1.2.3", "--dev-source", "tim/bunkhouse-fork")
	if err != nil {
		t.Fatal(err)
	}
	if p.team != "Acme" || p.domain != "acme.example" || p.repo != "pol" || p.publishRepo != "pub" || p.branch != "trunk" || p.dir != "/x" ||
		!slices.Equal(p.quorum, []int{1, 1, 1}) || !slices.Equal(p.mergers, []string{"tim", "priya", "sam"}) || p.approvals != 2 ||
		p.ttlLogin != "3d" || p.ttlPrivileged != "1h" || p.version != "v1.2.3" || !p.versionPinned || p.devSource != "tim/bunkhouse-fork" ||
		p.signWith != tomSK || len(p.admins[0].keys) != 2 {
		t.Errorf("options: %+v", p)
	}

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"a bundle key with GitHub":          {[]string{"--admin", "tim=" + tim, "--bundle-key", "b=x"}, "--host git or dir"},
		"approvals nobody can give":         {[]string{"--admin", "tim=" + tim, "--approvals", "1"}, "no merge could ever be approved"},
		"security keys required, and plain": {[]string{"--admin", "tim=" + tim, "--require-security-keys"}, "is not one"},
		"a quorum above the admins":         {[]string{"--admin", "tim=" + tim, "--quorum", "2,1,1"}, "at most the number of admins"},
		"a duration that is not one":        {[]string{"--admin", "tim=" + tim, "--ttl-login", "a week"}, "not a duration"},
		"GitHub accounts with local Git":    {[]string{"--host", "git", "--admin", "tim=" + tim, "--admin-github", "priya=priya"}, "needs --host github"},
		"a domain that is not one":          {[]string{"--admin", "tim=" + tim, "--domain", "not a domain"}, "not a domain"},
		"a source that is not one":          {[]string{"--admin", "tim=" + tim, "--dev-source", "bunkhouse"}, "not OWNER/REPO"},
		"a source with local Git":           {[]string{"--host", "git", "--admin", "tim=" + tim, "--dev-source", "tim/b"}, "--host github"},
		"no admin":                          {nil, "no admin"},
		"two keys and no --key":             {[]string{"--admin", "tim=" + tim, "--admin", "tim=" + tomSK}, "--key"},
		"a key twice":                       {[]string{"--admin", "tim=" + tim, "--admin", "amy=" + tim, "--key", tim}, "only once"},
		"an admin name that is not one":     {[]string{"--admin", "Tim=" + tim}, "admin name"},
		"an account GitHub does not know":   {[]string{"--admin", "tim=" + tim, "--admin-github", "sam=nobody"}, "no account nobody"},
		"one repository for both":           {[]string{"--admin", "tim=" + tim, "--repo", "x", "--publish-repo", "x", "--dir", "/x"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := gatherWith(tc.args...)
			if tc.want == "" {
				// Caught by the host, not by gather.
				if err == nil {
					_, err = newHost(w.deps(false), w.gh.URL, p)
				}
				if err == nil {
					t.Error("accepted")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// GitHub Free refuses a ruleset for a private repository and allows the
// environment. init says what going without the ruleset leaves open and
// asks once on a terminal; with --yes it needs --allow-unprotected. The
// secrets stay in the environment. --check is clean but for its warning,
// each time, and --repair adds the ruleset once GitHub allows it.
func TestGitHubFree(t *testing.T) {
	w := newWorld(t)
	w.gh.Plans["tim"] = "free"
	pub, k := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	w.agent = []string{keyLine(k, "tim@laptop")}
	dir := filepath.Join(w.root, "work", "policy")
	answers := func(protect string) string {
		return lines(
			"Acme", "", "", "", // team, domain, directory, GitHub
			"", "", "", "", // owner, repo, publishing repo, branch
			dir,
			"", "", "", "n", "", "", "", "", "", // tim, his key, no more admins, no second key, ..., ttls
			"y",     // create
			protect, // go on without a ruleset?
		)
	}

	// On a terminal: what is left open, one question; no stops before
	// any key or secret is made.
	r := w.run(true, answers("n"))
	if r.code == 0 || !strings.Contains(r.stderr, "stopped") || strings.Count(r.stderr, "Go on without that protection?") != 1 {
		t.Errorf("answered no: %s", r)
	}
	for _, want := range []string{"GitHub refuses a ruleset for the private repository tim/bunkhouse-policy", "push to main without a review", "are in the publish environment", "can read the bundle key", "trusted like an admin", "Signatures still guard"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("what is left open lacks %q:\n%s", want, r.stdout)
		}
	}
	if keys := w.gh.DeployKeysOf("tim", "bunkhouse-bundles"); len(keys) != 0 {
		t.Errorf("deploy keys after no: %+v", keys)
	}

	// --yes alone: refused, naming the option.
	if r := w.run(false, "", "--yes", "--admin", "tim="+pub, "--dir", dir); r.code == 0 || !strings.Contains(r.stderr, "--allow-unprotected") {
		t.Errorf("--yes on GitHub Free: %s", r)
	}

	// On a terminal, yes: no ruleset, the secrets in the environment.
	r = w.must(w.run(true, answers("y")))
	for _, want := range []string{"stored it and the bundle key as secrets of the publish environment", "main of tim/bunkhouse-policy is NOT protected", "Started the first build"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the output lacks %q:\n%s", want, r.stdout)
		}
	}
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	if env := rp.Envs[github.Environment]; len(rp.Rulesets) != 0 || env == nil || len(env.Policies) != 1 {
		t.Errorf("%d rulesets, environment %+v", len(rp.Rulesets), env)
	}
	for _, name := range []string{github.BundleKeySecret, github.PublishKeySecret} {
		if _, ok := w.gh.Open("tim", "bunkhouse-policy", github.Environment, name); !ok {
			t.Errorf("no %s in the environment's secrets", name)
		}
	}
	if build := string(mustRead(t, filepath.Join(dir, github.BuildWorkflow))); !strings.Contains(build, "environment: publish") {
		t.Errorf("the build workflow:\n%s", build)
	}

	// --check is clean but for the warning, which it gives each time.
	w.gh.Lock()
	w.gh.Repos["tim/bunkhouse-bundles"].Files["bundle.json"] = []byte("{}")
	w.gh.Unlock()
	for range 2 {
		r = w.must(w.run(false, "", "--check"))
		if !strings.Contains(r.stdout, "Setup: NO RULESET on main") || !strings.Contains(r.stdout, "the build job's secrets in the publish environment") ||
			!strings.Contains(r.stdout, "Warning: NO RULESET") || !strings.Contains(r.stdout, "upgrade the plan") || strings.Contains(r.stdout, "- Drift") {
			t.Errorf("check:\n%s", r.stdout)
		}
	}

	// The plan is upgraded: --repair makes the ruleset, and the settings
	// keep it.
	w.gh.Lock()
	w.gh.Plans["tim"] = "pro"
	w.gh.Unlock()
	r = w.must(w.run(false, "", "--repair", "--yes"))
	for _, want := range []string{"Setup: NO RULESET", "Protected main with the ruleset", "After repair:\nSetup: a ruleset on main", "Nothing has drifted"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("repair lacks %q:\n%s", want, r.stdout)
		}
	}
	if len(w.gh.Repo("tim", "bunkhouse-policy").Rulesets) != 1 {
		t.Error("no ruleset")
	}
	if r := w.must(w.run(false, "", "--check")); !strings.Contains(r.stdout, "Setup: a ruleset on main") || !strings.Contains(r.stdout, "Nothing has drifted") {
		t.Errorf("check after repair: %s", r)
	}
}

// The first trial: GitHub allowed the environment and its secrets, and
// refused to list the rulesets once the first commit was in, so init
// stopped before the anchor and the first build. --repair, or init run
// again, finishes every step it did not reach.
func TestFinishAfterStop(t *testing.T) {
	for _, again := range []string{"--repair", "init"} {
		t.Run(again, func(t *testing.T) {
			w := newWorld(t)
			pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
			dir := filepath.Join(w.root, "policy")
			bare := w.gh.GitDirs["tim/bunkhouse-policy"]
			w.gh.Refuse = func(r *http.Request) bool {
				pushed := exec.Command("git", "--git-dir", bare, "rev-parse", "--verify", "--quiet", "main").Run() == nil
				return pushed && strings.Contains(r.URL.Path, "/rulesets")
			}
			r := w.run(false, "", "--yes", "--admin", "tim="+pub, "--dir", dir)
			if r.code == 0 || !strings.Contains(r.stderr, "--allow-unprotected") || !strings.Contains(r.stderr, "init again, to finish") {
				t.Fatalf("the stop: %s", r)
			}
			anchor := anchorRE.FindString(r.stdout)
			rp := w.gh.Repo("tim", "bunkhouse-policy")
			if anchor == "" || rp.Variables[github.AnchorVariable] != "" || len(rp.Dispatches) != 0 {
				t.Fatalf("init went on: anchor %q, variables %v, %d dispatches", anchor, rp.Variables, len(rp.Dispatches))
			}

			// --check says what is not protected and what was not reached.
			r = w.run(false, "", "--check")
			for _, want := range []string{"GitHub refuses rulesets for the private repository tim/bunkhouse-policy", "the build job has no anchor", "nothing is published yet"} {
				if r.code != 1 || !strings.Contains(r.stdout, want) {
					t.Errorf("check lacks %q: %s", want, r)
				}
			}
			// Without the option and a terminal, nothing goes on unprotected.
			if r := w.run(false, "", "--repair", "--yes"); r.code != 1 || !strings.Contains(r.stderr, "--allow-unprotected") || rp.Variables[github.AnchorVariable] != "" || len(rp.Dispatches) != 0 {
				t.Errorf("repair without the option: %s", r)
			}

			args := []string{"--repair", "--yes", "--allow-unprotected"}
			if again == "init" {
				args = []string{"--yes", "--allow-unprotected", "--admin", "tim=" + pub, "--dir", dir}
			}
			r = w.must(w.run(false, "", args...))
			for _, want := range []string{"Set " + github.AnchorVariable + " to your anchor", "Started the first build", "After repair:\nSetup: NO RULESET on main"} {
				if !strings.Contains(r.stdout, want) {
					t.Errorf("finishing lacks %q:\n%s", want, r.stdout)
				}
			}
			if again == "init" && !strings.Contains(r.stdout, "stopped before it finished: finishing it") {
				t.Errorf("init again:\n%s", r.stdout)
			}
			if rp.Variables[github.AnchorVariable] != anchor || len(rp.Dispatches) != 1 {
				t.Errorf("after finishing: variables %v, %d dispatches", rp.Variables, len(rp.Dispatches))
			}

			// Clean but for the warning; init again is a second
			// organisation, refused.
			w.gh.Lock()
			w.gh.Repos["tim/bunkhouse-bundles"].Files["bundle.json"] = []byte("{}")
			w.gh.Unlock()
			if r := w.must(w.run(false, "", "--check")); !strings.Contains(r.stdout, "Warning: NO RULESET") || strings.Contains(r.stdout, "- Drift") {
				t.Errorf("check after finishing:\n%s", r.stdout)
			}
			if r := w.run(false, "", "--yes", "--admin", "tim="+pub); r.code == 0 || !strings.Contains(r.stderr, "an anchor is configured") {
				t.Errorf("init after finishing: %s", r)
			}
		})
	}
}

// A development build's jobs install bunkhouse from its private source,
// with a read-only deploy key init adds there, a repository secret; --check reports it
// missing and --repair makes it again. A release sets none of it up.
func TestDevSource(t *testing.T) {
	for _, release := range []bool{false, true} {
		w := newWorld(t)
		if release {
			w.version = "1.2.3"
		}
		pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
		dir := filepath.Join(w.root, "policy")
		r := w.must(w.run(false, "", "--yes", "--admin", "tim="+pub, "--dir", dir))
		build := string(mustRead(t, filepath.Join(dir, github.BuildWorkflow)))
		keys := w.gh.DeployKeysOf("bunkhouse-dev", "bunkhouse")
		settings := string(mustRead(t, filepath.Join(w.config(), "bunkhouse", "setup", anchorRE.FindString(r.stdout)[5:19]+".json")))
		_, secret := w.gh.Open("tim", "bunkhouse-policy", "", github.DevSourceKeySecret)
		if release {
			if len(keys) != 0 || secret || strings.Contains(build, "GOPRIVATE") || strings.Contains(settings, "dev_source") || !strings.Contains(build, "BUNKHOUSE_VERSION: v1.2.3") {
				t.Errorf("a release: keys %+v, secret %v, settings\n%s\nbuild\n%s", keys, secret, settings, build)
			}
			continue
		}
		if len(keys) != 1 || keys[0].Title != github.DevSourceKeyTitle+"tim/bunkhouse-policy" || !keys[0].ReadOnly || !secret ||
			!strings.Contains(build, "GOPRIVATE: "+github.ModulePath) || !strings.Contains(settings, `"dev_source": "bunkhouse-dev/bunkhouse"`) ||
			!strings.Contains(string(mustRead(t, filepath.Join(dir, github.CheckWorkflow))), "secrets."+github.DevSourceKeySecret) {
			t.Errorf("a development build: keys %+v, secret %v, settings\n%s", keys, secret, settings)
		}
		for _, want := range []string{"install this development build from bunkhouse-dev/bunkhouse", "read-only deploy key on bunkhouse-dev/bunkhouse"} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("the output lacks %q:\n%s", want, r.stdout)
			}
		}
		if strings.Contains(r.stdout+r.stderr, "PRIVATE KEY") {
			t.Error("a private key was printed")
		}

		w.gh.Lock()
		w.gh.Repos["tim/bunkhouse-bundles"].Files["bundle.json"] = []byte("{}")
		w.gh.Repos["bunkhouse-dev/bunkhouse"].DeployKeys = nil
		w.gh.Unlock()
		if r := w.run(false, "", "--check"); r.code != 1 || !strings.Contains(r.stdout, "no deploy key on bunkhouse-dev/bunkhouse") {
			t.Errorf("check without the key: %s", r)
		}
		r = w.must(w.run(false, "", "--repair", "--yes"))
		if keys := w.gh.DeployKeysOf("bunkhouse-dev", "bunkhouse"); len(keys) != 1 || !strings.Contains(r.stdout, "After repair:\nNothing has drifted") {
			t.Errorf("repair: %+v\n%s", keys, r.stdout)
		}
	}
}
