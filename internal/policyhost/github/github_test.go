package github

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github/fakegithub"
)

const adminToken = "gho_admin"

// ui records what was said.
type ui struct {
	said []string
	// no answers every Confirm with no; asked counts the questions.
	no    bool
	asked int
}

func (u *ui) Say(format string, args ...any)     { u.said = append(u.said, fmt.Sprintf(format, args...)) }
func (u *ui) Confirm(string, bool) (bool, error) { u.asked++; return !u.no, nil }
func (u *ui) text() string                       { return strings.Join(u.said, "\n") }

// fake starts a fake GitHub with tim, on a paid plan.
func fake(t *testing.T) *fakegithub.Server {
	t.Helper()
	f := fakegithub.New()
	t.Cleanup(f.Close)
	f.Tokens[adminToken] = &fakegithub.Token{Login: "tim", Scopes: []string{"repo", "workflow", "read:org"}}
	f.Plans["tim"] = "pro"
	f.Keys["tim"] = []string{"ssh-ed25519 AAAA tim"}
	f.Keys["priya"] = []string{"ssh-ed25519 AAAA priya"}
	return f
}

func config(f *fakegithub.Server) Config {
	return Config{
		API: f.URL, Token: adminToken, Repo: "policy", PublishRepo: "bundles",
		Settings: policyhost.Settings{Branch: "main", Approvals: 1, Mergers: []string{"tim", "priya"},
			CodeOwners: []string{"tim", "priya"}, BunkhouseVersion: "v0.1.0"},
		Wait: time.Millisecond,
	}
}

func newHost(t *testing.T, c Config) *Host {
	t.Helper()
	h, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// setUp runs Preflight, Prepare, a stand-in for the push, and Finish.
func setUp(t *testing.T, f *fakegithub.Server, h *Host, anchor string) (ed25519.PrivateKey, *policyhost.Publishing) {
	t.Helper()
	ctx := context.Background()
	u := &ui{}
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	p, err := h.Prepare(ctx, u, key)
	if err != nil {
		t.Fatalf("Prepare: %v\n%s", err, u.text())
	}
	push(f, h)
	if err := h.Finish(ctx, u, anchor); err != nil {
		t.Fatalf("Finish: %v\n%s", err, u.text())
	}
	return key, p
}

// push puts the host's files on the policy repository's main branch, as
// the first push would.
func push(f *fakegithub.Server, h *Host) {
	f.Lock()
	defer f.Unlock()
	rp := f.Repos["tim/policy"]
	for p, data := range h.Files() {
		rp.Files[p] = data
		rp.Commits[p]++
	}
	rp.Files["admins.yaml"] = []byte("schema: 1\n")
}

func TestSetUp(t *testing.T) {
	f := fake(t)
	h := newHost(t, config(f))
	key, p := setUp(t, f, h, "bha1:anchor")

	for _, name := range []string{"policy", "bundles"} {
		if rp := f.Repo("tim", name); rp == nil || !rp.Private {
			t.Fatalf("%s: %+v", name, rp)
		}
	}
	rp := f.Repo("tim", "policy")
	if rp.WorkflowPermission != "read" || rp.CanApprove {
		t.Errorf("Actions token: %s, approve %v", rp.WorkflowPermission, rp.CanApprove)
	}
	env := rp.Envs[Environment]
	if env == nil || !env.Custom || env.Protected || len(env.Policies) != 1 {
		t.Fatalf("environment: %+v", env)
	}
	for _, b := range env.Policies {
		if b != (fakegithub.Policy{Name: "main", Type: "branch"}) {
			t.Errorf("branch policy %+v", b)
		}
	}
	// The secrets open with the environment's key, as GitHub opens them.
	if got, ok := f.Open("tim", "policy", Environment, BundleKeySecret); !ok || string(got) != base64.StdEncoding.EncodeToString(key.Seed()) {
		t.Errorf("the bundle key secret: %q, %v", got, ok)
	}
	writeKeyIs(t, f, Environment)
	const location = "github-ssh:tim/bundles/bundle.json@main"
	if env.Variables[PublishVariable] != location || rp.Variables[AnchorVariable] != "bha1:anchor" {
		t.Errorf("variables: %v %v", env.Variables, rp.Variables)
	}
	if p.Location != location || p.FetchURL != "github:tim/bundles" {
		t.Errorf("publishing: %+v", p)
	}
	if len(rp.Rulesets) != 1 {
		t.Fatalf("%d rulesets", len(rp.Rulesets))
	}
	if !rp.Invited["priya"] || rp.Invited["tim"] {
		t.Errorf("invitations: %v", rp.Invited)
	}
	if len(rp.Dispatches) != 1 || rp.Dispatches[0]["workflow"] != "bunkhouse-build.yml" ||
		rp.Dispatches[0]["inputs"].(map[string]any)["mode"] != "first-publish" || rp.Dispatches[0]["ref"] != "main" {
		t.Errorf("dispatches: %v", rp.Dispatches)
	}

	// Nothing drifts, once priya accepts.
	f.Accept("tim", "policy", "priya")
	drifts, err := h.Inspect(context.Background(), policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	// The first build was started but has not published yet.
	if len(drifts) != 1 || drifts[0].ID != DriftFirstPublish {
		t.Errorf("drift after set-up: %+v", drifts)
	}
}

// Running every step again changes nothing that is right.
func TestSetUpTwice(t *testing.T) {
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:anchor")
	posts := f.CallCount("POST ")
	f.Lock()
	f.Repos["tim/bundles"].Files[BundleFile] = []byte("{}")
	f.Repos["tim/bundles"].Commits[BundleFile] = 1
	f.Unlock()

	ctx := context.Background()
	u := &ui{}
	h2 := newHost(t, config(f))
	if _, err := h2.Prepare(ctx, u, nil); err != nil {
		t.Fatal(err)
	}
	if err := h2.Finish(ctx, u, "bha1:anchor"); err != nil {
		t.Fatal(err)
	}
	rp := f.Repo("tim", "policy")
	if len(rp.Rulesets) != 1 || len(rp.Envs[Environment].Policies) != 1 || len(rp.Dispatches) != 1 {
		t.Errorf("a second run added: %d rulesets, %d branch policies, %d dispatches", len(rp.Rulesets), len(rp.Envs[Environment].Policies), len(rp.Dispatches))
	}
	// The only new POSTs are the two branch policies: Prepare puts the
	// one no branch matches in place of the branch's until Finish has
	// protected the branch again, and Finish puts the branch's back. No
	// repository, ruleset, variable or dispatch was made again.
	if got := f.CallCount("POST "); got != posts+2 || f.CallCount("POST /repos/tim/policy/environments/publish/deployment-branch-policies") != 4 {
		t.Errorf("%d POSTs on the second run, after %d", got-posts, posts)
	}
}

func TestOrganisation(t *testing.T) {
	f := fake(t)
	f.Orgs["acme"] = true
	f.Plans["acme"] = "team"
	c := config(f)
	c.Owner = "acme"
	h := newHost(t, c)
	ctx := context.Background()
	u := &ui{}
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prepare(ctx, u, nil); err != nil {
		t.Fatal(err)
	}
	if f.Repo("acme", "policy") == nil || f.CallCount("POST /orgs/acme/repos") != 2 {
		t.Errorf("calls: %v", f.Calls)
	}

	c.Owner = "nobody"
	if err := newHost(t, c).Preflight(ctx, u); err == nil || !strings.Contains(err.Error(), "neither") {
		t.Errorf("an unknown owner: %v", err)
	}
}

func TestPreflightRefuses(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		set  func(f *fakegithub.Server)
		want string
	}{
		"a public policy repository": {func(f *fakegithub.Server) {
			f.AddRepo(fakegithub.NewRepo("tim", "policy", false))
		}, "public"},
		"a public publishing repository": {func(f *fakegithub.Server) {
			f.AddRepo(fakegithub.NewRepo("tim", "bundles", false))
		}, "public"},
		"a token without the workflow scope": {func(f *fakegithub.Server) {
			f.Tokens[adminToken].Scopes = []string{"repo"}
		}, "workflow"},
		"a token GitHub refuses": {func(f *fakegithub.Server) { delete(f.Tokens, adminToken) }, "does not accept"},
		"a policy repository with commits": {func(f *fakegithub.Server) {
			r := fakegithub.NewRepo("tim", "policy", true)
			r.Files["README.md"] = []byte("x")
			f.AddRepo(r)
		}, "has commits"},
		"a bundle published already": {func(f *fakegithub.Server) {
			r := fakegithub.NewRepo("tim", "bundles", true)
			r.Files[BundleFile] = []byte("{}")
			f.AddRepo(r)
		}, "holds a bundle.json"},
		"a repository of someone else": {func(f *fakegithub.Server) {
			r := fakegithub.NewRepo("tim", "policy", true)
			f.AddRepo(r)
			f.Tokens[adminToken].Login = "eve"
			f.Plans["eve"] = "pro"
		}, "neither"},
	} {
		t.Run(name, func(t *testing.T) {
			f := fake(t)
			tc.set(f)
			c := config(f)
			c.Owner = "tim"
			err := newHost(t, c).Preflight(ctx, &ui{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error with %q", err, tc.want)
			}
			if f.CallCount("POST ") != 0 {
				t.Error("Preflight created something")
			}
		})
	}
}

// GitHub's answers, not the plan's name, say what it refuses: on GitHub
// Free, rulesets, and environments where it refuses those too. Without
// --allow-unprotected and a terminal, Prepare stops there and says so.
func TestPlanRefused(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		noEnvironments, allow bool
		wantRuleset, wantEnv  bool
		wantErr               string
	}{
		"rulesets refused":                  {wantErr: "refuses a ruleset for"},
		"rulesets and environments refused": {noEnvironments: true, wantErr: "refuses a ruleset and an environment"},
		"rulesets refused, allowed":         {allow: true, wantRuleset: true},
		"both refused, allowed":             {noEnvironments: true, allow: true, wantRuleset: true, wantEnv: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := fake(t)
			f.Plans["tim"] = "free"
			f.FreeWithoutEnvironments = tc.noEnvironments
			c := config(f)
			c.AllowUnprotected = tc.allow
			h := newHost(t, c)
			u := &ui{}
			if err := h.Preflight(ctx, u); err != nil {
				t.Fatalf("Preflight looked at the plan: %v", err)
			}
			_, err := h.Prepare(ctx, u, nil)
			if tc.wantErr != "" {
				if !errors.Is(err, ErrPlan) || !strings.Contains(err.Error(), "--allow-unprotected") || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("got %v, want ErrPlan, %q and the option", err, tc.wantErr)
				}
				if keys := f.DeployKeysOf("tim", "bundles"); len(keys) != 0 {
					t.Errorf("a deploy key was made before the question: %+v", keys)
				}
				return
			}
			if err != nil || h.NoRuleset() != tc.wantRuleset || h.NoEnvironment() != tc.wantEnv {
				t.Errorf("Prepare: %v, no ruleset %v, no environment %v", err, h.NoRuleset(), h.NoEnvironment())
			}
		})
	}
}

// GitHub Free, as GitHub has it: no ruleset for a private repository, and
// the environment with its branch policy and secrets. The person says what
// to do once; the secrets stay limited to the default branch's build job;
// --check says what is open each time, and --repair adds the ruleset once
// GitHub allows it.
func TestGitHubFree(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}

	// Refused when the person says no, before any secret or key is made.
	f := fake(t)
	f.Plans["tim"] = "free"
	c := config(f)
	c.Interactive = true
	u := &ui{no: true}
	h := newHost(t, c)
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prepare(ctx, u, nil); err == nil || !strings.Contains(err.Error(), "stopped") || u.asked != 1 {
		t.Errorf("answered no: %v, asked %d", err, u.asked)
	}
	for _, said := range []string{"refuses a ruleset for the private repository tim/policy", "without a review", "are in the publish environment", "can read the bundle key", "Signatures still guard"} {
		if !strings.Contains(u.text(), said) {
			t.Errorf("what is left open lacks %q:\n%s", said, u.text())
		}
	}
	if strings.Contains(u.text(), "repository secrets") {
		t.Errorf("the environment is said to be missing:\n%s", u.text())
	}
	if len(f.DeployKeysOf("tim", "bundles")) != 0 {
		t.Error("a deploy key was made")
	}

	// Accepted: the environment holds the secrets; there is no ruleset.
	var changes int
	c.OnChange = func() error { changes++; return nil }
	h = newHost(t, c)
	u = &ui{}
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	key, _ := setUp(t, f, h, "bha1:anchor")
	if !h.NoRuleset() || h.NoEnvironment() || h.Reviewed() || changes != 1 {
		t.Errorf("no ruleset %v, no environment %v, reviewed %v, %d changes", h.NoRuleset(), h.NoEnvironment(), h.Reviewed(), changes)
	}
	rp := f.Repo("tim", "policy")
	if env := rp.Envs[Environment]; len(rp.Rulesets) != 0 || env == nil || !env.Custom || len(env.Policies) != 1 {
		t.Errorf("%d rulesets, environment %+v", len(rp.Rulesets), env)
	}
	if got, ok := f.Open("tim", "policy", Environment, BundleKeySecret); !ok || string(got) != base64.StdEncoding.EncodeToString(key.Seed()) {
		t.Errorf("the bundle key secret: %q, %v", got, ok)
	}
	writeKeyIs(t, f, Environment)
	if rp.Variables[AnchorVariable] != "bha1:anchor" || len(rp.Dispatches) != 1 {
		t.Errorf("variables %v, %d dispatches", rp.Variables, len(rp.Dispatches))
	}
	if plan := strings.Join(h.Plan(), "\n"); !strings.Contains(plan, "NO RULESET on main") || !strings.Contains(plan, "the Actions environment publish") {
		t.Errorf("the plan:\n%s", plan)
	}
	if build := string(h.Files()[BuildWorkflow]); !strings.Contains(build, "environment: publish") {
		t.Errorf("the build workflow:\n%s", build)
	}

	// --check says so each time; repair cannot change the plan.
	f.Accept("tim", "policy", "priya")
	drifts, err := h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftNoRuleset, DriftFirstPublish}) || !drifts[0].Warning || drifts[0].Repairable ||
		!strings.Contains(drifts[0].Problem, "push to main without a review") || !strings.Contains(drifts[0].Problem, "are in the publish environment") {
		t.Errorf("without a ruleset: %+v", drifts)
	}

	// The plan is upgraded: repair makes the ruleset.
	f.Lock()
	f.Plans["tim"] = "pro"
	f.Unlock()
	if drifts, err = h.Inspect(ctx, want, now); err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftNoRuleset, DriftFirstPublish}) || drifts[0].Warning || !drifts[0].Repairable {
		t.Errorf("after the upgrade: %+v", drifts)
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	if h.NoRuleset() || !h.Reviewed() || changes != 2 || len(f.Repo("tim", "policy").Rulesets) != 1 {
		t.Errorf("repair: no ruleset %v, %d changes, %d rulesets", h.NoRuleset(), changes, len(f.Repo("tim", "policy").Rulesets))
	}
	if drifts, _ = h.Inspect(ctx, want, now); !slices.Equal(driftIDs(drifts), []string{DriftFirstPublish}) {
		t.Errorf("at the end: %v", driftIDs(drifts))
	}
}

// Where GitHub refuses environments too: the secrets are the repository's,
// --check warns of both, --repair asks GitHub again each time, and moves to
// the environment once GitHub allows it.
func TestNoEnvironment(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	f.Plans["tim"] = "free"
	f.FreeWithoutEnvironments = true
	c := config(f)
	c.AllowUnprotected = true
	var changes int
	c.OnChange = func() error { changes++; return nil }
	h := newHost(t, c)
	key, _ := setUp(t, f, h, "bha1:anchor")
	rp := f.Repo("tim", "policy")
	if !h.NoRuleset() || !h.NoEnvironment() || len(rp.Envs) != 0 || len(rp.Rulesets) != 0 {
		t.Fatalf("no ruleset %v, no environment %v, %d environments, %d rulesets", h.NoRuleset(), h.NoEnvironment(), len(rp.Envs), len(rp.Rulesets))
	}
	if got, ok := f.Open("tim", "policy", "", BundleKeySecret); !ok || string(got) != base64.StdEncoding.EncodeToString(key.Seed()) {
		t.Errorf("the bundle key secret: %q, %v", got, ok)
	}
	writeKeyIs(t, f, "")
	if rp.Variables[PublishVariable] != h.Location() || rp.Variables[AnchorVariable] != "bha1:anchor" || len(rp.Dispatches) != 1 {
		t.Errorf("variables %v, %d dispatches", rp.Variables, len(rp.Dispatches))
	}
	build := string(h.Files()[BuildWorkflow])
	if strings.Contains(build, "environment:") || !strings.Contains(build, "NO ENVIRONMENT") {
		t.Errorf("the build workflow:\n%s", build)
	}

	f.Accept("tim", "policy", "priya")
	drifts, err := h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftNoEnvironment, DriftNoRuleset, DriftFirstPublish}) ||
		!drifts[0].Warning || !drifts[0].Repairable || !drifts[1].Warning || drifts[1].Repairable || !strings.Contains(drifts[1].Problem, "are repository secrets") {
		t.Errorf("without either: %+v", drifts)
	}
	// Repair asks GitHub again, and changes nothing while it refuses.
	u := &ui{}
	if err := h.Repair(ctx, u, drifts, want); err != nil || !h.NoEnvironment() || changes != 1 || !strings.Contains(u.text(), "still refuses the publish environment") {
		t.Errorf("repair while refused: %v, %d changes\n%s", err, changes, u.text())
	}

	// The plan is upgraded: repair makes the environment and the ruleset.
	f.Lock()
	f.Plans["tim"] = "pro"
	f.Unlock()
	if drifts, err = h.Inspect(ctx, want, now); err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftNoEnvironment, DriftNoRuleset, DriftFirstPublish}) || drifts[1].Warning || !drifts[1].Repairable {
		t.Errorf("after the upgrade: %+v", drifts)
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	rp = f.Repo("tim", "policy")
	if h.NoEnvironment() || h.NoRuleset() || changes != 3 || len(rp.Rulesets) != 1 || rp.Envs[Environment] == nil || rp.Envs[Environment].Variables[PublishVariable] != h.Location() {
		t.Errorf("repair: %v %v, %d changes, %d rulesets, environment %+v", h.NoEnvironment(), h.NoRuleset(), changes, len(rp.Rulesets), rp.Envs[Environment])
	}

	// Left: the build workflow, by pull request; the secrets, out of the
	// repository's reach.
	if drifts, err = h.Inspect(ctx, want, now); err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{DriftRepoSecretPrefix + BundleKeySecret, DriftRepoSecretPrefix + PublishKeySecret, DriftFilePrefix + BuildWorkflow, DriftFirstPublish}
	if ids := driftIDs(drifts); !slices.Equal(ids, wantIDs) {
		t.Errorf("after the environment:\n got %v\nwant %v", ids, wantIDs)
	}
	for _, d := range drifts {
		if d.ID == DriftRepoSecretPrefix+BundleKeySecret && (d.Repairable || !strings.Contains(d.Fix, "replace the bundle key")) {
			t.Errorf("the bundle key: %+v", d)
		}
	}
	u = &ui{}
	if err := h.Repair(ctx, u, drifts, want); err != nil {
		t.Fatalf("%v\n%s", err, u.text())
	}
	// A new write key, in the environment; the old one is gone from the
	// repository's secrets and from the deploy keys.
	writeKeyIs(t, f, Environment)
	if _, ok := f.Open("tim", "policy", "", PublishKeySecret); ok {
		t.Error("the build job's deploy key is still a repository secret")
	}
	if _, ok := f.Open("tim", "policy", "", BundleKeySecret); !ok {
		t.Error("the bundle key the build still needs was deleted")
	}
	if drifts, err = h.Inspect(ctx, want, now); err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftRepoSecretPrefix + BundleKeySecret, DriftFilePrefix + BuildWorkflow, DriftFirstPublish}) {
		t.Errorf("at the end: %v", ids)
	}
}

// The first trial on GitHub Free: GitHub allowed what Prepare asked, and
// refused the ruleset in Finish, which stopped before the anchor and the
// first build. --check says so, and --repair, once the person goes on
// without a ruleset, finishes every step Finish did not reach.
func TestRulesetRefusedInFinish(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	c := config(f)
	h := newHost(t, c)
	u := &ui{}
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := h.Prepare(ctx, u, key); err != nil {
		t.Fatal(err)
	}
	push(f, h)
	f.Lock()
	f.Plans["tim"] = "free"
	f.Unlock()
	err := h.Finish(ctx, u, "bha1:anchor")
	if !errors.Is(err, ErrPlan) || !strings.Contains(err.Error(), "--allow-unprotected") {
		t.Fatalf("Finish: %v", err)
	}
	rp := f.Repo("tim", "policy")
	if rp.Variables[AnchorVariable] != "" || len(rp.Dispatches) != 0 {
		t.Fatalf("Finish went on: %v, %d dispatches", rp.Variables, len(rp.Dispatches))
	}

	// --check: what is not protected, and what was not reached.
	f.Accept("tim", "policy", "priya")
	h = newHost(t, c)
	drifts, err := h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	// The branch was not protected, so it deploys to nothing and nobody
	// was invited.
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftEnvironment, DriftAnchorMissing, DriftRuleset, DriftMergerPrefix + "priya", DriftFirstPublish}) {
		t.Errorf("after the stop: %v", ids)
	}
	for _, d := range drifts {
		if !d.Repairable {
			t.Errorf("%s is not repairable", d.ID)
		}
	}
	// --repair with --yes and without --allow-unprotected stops, naming it.
	if err := h.Repair(ctx, &ui{}, drifts, want); err == nil || !strings.Contains(err.Error(), "--allow-unprotected") {
		t.Errorf("repair without the option: %v", err)
	}
	// With it, everything is finished.
	c.AllowUnprotected = true
	var changes int
	c.OnChange = func() error { changes++; return nil }
	h = newHost(t, c)
	if drifts, err = h.Inspect(ctx, want, now); err != nil {
		t.Fatal(err)
	}
	u = &ui{}
	if err := h.Repair(ctx, u, drifts, want); err != nil {
		t.Fatalf("%v\n%s", err, u.text())
	}
	rp = f.Repo("tim", "policy")
	if !h.NoRuleset() || changes != 1 || rp.Variables[AnchorVariable] != "bha1:anchor" || len(rp.Dispatches) != 1 {
		t.Errorf("repair: no ruleset %v, %d changes, variables %v, %d dispatches\n%s", h.NoRuleset(), changes, rp.Variables, len(rp.Dispatches), u.text())
	}
	f.Accept("tim", "policy", "priya")
	if drifts, _ = h.Inspect(ctx, want, now); !slices.Equal(driftIDs(drifts), []string{DriftNoRuleset, DriftFirstPublish}) || !drifts[0].Warning {
		t.Errorf("after repair: %+v", drifts)
	}
}

func TestDriftAndRepair(t *testing.T) {
	f := fake(t)
	c := config(f)
	h := newHost(t, c)
	setUp(t, f, h, "")
	f.Accept("tim", "policy", "priya")
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

	// Without an anchor, the environment, the anchor and the first build
	// are left.
	drifts, err := h.Inspect(ctx, policyhost.Want{MachinesRead: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftEnvironment, DriftAnchorMissing, DriftRuleset, DriftFirstPublish}) {
		t.Errorf("before co-signing: %v", ids)
	}
	for _, d := range drifts {
		if d.Repairable {
			t.Errorf("%s is repairable with no anchor", d.ID)
		}
	}

	// Someone weakens everything.
	f.Lock()
	rp := f.Repos["tim/policy"]
	rp.Private = false
	f.Repos["tim/bundles"].Private = false
	rp.WorkflowPermission = "write"
	rp.Envs[Environment].Policies[999] = fakegithub.Policy{Name: "*", Type: "branch"}
	delete(rp.Envs[Environment].Secrets, PublishKeySecret)
	rp.Envs[Environment].Variables[PublishVariable] = "github:eve/bundles/bundle.json"
	for _, rs := range rp.Rulesets {
		rs["rules"] = []any{map[string]any{"type": "deletion"}}
	}
	rp.Files[CheckWorkflow] = []byte("name: nothing\n")
	delete(rp.Files, CodeOwners)
	rp.Collaborators = map[string]string{}
	f.Unlock()

	drifts, err = h.Inspect(ctx, policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}, now)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{DriftRepoPublic, DriftPublishPublic, DriftActionsToken, DriftEnvironment, DriftPublishKeySecret,
		DriftPublishVariable, DriftAnchorMissing, DriftRuleset, DriftMergerPrefix + "priya",
		DriftFilePrefix + CodeOwners, DriftFilePrefix + CheckWorkflow, DriftFirstPublish}
	if ids := driftIDs(drifts); !slices.Equal(ids, want) {
		t.Errorf("drift:\n got %v\nwant %v", ids, want)
	}
	for _, d := range drifts {
		if d.Problem == "" || d.Fix == "" {
			t.Errorf("%s says nothing: %+v", d.ID, d)
		}
	}

	u := &ui{}
	if err := h.Repair(ctx, u, drifts, policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}); err != nil {
		t.Fatalf("Repair: %v\n%s", err, u.text())
	}
	writeKeyIs(t, f, Environment)
	f.Accept("tim", "policy", "priya")
	drifts, err = h.Inspect(ctx, policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}, now)
	if err != nil {
		t.Fatal(err)
	}
	// The files go back through a pull request; the first build was
	// started and has not published yet.
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftFilePrefix + CodeOwners, DriftFilePrefix + CheckWorkflow, DriftFirstPublish}) {
		t.Errorf("after repair: %v", ids)
	}
	if len(f.Repo("tim", "policy").Dispatches) != 1 {
		t.Error("repair did not start the first build")
	}

	// A bundle that was published and is gone is an incident, not a
	// repair. An anchor that differs is a warning.
	f.Lock()
	f.Repos["tim/bundles"].Commits[BundleFile] = 3
	f.Unlock()
	drifts, _ = h.Inspect(ctx, policyhost.Want{MachinesRead: true, Anchor: "bha1:other"}, now)
	var missing, differs *policyhost.Drift
	for i := range drifts {
		switch drifts[i].ID {
		case DriftBundleMissing:
			missing = &drifts[i]
		case DriftAnchorDiffers:
			differs = &drifts[i]
		}
	}
	if missing == nil || missing.Repairable || !strings.Contains(missing.Fix, "recover") {
		t.Errorf("a lost bundle: %+v", missing)
	}
	if differs == nil || !differs.Warning || differs.Repairable {
		t.Errorf("another anchor: %+v", differs)
	}
}

func TestTeamOfOne(t *testing.T) {
	f := fake(t)
	c := config(f)
	c.Settings.Approvals, c.Settings.Mergers, c.Settings.CodeOwners = 0, []string{"tim"}, []string{"tim"}
	h := newHost(t, c)
	setUp(t, f, h, "bha1:anchor")
	rp := f.Repo("tim", "policy")
	for _, rs := range rp.Rulesets {
		for _, r := range rs["rules"].([]any) {
			m := r.(map[string]any)
			if m["type"] == "pull_request" {
				p := m["parameters"].(map[string]any)
				if p["required_approving_review_count"] != float64(0) || p["require_code_owner_review"] != false {
					t.Errorf("a team of one's pull request rule: %v", p)
				}
			}
		}
	}
	if len(rp.Invited) != 0 {
		t.Errorf("invited %v", rp.Invited)
	}
	if co := string(h.Files()[CodeOwners]); !strings.Contains(co, "/admins.yaml @tim\n") || !strings.Contains(co, "\n/requests/ @tim\n") {
		t.Errorf("CODEOWNERS:\n%s", h.Files()[CodeOwners])
	}
}

func TestSeal(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Seal(base64.StdEncoding.EncodeToString(pub[:]), []byte("the secret"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(sealed)
	if got, ok := box.OpenAnonymous(nil, raw, pub, priv); !ok || string(got) != "the secret" {
		t.Errorf("opened %q, %v", got, ok)
	}
	if _, err := Seal("c2hvcnQ=", []byte("x")); err == nil {
		t.Error("sealed for a short key")
	}
}

func TestFindToken(t *testing.T) {
	ctx := context.Background()
	found := func(string) (string, error) { return "/usr/bin/gh", nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	gh := func(context.Context, string, ...string) (string, error) { return "gho_fromgh\n", nil }
	loggedOut := func(context.Context, string, ...string) (string, error) { return "", errors.New("exit 1") }
	env := func(v string) func(string) string { return func(string) string { return v } }

	if tok, src, err := FindToken(ctx, found, gh, env("ghp_env")); tok != "gho_fromgh" || src != FromGH || err != nil {
		t.Errorf("with gh: %q %q %v", tok, src, err)
	}
	if tok, src, _ := FindToken(ctx, found, loggedOut, env("ghp_env")); tok != "ghp_env" || src != FromEnv {
		t.Errorf("gh logged out: %q %q", tok, src)
	}
	if tok, src, _ := FindToken(ctx, missing, gh, env("ghp_env")); tok != "ghp_env" || src != FromEnv {
		t.Errorf("no gh: %q %q", tok, src)
	}
	if _, _, err := FindToken(ctx, missing, gh, env("")); err == nil {
		t.Error("no token found nothing and said nothing")
	}
}

func TestNewRefuses(t *testing.T) {
	f := fake(t)
	for name, change := range map[string]func(*Config){
		"one repository for both":   func(c *Config) { c.PublishRepo = "Policy" },
		"a branch that is not one":  func(c *Config) { c.Settings.Branch = "a b" },
		"a version that is not one": func(c *Config) { c.Settings.BunkhouseVersion = "v1\nrun: x" },
		"a handle that is not one":  func(c *Config) { c.Settings.Mergers = []string{"-x"} },
		"too many approvals":        func(c *Config) { c.Settings.Approvals = 11 },
		"no token":                  func(c *Config) { c.Token = "" },
		"a publishing branch":       func(c *Config) { c.PublishBranch = "-x" },
	} {
		c := config(f)
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRemote(t *testing.T) {
	h := newHost(t, Config{API: "https://api.github.com", Token: "gho_x", Owner: "acme", Repo: "policy", PublishRepo: "bundles",
		Settings: policyhost.Settings{Branch: "main", BunkhouseVersion: "v1.0.0"}})
	r := h.Remote()
	if r.URL != "https://github.com/acme/policy.git" {
		t.Errorf("URL %s", r.URL)
	}
	env := strings.Join(r.Env, "\n")
	if !strings.Contains(env, "http.https://github.com/.extraHeader") || strings.Contains(env, "gho_x") {
		t.Errorf("env:\n%s", env)
	}
	ghe := newHost(t, Config{API: "https://ghe.example/api/v3", Token: "x", Owner: "acme", Repo: "policy", PublishRepo: "bundles",
		Settings: policyhost.Settings{Branch: "main", BunkhouseVersion: "v1.0.0"}})
	if ghe.Remote().URL != "https://ghe.example/acme/policy.git" {
		t.Errorf("GHE URL %s", ghe.Remote().URL)
	}
}

func driftIDs(drifts []policyhost.Drift) []string {
	var ids []string
	for _, d := range drifts {
		ids = append(ids, d.ID)
	}
	return ids
}

func TestAccounts(t *testing.T) {
	f := fake(t)
	ctx := context.Background()
	if login, err := Login(ctx, f.URL, adminToken, nil); login != "tim" || err != nil {
		t.Errorf("Login: %q %v", login, err)
	}
	if _, err := Login(ctx, f.URL, "nope", nil); err == nil {
		t.Error("Login with a bad token")
	}
	if keys, err := UserKeys(ctx, f.URL, adminToken, nil, "priya"); err != nil || !slices.Equal(keys, []string{"ssh-ed25519 AAAA priya"}) {
		t.Errorf("UserKeys: %v %v", keys, err)
	}
	if _, err := UserKeys(ctx, f.URL, adminToken, nil, "nobody"); err == nil || !strings.Contains(err.Error(), "no account") {
		t.Errorf("UserKeys of nobody: %v", err)
	}
}

// Propose opens a pull request into the default branch, and finds it again
// when asked a second time.
func TestPropose(t *testing.T) {
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:x")
	if !h.Reviewed() {
		t.Error("the protected setup is not reviewed")
	}
	ctx := context.Background()
	if _, err := h.Propose(ctx, "bunkhouse/add-sarah", "Add sarah", "body"); err == nil {
		t.Error("proposed a branch that was not pushed")
	}
	f.Lock()
	f.Repos["tim/policy"].Heads = []string{"bunkhouse/add-sarah"}
	f.Unlock()
	link, err := h.Propose(ctx, "bunkhouse/add-sarah", "Add sarah", "body")
	if err != nil || link != "https://github.com/tim/policy/pull/1" {
		t.Fatalf("Propose: %q %v", link, err)
	}
	again, err := h.Propose(ctx, "bunkhouse/add-sarah", "Add sarah", "body")
	if err != nil || again != link {
		t.Errorf("again: %q %v", again, err)
	}
	if p := f.Repo("tim", "policy").Pulls; len(p) != 1 || p[0].Base != "main" || p[0].Title != "Add sarah" {
		t.Errorf("pulls %+v", p)
	}
}

// PullRequest reads one pull request by its number: its branch and the
// commit it is at, its base, its state, and whether its branch is in the
// policy repository or in a fork, which may be gone.
func TestPullRequest(t *testing.T) {
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:x")
	const sha = "0123456789abcdef0123456789abcdef01234567"
	f.Lock()
	f.Repos["tim/policy"].Pulls = []*fakegithub.Pull{
		{Number: 1, Title: "Add sarah", Head: "bunkhouse/add-sarah", Base: "main", State: "open", SHA: sha},
		{Number: 2, Title: "From a fork", Head: "main", Base: "main", State: "open", SHA: sha, Fork: "mallory/policy"},
		{Number: 3, Title: "From a fork that is gone", Head: "x", Base: "main", State: "open", SHA: sha, Fork: "gone"},
		{Number: 4, Title: "Merged", Head: "bunkhouse/old", Base: "main", State: "closed", Merged: true, SHA: sha},
		{Number: 5, Title: "Into another branch", Head: "bunkhouse/y", Base: "dev", State: "closed", SHA: sha},
	}
	f.Unlock()
	ctx := context.Background()
	for _, want := range []policyhost.PullRequest{
		{Number: 1, Title: "Add sarah", Link: "https://github.com/tim/policy/pull/1", Branch: "bunkhouse/add-sarah", Head: sha, Base: "main", Open: true, HeadRepo: "tim/policy"},
		{Number: 2, Title: "From a fork", Link: "https://github.com/tim/policy/pull/2", Branch: "main", Head: sha, Base: "main", Open: true, Fork: true, HeadRepo: "mallory/policy"},
		{Number: 3, Title: "From a fork that is gone", Link: "https://github.com/tim/policy/pull/3", Branch: "x", Head: sha, Base: "main", Open: true, Fork: true},
		{Number: 4, Title: "Merged", Link: "https://github.com/tim/policy/pull/4", Branch: "bunkhouse/old", Head: sha, Base: "main", Merged: true, HeadRepo: "tim/policy"},
		{Number: 5, Title: "Into another branch", Link: "https://github.com/tim/policy/pull/5", Branch: "bunkhouse/y", Head: sha, Base: "dev", HeadRepo: "tim/policy"},
	} {
		got, err := h.PullRequest(ctx, want.Number)
		if err != nil || *got != want {
			t.Errorf("pull request %d: %+v %v\nwant %+v", want.Number, got, err, want)
		}
	}
	if _, err := h.PullRequest(ctx, 9); err == nil || !strings.Contains(err.Error(), "tim/policy has no pull request 9") {
		t.Errorf("a pull request that is not there: %v", err)
	}
	if _, err := h.PullRequest(ctx, 0); err == nil {
		t.Error("pull request 0 was asked for")
	}
	f.Lock()
	f.Repos["tim/policy"].Pulls[0].Fork = "mallory/policy"
	f.Unlock()
	if p, err := h.Proposals(ctx); err != nil || len(p) != 0 {
		t.Errorf("proposals: %+v %v", p, err)
	}
	f.Lock()
	f.Repos["tim/policy"].Pulls[0].Fork = ""
	f.Unlock()
	if p, err := h.Proposals(ctx); err != nil || len(p) != 1 || p[0].Number != 1 || p[0].Branch != "bunkhouse/add-sarah" {
		t.Errorf("proposals: %+v %v", p, err)
	}
}

// Decline leaves its comment on the pull request and closes it, unmerged;
// a merged one it cannot close, and says so.
func TestDecline(t *testing.T) {
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:x")
	f.Lock()
	f.Repos["tim/policy"].Pulls = []*fakegithub.Pull{
		{Number: 1, Title: "omar asks for admin on prod for 4h: fix the disk", Head: "bunkhouse/request-omar-prod", Base: "main", State: "open", SHA: "abc"},
		{Number: 2, Title: "Merged", Head: "bunkhouse/old", Base: "main", State: "closed", Merged: true, SHA: "abc"},
	}
	f.Unlock()
	ctx := context.Background()
	if err := h.Decline(ctx, 1, "Turned down: not this week."); err != nil {
		t.Fatal(err)
	}
	f.Lock()
	p := *f.Repos["tim/policy"].Pulls[0]
	f.Unlock()
	if p.State != "closed" || p.Merged || len(p.Comments) != 1 || p.Comments[0] != "Turned down: not this week." {
		t.Errorf("pull request 1: %+v", p)
	}
	if err := h.Decline(ctx, 2, "no"); err == nil {
		t.Error("a merged pull request was closed")
	}
	if err := h.Decline(ctx, 9, "no"); err == nil {
		t.Error("a pull request that is not there was closed")
	}
}

// RepoOfRemote takes github.com's SSH and HTTPS URLs and nothing else.
func TestRepoOfRemote(t *testing.T) {
	for _, u := range []string{
		"git@github.com:tim/policy.git", "git@github.com:tim/policy", "ssh://git@github.com/tim/policy.git",
		"https://github.com/tim/policy.git", "https://github.com/tim/policy", "https://github.com/tim/policy/",
		"https://jlee@github.com/tim/policy.git", "https://GitHub.com/tim/policy.git",
	} {
		if owner, repo, ok := RepoOfRemote(u); !ok || owner != "tim" || repo != "policy" {
			t.Errorf("%s: %q %q %v", u, owner, repo, ok)
		}
	}
	for _, u := range []string{
		"", "/srv/git/policy.git", "file:///srv/git/policy.git", "git@gitlab.com:tim/policy.git",
		"https://github.example.com/tim/policy.git", "http://github.com/tim/policy.git", "git://github.com/tim/policy.git",
		"ssh://root@github.com/tim/policy.git", "https://github.com/tim", "https://github.com/tim/policy/tree/main",
		"https://github.com/-tim/policy.git", "git@github.com:tim/policy.git.git", "https://github.com/tim/policy.git?x=1",
	} {
		if owner, repo, ok := RepoOfRemote(u); ok {
			t.Errorf("%s: %q %q", u, owner, repo)
		}
	}
}

// PullRequests reads a repository's pull requests with nothing but its
// name and a token.
func TestPullRequestsReader(t *testing.T) {
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:x")
	f.Lock()
	f.Repos["tim/policy"].Pulls = []*fakegithub.Pull{{Number: 1, Title: "Add sarah", Head: "bunkhouse/add-sarah", Base: "main", State: "open", SHA: "abc"}}
	f.Unlock()
	r, err := NewPullRequests(Config{API: f.URL, Token: adminToken, Owner: "tim", Repo: "policy"})
	if err != nil {
		t.Fatal(err)
	}
	if r.String() != "the GitHub repository tim/policy" {
		t.Errorf("String: %q", r.String())
	}
	if p, err := r.PullRequest(context.Background(), 1); err != nil || p.Branch != "bunkhouse/add-sarah" || p.Fork || p.HeadRepo != "tim/policy" {
		t.Errorf("PullRequest: %+v %v", p, err)
	}
	for _, c := range []Config{{API: f.URL, Owner: "tim", Repo: "policy"}, {API: f.URL, Token: "t", Repo: "policy"}, {API: f.URL, Token: "t", Owner: "tim", Repo: ".."}, {API: "ftp://x", Token: "t", Owner: "tim", Repo: "policy"}} {
		if _, err := NewPullRequests(c); err == nil {
			t.Errorf("NewPullRequests(%+v) took it", c)
		}
	}
}

// writeKeyIs checks that the build job's secret, in the environment or in
// the repository's secrets when env is "", is an OpenSSH private key whose
// public half is the one deploy key with write access on tim/bundles.
func writeKeyIs(t *testing.T, f *fakegithub.Server, env string) {
	t.Helper()
	secret, ok := f.Open("tim", "policy", env, PublishKeySecret)
	if !ok {
		t.Fatalf("no %s in %q", PublishKeySecret, env)
	}
	signer, err := ssh.ParsePrivateKey(secret)
	if err != nil || !strings.HasPrefix(string(secret), "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Fatalf("the secret is not an OpenSSH private key: %v", err)
	}
	var writers []fakegithub.DeployKey
	for _, k := range f.DeployKeysOf("tim", "bundles") {
		if !k.ReadOnly {
			writers = append(writers, k)
		}
	}
	if len(writers) != 1 || writers[0].Title != WriteKeyTitle || writers[0].Key != keyOf(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) {
		t.Errorf("deploy keys with write access: %+v", writers)
	}
}

// fetchKey makes a machine's fetch key, as bunkhoused enroll prints it.
func fetchKey(t *testing.T, name string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " bunkhouse " + name
}

func machineKeys(f *fakegithub.Server) map[string]string {
	out := map[string]string{}
	for _, k := range f.DeployKeysOf("tim", "bundles") {
		if k.ReadOnly {
			out[k.Title] = k.Key
		}
	}
	return out
}

// Each machine reads the bundle with a read-only deploy key of its own.
func TestMachineKeys(t *testing.T) {
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:anchor")
	f.Accept("tim", "policy", "priya")
	ctx := context.Background()
	gpu1, gpu2 := fetchKey(t, "gpu-1"), fetchKey(t, "gpu-2")

	if _, err := h.RegisterMachine(ctx, "gpu-1", "", ""); err != nil || len(machineKeys(f)) != 0 {
		t.Errorf("no fetch key: %v %v", err, machineKeys(f))
	}
	if _, err := h.RegisterMachine(ctx, "gpu-1", gpu1, ""); err != nil {
		t.Fatal(err)
	}
	posts := f.CallCount("POST ")
	if _, err := h.RegisterMachine(ctx, "gpu-1", gpu1, gpu1); err != nil || f.CallCount("POST ") != posts {
		t.Errorf("registered again: %v, %d POSTs", err, f.CallCount("POST ")-posts)
	}
	if got := machineKeys(f); len(got) != 1 || got["bunkhouse gpu-1"] != keyOf(gpu1) {
		t.Errorf("keys %v", got)
	}
	if _, err := h.RegisterMachine(ctx, "gpu-2", gpu1, ""); err == nil || !strings.Contains(err.Error(), `"bunkhouse gpu-1"`) {
		t.Errorf("gpu-1's key for gpu-2: %v", err)
	}
	if _, err := h.RegisterMachine(ctx, "gpu-2", "ssh-ed25519 AAAA", ""); err == nil {
		t.Error("a key that is not one")
	}
	// Enrolled again: the new key replaces the old one, found by the key.
	again := fetchKey(t, "gpu-1")
	if stale, err := h.RegisterMachine(ctx, "gpu-1", again, gpu1); err != nil || len(stale) != 0 {
		t.Fatalf("%v %v", err, stale)
	}
	if got := machineKeys(f); len(got) != 1 || got["bunkhouse gpu-1"] != keyOf(again) {
		t.Errorf("after enrolling again: %v", got)
	}
	// A key under the machine's title that is not its key is no key of
	// the machine's: it is not taken for the old one and deleted, nor for
	// the new one. It is reported as stale, and Inspect reports it below.
	impostor := fetchKey(t, "gpu-1")
	f.Lock()
	f.Repos["tim/bundles"].DeployKeys = append(f.Repos["tim/bundles"].DeployKeys,
		&fakegithub.DeployKey{ID: 9003, Title: "bunkhouse gpu-1", Key: keyOf(impostor), ReadOnly: true})
	f.Unlock()
	stale, err := h.RegisterMachine(ctx, "gpu-1", again, gpu1)
	if err != nil || len(stale) != 1 || !strings.Contains(stale[0], "(id 9003)") || !strings.Contains(stale[0], "is not its fetch key") {
		t.Errorf("a stranger's key under gpu-1's title: %v %q", err, stale)
	}
	if n := len(f.DeployKeysOf("tim", "bundles")); n != 3 {
		t.Errorf("%d deploy keys, want the write key, gpu-1's and the stale one", n)
	}
	if drifts, err := h.Inspect(ctx, policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor", Machines: []policyhost.Machine{{Name: "gpu-1", FetchKey: again}}}, time.Now()); err != nil {
		t.Fatal(err)
	} else if i := slices.Index(driftIDs(drifts), DriftExtraKeyPrefix+"9003"); i < 0 || !strings.Contains(drifts[i].Problem, "stale key") || !drifts[i].Repairable {
		t.Errorf("Inspect: %+v", drifts)
	}
	f.Lock()
	f.Repos["tim/bundles"].DeployKeys = slices.DeleteFunc(f.Repos["tim/bundles"].DeployKeys, func(k *fakegithub.DeployKey) bool { return k.ID == 9003 })
	f.Unlock()
	if _, err := h.RegisterMachine(ctx, "gpu-2", gpu2, ""); err != nil {
		t.Fatal(err)
	}

	// The keys agree with the accepted policy: nothing drifts but the
	// first build.
	machines := []policyhost.Machine{{Name: "gpu-1", FetchKey: again}, {Name: "gpu-2", FetchKey: gpu2}, {Name: "dev-1"}}
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor", Machines: machines}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	drifts, err := h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftFirstPublish}) {
		t.Errorf("in agreement: %v", ids)
	}

	// Removed: the key goes.
	if err := h.UnregisterMachine(ctx, "gpu-2", gpu2); err != nil {
		t.Fatal(err)
	}
	if got := machineKeys(f); len(got) != 1 || got["bunkhouse gpu-2"] != "" {
		t.Errorf("after removing gpu-2: %v", got)
	}

	// Drift: gpu-2's key is missing, a key that is no machine's reads the
	// bundle, another key can write, and the build job's key is gone.
	stray := fetchKey(t, "old")
	f.Lock()
	rp := f.Repos["tim/bundles"]
	var writeID int64
	for _, k := range rp.DeployKeys {
		if !k.ReadOnly {
			writeID = k.ID
		}
	}
	rp.DeployKeys = append(rp.DeployKeys,
		&fakegithub.DeployKey{ID: 9001, Title: "bunkhouse old", Key: keyOf(stray), ReadOnly: true},
		&fakegithub.DeployKey{ID: 9002, Title: "laptop", Key: keyOf(fetchKey(t, "x")), ReadOnly: false})
	rp.DeployKeys = slices.DeleteFunc(rp.DeployKeys, func(k *fakegithub.DeployKey) bool { return k.ID == writeID })
	f.Unlock()
	drifts, err = h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{DriftExtraWriteKeyPrefix + "9002", DriftWriteKey, DriftExtraKeyPrefix + "9001", DriftMachineKeyPrefix + "gpu-2", DriftFirstPublish}
	if ids := driftIDs(drifts); !slices.Equal(ids, wantIDs) {
		t.Errorf("drift:\n got %v\nwant %v", ids, wantIDs)
	}
	for _, d := range drifts[:4] {
		if !d.Repairable || d.Warning || d.Problem == "" || d.Fix == "" {
			t.Errorf("%+v", d)
		}
	}
	u := &ui{}
	if err := h.Repair(ctx, u, drifts, want); err != nil {
		t.Fatalf("%v\n%s", err, u.text())
	}
	writeKeyIs(t, f, Environment)
	if got := machineKeys(f); len(got) != 2 || got["bunkhouse gpu-1"] != keyOf(again) || got["bunkhouse gpu-2"] != keyOf(gpu2) {
		t.Errorf("after repair: %v", got)
	}
	if drifts, _ = h.Inspect(ctx, want, now); !slices.Equal(driftIDs(drifts), []string{DriftFirstPublish}) {
		t.Errorf("after repair: %v", driftIDs(drifts))
	}
	for _, s := range u.said {
		if strings.Contains(s, "PRIVATE KEY") {
			t.Errorf("a private key was said: %s", s)
		}
	}
}

// sourceKeys are the deploy keys on the Bunkhouse source titled for the
// policy repository tim/policy.
func sourceKeys(f *fakegithub.Server, owner, repo string) []fakegithub.DeployKey {
	var out []fakegithub.DeployKey
	for _, k := range f.DeployKeysOf(owner, repo) {
		if k.Title == DevSourceKeyTitle+"tim/policy" {
			out = append(out, k)
		}
	}
	return out
}

// A development build: the build job gets a read-only deploy key of its
// own on the Bunkhouse source, its private half only in the build job's
// secret, and the build workflow installs with it. --check reports the key
// missing or more than one, and --repair makes it again; a release setup
// that holds the secret is told so, and repair deletes it.
func TestDevSource(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	f.AddRepo(fakegithub.NewRepo("tim", "bunkhouse", true))
	c := config(f)
	c.DevSource = "tim/bunkhouse"
	c.Settings.BunkhouseVersion = "main"
	h := newHost(t, c)
	u := &ui{}
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	if plan := strings.Join(h.Plan(), "\n"); !strings.Contains(plan, "read-only deploy key on tim/bunkhouse") {
		t.Errorf("the plan:\n%s", plan)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := h.Prepare(ctx, u, key); err != nil {
		t.Fatal(err)
	}
	push(f, h)
	if err := h.Finish(ctx, u, "bha1:anchor"); err != nil {
		t.Fatal(err)
	}
	devKeyIs(t, f)
	for _, wf := range []string{BuildWorkflow, CheckWorkflow} {
		if text := string(h.Files()[wf]); !strings.Contains(text, "GOPRIVATE: "+ModulePath) || !strings.Contains(text, "url.ssh://git@github.com/tim/bunkhouse.insteadOf") {
			t.Errorf("%s:\n%s", wf, text)
		}
	}
	if strings.Contains(u.text(), "PRIVATE KEY") {
		t.Errorf("a private key was said:\n%s", u.text())
	}
	f.Accept("tim", "policy", "priya")
	if drifts, err := h.Inspect(ctx, want, now); err != nil || !slices.Equal(driftIDs(drifts), []string{DriftFirstPublish}) {
		t.Fatalf("after set-up: %v %v", driftIDs(drifts), err)
	}

	// Missing: repair makes it again.
	f.Lock()
	f.Repos["tim/bunkhouse"].DeployKeys = nil
	f.Unlock()
	drifts, _ := h.Inspect(ctx, want, now)
	if !slices.Equal(driftIDs(drifts), []string{DriftDevSourceKey, DriftFirstPublish}) || !drifts[0].Repairable {
		t.Fatalf("without the key: %+v", drifts)
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	devKeyIs(t, f)

	// Extra: a second key of that title, with write access.
	f.Lock()
	f.Repos["tim/bunkhouse"].DeployKeys = append(f.Repos["tim/bunkhouse"].DeployKeys,
		&fakegithub.DeployKey{ID: 9100, Title: DevSourceKeyTitle + "tim/policy", Key: keyOf(fetchKey(t, "x"))})
	f.Unlock()
	drifts, _ = h.Inspect(ctx, want, now)
	if !slices.Equal(driftIDs(drifts), []string{DriftExtraDevSourceKey, DriftFirstPublish}) {
		t.Fatalf("with another key: %+v", drifts)
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	devKeyIs(t, f)
	if drifts, _ = h.Inspect(ctx, want, now); !slices.Equal(driftIDs(drifts), []string{DriftFirstPublish}) {
		t.Errorf("after repair: %v", driftIDs(drifts))
	}

	// A copy in the environment is extra: only the repository's is the
	// jobs'.
	f.Lock()
	f.Repos["tim/policy"].Envs[Environment].Secrets[DevSourceKeySecret] = f.Repos["tim/policy"].Secrets.Secrets[DevSourceKeySecret]
	f.Unlock()
	drifts, _ = h.Inspect(ctx, want, now)
	if !slices.Equal(driftIDs(drifts), []string{DriftExtraDevSourceKey, DriftFirstPublish}) {
		t.Fatalf("with a copy in the environment: %+v", drifts)
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	devKeyIs(t, f)
	if drifts, _ = h.Inspect(ctx, want, now); !slices.Equal(driftIDs(drifts), []string{DriftFirstPublish}) {
		t.Errorf("after repair: %v", driftIDs(drifts))
	}

	// A release setup holds no source key: the secret is extra.
	rc := config(f)
	release := newHost(t, rc)
	drifts, _ = release.Inspect(ctx, want, now)
	if !slices.Contains(driftIDs(drifts), DriftExtraDevSourceKey) {
		t.Fatalf("a release with the secret: %v", driftIDs(drifts))
	}
	if err := release.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Open("tim", "policy", "", DevSourceKeySecret); ok {
		t.Error("the secret is still there")
	}
	if drifts, _ = release.Inspect(ctx, want, now); slices.Contains(driftIDs(drifts), DriftExtraDevSourceKey) {
		t.Errorf("after repair: %v", driftIDs(drifts))
	}
}

// The source key is a repository secret with or without an environment:
// moving to the environment leaves it where it is.
func TestDevSourceNoEnvironment(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	f.AddRepo(fakegithub.NewRepo("tim", "bunkhouse", true))
	f.Plans["tim"] = "free"
	f.FreeWithoutEnvironments = true
	c := config(f)
	c.DevSource, c.AllowUnprotected = "tim/bunkhouse", true
	h := newHost(t, c)
	setUp(t, f, h, "bha1:anchor")
	devKeyIs(t, f)
	f.Accept("tim", "policy", "priya")
	f.Lock()
	f.Plans["tim"] = "pro"
	f.Unlock()
	drifts, _ := h.Inspect(ctx, want, now)
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	drifts, _ = h.Inspect(ctx, want, now)
	for _, id := range driftIDs(drifts) {
		if strings.Contains(id, "dev-source") || id == DriftRepoSecretPrefix+DevSourceKeySecret {
			t.Errorf("after the environment: %v", driftIDs(drifts))
		}
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	devKeyIs(t, f)
}

// Preflight refuses a source the token cannot see or does not administer.
func TestDevSourceRefused(t *testing.T) {
	ctx := context.Background()
	for source, wantErr := range map[string]string{
		"nobody/bunkhouse": "not a repository your token can see",
		"eve/bunkhouse":    "you are not an admin of eve/bunkhouse",
	} {
		f := fake(t)
		r := fakegithub.NewRepo("eve", "bunkhouse", true)
		r.Collaborators["tim"] = "read"
		f.AddRepo(r)
		c := config(f)
		c.DevSource = source
		if err := newHost(t, c).Preflight(ctx, &ui{}); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%s: %v", source, err)
		}
	}
	c := config(fake(t))
	c.DevSource = "not a source"
	if _, err := New(c); err == nil {
		t.Error("New took a source that is not OWNER/REPO")
	}
}

// devKeyIs checks that the jobs' source secret, a repository secret and
// nowhere else, is an OpenSSH private key whose public half is the one
// read-only deploy key of its title on tim/bunkhouse.
func devKeyIs(t *testing.T, f *fakegithub.Server) {
	t.Helper()
	secret, ok := f.Open("tim", "policy", "", DevSourceKeySecret)
	if !ok {
		t.Fatalf("no repository secret %s", DevSourceKeySecret)
	}
	if _, ok := f.Open("tim", "policy", Environment, DevSourceKeySecret); ok {
		t.Errorf("the %s environment holds %s", Environment, DevSourceKeySecret)
	}
	signer, err := ssh.ParsePrivateKey(secret)
	if err != nil {
		t.Fatalf("the secret is not an OpenSSH private key: %v", err)
	}
	keys := sourceKeys(f, "tim", "bunkhouse")
	if len(keys) != 1 || !keys[0].ReadOnly || keys[0].Key != keyOf(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) {
		t.Errorf("source deploy keys: %+v", keys)
	}
}

// A development build whose setup names no source installs from the
// module's own repository when that is private or out of the token's
// sight, and as a release would when it is public. A source the setup
// names stays.
func TestAdoptDevSource(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name                   string
		private, member, adopt bool
		named                  string
	}{
		{name: "private", private: true, member: true, adopt: true},
		{name: "unseen", private: true, adopt: true},
		{name: "public", member: true},
		{name: "named", private: true, member: true, named: "tim/bunkhouse"},
	} {
		f := fake(t)
		owner, repo, _ := strings.Cut(ModuleSource(), "/")
		f.Orgs[owner] = tc.member
		f.AddRepo(fakegithub.NewRepo(owner, repo, tc.private))
		c := config(f)
		c.DevSource = tc.named
		h := newHost(t, c)
		adopted, err := h.AdoptDevSource(ctx)
		want := tc.named
		if tc.adopt {
			want = ModuleSource()
		}
		build := string(h.Files()[BuildWorkflow])
		if err != nil || adopted != tc.adopt || h.DevSource() != want || strings.Contains(build, "GOPRIVATE") != (want != "") {
			t.Errorf("%s: adopted %v, %v, source %q", tc.name, adopted, err, h.DevSource())
		}
	}
}
