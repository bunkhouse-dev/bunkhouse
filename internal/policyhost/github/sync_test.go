package github

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"

	"bunkhouse.io/internal/githubapp"
	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github/fakegithub"
)

// syncFile is the part of a workflow the tests read.
type syncFile struct {
	On struct {
		Schedule         []map[string]string `yaml:"schedule"`
		WorkflowDispatch struct {
			Inputs map[string]any `yaml:"inputs"`
		} `yaml:"workflow_dispatch"`
		Push        any `yaml:"push"`
		PullRequest any `yaml:"pull_request"`
	} `yaml:"on"`
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress bool   `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Permissions map[string]string `yaml:"permissions"`
	Jobs        map[string]struct {
		If          string `yaml:"if"`
		Environment string `yaml:"environment"`
		Steps       []struct {
			Name string            `yaml:"name"`
			Uses string            `yaml:"uses"`
			With map[string]any    `yaml:"with"`
			Env  map[string]string `yaml:"env"`
			Run  string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func parseWorkflow(t *testing.T, text []byte, job string) syncFile {
	t.Helper()
	var wf syncFile
	if err := yaml.Unmarshal(text, &wf); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if len(wf.Jobs[job].Steps) == 0 {
		t.Fatalf("no steps:\n%s", text)
	}
	return wf
}

func parseSync(t *testing.T, text []byte) syncFile { return parseWorkflow(t, text, "sync") }

// step returns the step of the job named name.
func (wf syncFile) step(job, name string) (env map[string]string, run string) {
	for _, st := range wf.Jobs[job].Steps {
		if st.Name == name {
			return st.Env, st.Run
		}
	}
	return nil, ""
}

// The sync workflow runs on a schedule and by hand, on the default branch
// alone, one at a time, in its own environment, and reads only its
// provider's credential, never the build job's secrets. With the job's own
// token it may write contents and start workflows; with the app its own
// token only reads, and the app's ID and key are its environment's.
func TestSyncWorkflow(t *testing.T) {
	for _, c := range []struct {
		directory, writer string
		want              []string
		not               string
	}{
		{"google", SyncWriterApp, []string{"BUNKHOUSE_GOOGLE_SUBJECT", "BUNKHOUSE_GOOGLE_WORKLOAD_PROVIDER", "BUNKHOUSE_GOOGLE_SERVICE_ACCOUNT", GoogleKeySecret, SyncAppIDVariable, SyncAppKeySecret}, "MICROSOFT"},
		{"microsoft", SyncWriterApp, []string{"BUNKHOUSE_MICROSOFT_CLIENT_ID", "BUNKHOUSE_MICROSOFT_CLIENT_SECRET", SyncAppIDVariable, SyncAppKeySecret}, "GOOGLE"},
		{"google", SyncWriterToken, []string{"BUNKHOUSE_GOOGLE_SUBJECT", GoogleKeySecret}, SyncAppKeySecret},
		{"microsoft", SyncWriterToken, []string{"BUNKHOUSE_MICROSOFT_CLIENT_ID"}, SyncAppKeySecret},
	} {
		t.Run(c.directory+" "+c.writer, func(t *testing.T) {
			text := syncWorkflow("trunk", SyncEnvironment, "v1.2.3", "", c.directory, c.writer)
			wf := parseSync(t, text)
			job := wf.Jobs["sync"]
			if len(wf.On.Schedule) != 1 || wf.On.WorkflowDispatch.Inputs["confirm_removals"] == nil || wf.On.Push != nil || wf.On.PullRequest != nil {
				t.Errorf("triggers: %+v", wf.On)
			}
			if wf.Concurrency.Group != "bunkhouse-sync" || wf.Concurrency.CancelInProgress {
				t.Errorf("concurrency: %+v", wf.Concurrency)
			}
			perms := map[string]string{"contents": "read", "actions": "read", "id-token": "write"}
			persist := false
			if c.writer == SyncWriterToken {
				perms = map[string]string{"contents": "write", "actions": "write", "id-token": "write"}
				persist = true
			}
			if !mapsEqual(wf.Permissions, perms) {
				t.Errorf("permissions: %v; want %v", wf.Permissions, perms)
			}
			if job.Environment != SyncEnvironment || job.If != "github.ref == 'refs/heads/trunk'" {
				t.Errorf("job: if %q, environment %q", job.If, job.Environment)
			}
			checkout := job.Steps[0]
			if !strings.HasPrefix(checkout.Uses, "actions/checkout@") || checkout.With["ssh-key"] != nil || checkout.With["token"] != nil || checkout.With["persist-credentials"] != persist || checkout.With["fetch-depth"] != 0 {
				t.Errorf("checkout: %+v", checkout)
			}
			env, run := wf.step("sync", "Sync people and groups")
			for _, name := range c.want {
				if env[name] == "" {
					t.Errorf("the sync step lacks %s: %v", name, env)
				}
			}
			if env["CONFIRM"] != "${{ github.event_name == 'workflow_dispatch' && inputs.confirm_removals || '' }}" || env["GH_TOKEN"] != "${{ github.token }}" {
				t.Errorf("the sync step's environment: %v", env)
			}
			if !strings.Contains(run, "--writer "+c.writer+" ") || strings.Contains(run, "${{") {
				t.Errorf("the sync step runs:\n%s", run)
			}
			_, wait := wf.step("sync", "Write the wait for publication")
			if !strings.Contains(wait, "--workflow bunkhouse-build.yml --branch trunk") || !strings.Contains(wait, "gh api") || strings.Contains(wait, "git fetch") || strings.Contains(wait, "${{") {
				t.Errorf("the wait:\n%s", wait)
			}
			for _, secret := range []string{BundleKeySecret, PublishKeySecret, c.not, "ssh-key"} {
				if strings.Contains(string(text), secret) {
					t.Errorf("the sync workflow reads %s:\n%s", secret, text)
				}
			}
		})
	}
	// Without environments, the job reads repository secrets, and says so.
	text := syncWorkflow("main", "", "v1.2.3", "", "google", SyncWriterApp)
	if wf := parseSync(t, text); wf.Jobs["sync"].Environment != "" || !strings.Contains(string(text), "NO ENVIRONMENT") {
		t.Errorf("without an environment:\n%s", text)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// browser stands in for the person in their browser: it follows the
// manifest flow from its start page, letting change change the manifest,
// and installs the app on repos.
func browser(f *fakegithub.Server, repos []string, change func(map[string]any)) func(string) error {
	form := regexp.MustCompile(`action="([^"]*)"><input type="hidden" name="manifest" value="([^"]*)"`)
	return func(start string) error {
		resp, err := http.Get(start)
		if err != nil {
			return err
		}
		page := readAll(resp)
		m := form.FindStringSubmatch(page)
		if m == nil {
			return fmt.Errorf("the start page has no form:\n%s", page)
		}
		manifest := html.UnescapeString(m[2])
		if change != nil {
			var v map[string]any
			json.Unmarshal([]byte(manifest), &v)
			change(v)
			b, _ := json.Marshal(v)
			manifest = string(b)
		}
		// Create the app: GitHub redirects to the local page, which
		// redirects to the page that installs it.
		resp, err = http.PostForm(html.UnescapeString(m[1]), url.Values{"manifest": {manifest}})
		if err != nil {
			return err
		}
		readAll(resp)
		slug, ok := strings.CutPrefix(resp.Request.URL.Path, "/apps/")
		slug, _, _ = strings.Cut(slug, "/")
		if !ok || resp.StatusCode != 200 {
			return fmt.Errorf("creating the app ended at %s, %d", resp.Request.URL, resp.StatusCode)
		}
		resp, err = http.PostForm(f.URL+"/apps/"+slug+"/installations", url.Values{"repository": repos})
		if err != nil {
			return err
		}
		if done := readAll(resp); !strings.Contains(done, "go back to the terminal") {
			return fmt.Errorf("installing ended with %d: %s", resp.StatusCode, done)
		}
		return nil
	}
}

func readAll(resp *http.Response) string {
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return b.String()
}

func syncConfig(f *fakegithub.Server, directory string) Config {
	c := config(f)
	c.Settings.Directory = directory
	c.Browser = browser(f, []string{"tim/policy"}, nil)
	c.AppTime = 20 * time.Second
	return c
}

// syncAppIs checks the sync job's app: the variables, its key where env
// says, and that the key gets a token for the policy repository.
func syncAppIs(t *testing.T, f *fakegithub.Server, env string) *fakegithub.App {
	t.Helper()
	rp := f.Repo("tim", "policy")
	id, _ := strconv.ParseInt(rp.Variables[SyncAppIDVariable], 10, 64)
	f.Lock()
	app := f.Apps[id]
	f.Unlock()
	if app == nil || rp.Variables[SyncAppBotVariable] != app.Slug+"[bot]" {
		t.Fatalf("variables %v; apps %v", rp.Variables, f.Apps)
	}
	pem, ok := f.Open("tim", "policy", env, SyncAppKeySecret)
	if !ok {
		t.Fatalf("no %s in %q", SyncAppKeySecret, env)
	}
	key, err := githubapp.ParseKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	a := &githubapp.App{ID: id, Key: key, API: f.URL}
	if _, err := a.RepoToken(context.Background(), "tim", "policy"); err != nil {
		t.Errorf("the app's token: %v", err)
	}
	return app
}

// rulesetsAre checks the policy repository's rulesets: init's, which the
// app alone bypasses, and the one that keeps the branch, which nobody does.
func rulesetsAre(t *testing.T, f *fakegithub.Server, appID int64) {
	t.Helper()
	f.Lock()
	defer f.Unlock()
	names := map[string]map[string]any{}
	for _, rs := range f.Repos["tim/policy"].Rulesets {
		names[rs["name"].(string)] = rs
	}
	main, keep := names[RulesetName], names[KeepRulesetName]
	if main == nil || keep == nil || len(names) != 2 {
		t.Fatalf("rulesets: %v", names)
	}
	bypass, _ := main["bypass_actors"].([]any)
	if len(bypass) != 1 || !sameBypass(bypass[0], appBypass(appID)) {
		t.Errorf("the ruleset's bypass: %v", main["bypass_actors"])
	}
	if b, _ := keep["bypass_actors"].([]any); len(b) != 0 {
		t.Errorf("the keep ruleset's bypass: %v", b)
	}
	var types []string
	for _, r := range keep["rules"].([]any) {
		types = append(types, r.(map[string]any)["type"].(string))
	}
	if slices.Sort(types); !slices.Equal(types, []string{"deletion", "non_fast_forward"}) {
		t.Errorf("the keep ruleset's rules: %v", types)
	}
}

func TestSyncAppSetUp(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	h := newHost(t, syncConfig(f, "google"))
	plan := strings.Join(h.Plan(), "\n")
	for _, w := range []string{SyncWorkflow, "Google Workspace", "GitHub App", "two clicks", KeepRulesetName} {
		if !strings.Contains(plan, w) {
			t.Errorf("the plan lacks %q:\n%s", w, plan)
		}
	}
	setUp(t, f, h, "bha1:anchor")
	if h.SyncWriter() != SyncWriterApp {
		t.Errorf("writer %q", h.SyncWriter())
	}
	app := syncAppIs(t, f, SyncEnvironment)
	if !mapsEqual(app.Permissions, map[string]string{"contents": "write", "metadata": "read"}) {
		t.Errorf("the app's permissions: %v", app.Permissions)
	}
	hook, _ := app.Manifest["hook_attributes"].(map[string]any)
	if app.Manifest["public"] != false || hook["active"] != false || len(app.Manifest["name"].(string)) > 34 {
		t.Errorf("the manifest: %v", app.Manifest)
	}
	rulesetsAre(t, f, app.ID)
	if wf := parseSync(t, h.Files()[SyncWorkflow]); wf.Permissions["contents"] != "read" {
		t.Errorf("the workflow is not the app's: %v", wf.Permissions)
	}
	rp := f.Repo("tim", "policy")
	env := rp.Envs[SyncEnvironment]
	if env == nil || !env.Custom || len(env.Policies) != 1 {
		t.Fatalf("the sync environment: %+v", env)
	}
	for _, b := range env.Policies {
		if b != (fakegithub.Policy{Name: "main", Type: "branch"}) {
			t.Errorf("branch policy %+v", b)
		}
	}
	// The bundle key is the build job's alone; nothing writes with a
	// deploy key on the policy repository.
	if _, ok := f.Open("tim", "policy", SyncEnvironment, BundleKeySecret); ok {
		t.Error("the sync environment holds the bundle key")
	}
	if _, ok := f.Open("tim", "policy", Environment, SyncAppKeySecret); ok {
		t.Error("the build environment holds the app's key")
	}
	if keys := f.DeployKeysOf("tim", "policy"); len(keys) != 0 {
		t.Errorf("deploy keys on the policy: %v", keys)
	}
	if build := string(h.Files()[BuildWorkflow]); !strings.Contains(build, "Check what the sync job changed") {
		t.Error("the build does not check the sync job's commits")
	}
	f.Accept("tim", "policy", "priya")
	if drifts, err := h.Inspect(ctx, want, now); err != nil || !slices.Equal(driftIDs(drifts), []string{DriftFirstPublish}) {
		t.Fatalf("after set-up: %v %v", drifts, err)
	}

	// The same team without an identity provider: its ruleset lets
	// nobody bypass it, and the sync job's pieces are not looked at.
	plain := newHost(t, config(f))
	drifts, err := plain.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Contains(ids, DriftRuleset) || slices.ContainsFunc(ids, func(id string) bool { return strings.HasPrefix(id, "sync") || id == DriftKeepRuleset }) {
		t.Errorf("without a directory: %v", ids)
	}
}

// An app installed beyond the policy repository, or with more
// permissions, is refused, and nothing of it is stored.
func TestSyncAppRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		repos  []string
		change func(map[string]any)
		want   string
	}{
		{"installed on two repositories", []string{"tim/policy", "tim/bundles"}, nil, "Only select repositories"},
		{"not installed on the policy", []string{"tim/bundles"}, nil, "not installed on tim/policy"},
		{"more permissions", []string{"tim/policy"}, func(m map[string]any) {
			m["default_permissions"].(map[string]any)["workflows"] = "write"
		}, "nothing else"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := fake(t)
			cfg := syncConfig(f, "microsoft")
			cfg.Browser = browser(f, c.repos, c.change)
			h := newHost(t, cfg)
			if err := h.Preflight(context.Background(), &ui{}); err != nil {
				t.Fatal(err)
			}
			_, err := h.Prepare(context.Background(), &ui{}, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "init --repair") {
				t.Fatalf("Prepare: %v", err)
			}
			rp := f.Repo("tim", "policy")
			if rp.Variables[SyncAppIDVariable] != "" {
				t.Error("the app was kept")
			}
			if _, ok := f.Open("tim", "policy", SyncEnvironment, SyncAppKeySecret); ok {
				t.Error("the app's key was kept")
			}
		})
	}
}

// Without a ruleset, the sync job pushes with its own token: no app, no
// stored credential, a workflow that may write contents; and when the
// plan allows a ruleset, repair makes the app before the ruleset that
// names it.
func TestSyncToken(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	f.Plans["tim"] = "free"
	c := syncConfig(f, "google")
	c.AllowUnprotected = true
	h := newHost(t, c)
	setUp(t, f, h, "bha1:anchor")
	if h.SyncWriter() != SyncWriterToken || len(f.Apps) != 0 {
		t.Fatalf("writer %q, %d apps", h.SyncWriter(), len(f.Apps))
	}
	if plan := strings.Join(h.Plan(), "\n"); !strings.Contains(plan, "GITHUB_TOKEN") || strings.Contains(plan, "GitHub App") {
		t.Errorf("the plan:\n%s", plan)
	}
	if wf := parseSync(t, h.Files()[SyncWorkflow]); wf.Permissions["contents"] != "write" {
		t.Errorf("the workflow's permissions: %v", wf.Permissions)
	}
	rp := f.Repo("tim", "policy")
	if len(rp.Rulesets) != 0 || rp.Variables[SyncAppIDVariable] != "" {
		t.Errorf("rulesets %v, variables %v", rp.Rulesets, rp.Variables)
	}
	f.Accept("tim", "policy", "priya")
	drifts, err := h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftNoRuleset, DriftFirstPublish}) {
		t.Fatalf("drifts: %v", ids)
	}

	// The plan is upgraded: repair makes the app, then the rulesets.
	f.Lock()
	f.Plans["tim"] = "pro"
	f.Unlock()
	if drifts, err = h.Inspect(ctx, want, now); err != nil {
		t.Fatal(err)
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	if h.SyncWriter() != SyncWriterApp {
		t.Fatalf("writer %q", h.SyncWriter())
	}
	app := syncAppIs(t, f, SyncEnvironment)
	rulesetsAre(t, f, app.ID)
	// The workflow is now the app's: the caller commits it.
	drifts, _ = h.Inspect(ctx, want, now)
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftFilePrefix + SyncWorkflow, DriftFirstPublish}) {
		t.Errorf("after repair: %v", ids)
	}
}

func TestSyncDriftAndRepair(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	h := newHost(t, syncConfig(f, "microsoft"))
	setUp(t, f, h, "bha1:anchor")
	f.Accept("tim", "policy", "priya")
	rp := f.Repo("tim", "policy")
	repairs := func(wantIDs ...string) {
		t.Helper()
		drifts, err := h.Inspect(ctx, want, now)
		if err != nil {
			t.Fatal(err)
		}
		if got := driftIDs(drifts); !slices.Equal(got, append(wantIDs, DriftFirstPublish)) {
			t.Fatalf("drifts %v; want %v", got, wantIDs)
		}
		if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
			t.Fatal(err)
		}
		if drifts, _ = h.Inspect(ctx, want, now); !slices.Equal(driftIDs(drifts), []string{DriftFirstPublish}) {
			t.Fatalf("after repair: %v", driftIDs(drifts))
		}
		rulesetsAre(t, f, syncAppIs(t, f, SyncEnvironment).ID)
	}
	first := syncAppIs(t, f, SyncEnvironment).ID

	// The app's key is gone: a new app, which the ruleset then names.
	f.Lock()
	delete(rp.Envs[SyncEnvironment].Secrets, SyncAppKeySecret)
	f.Unlock()
	repairs(DriftSyncApp)
	if syncAppIs(t, f, SyncEnvironment).ID == first {
		t.Error("the app was not made again")
	}

	// The ruleset that keeps the branch is gone.
	f.Lock()
	for id, rs := range rp.Rulesets {
		if rs["name"] == KeepRulesetName {
			delete(rp.Rulesets, id)
		}
	}
	f.Unlock()
	repairs(DriftKeepRuleset)

	// Someone may bypass the keep ruleset.
	f.Lock()
	for _, rs := range rp.Rulesets {
		if rs["name"] == KeepRulesetName {
			rs["bypass_actors"] = []any{map[string]any{"actor_id": float64(5), "actor_type": "RepositoryRole", "bypass_mode": "always"}}
		}
	}
	f.Unlock()
	repairs(DriftKeepRuleset)

	// The sync environment holds the bundle key.
	f.Lock()
	rp.Envs[SyncEnvironment].Secrets[BundleKeySecret] = "sealed"
	f.Unlock()
	repairs(DriftSyncBuildSecretPrefix + BundleKeySecret)

	// Any branch deploys to the sync environment.
	f.Lock()
	rp.Envs[SyncEnvironment].Policies = map[int64]fakegithub.Policy{}
	f.Unlock()
	repairs(DriftSyncEnvironment)

	// The ruleset lets nobody bypass it: the sync job cannot commit.
	f.Lock()
	for _, rs := range rp.Rulesets {
		if rs["name"] == RulesetName {
			rs["bypass_actors"] = []any{}
		}
	}
	f.Unlock()
	repairs(DriftRuleset)
}

// Without environments, the app's key is a repository secret.
func TestSyncNoEnvironment(t *testing.T) {
	f := fake(t)
	f.FreeWithoutEnvironments = true
	c := syncConfig(f, "google")
	c.NoEnvironment = true
	h := newHost(t, c)
	if err := h.Preflight(context.Background(), &ui{}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prepare(context.Background(), &ui{}, nil); err != nil {
		t.Fatal(err)
	}
	syncAppIs(t, f, "")
	if f.Repo("tim", "policy").Envs[SyncEnvironment] != nil {
		t.Error("an environment was made")
	}
	if wf := parseSync(t, h.Files()[SyncWorkflow]); wf.Jobs["sync"].Environment != "" {
		t.Errorf("the job's environment: %q", wf.Jobs["sync"].Environment)
	}
}

// Only the sync job's app, and only with an identity provider.
func TestBypassProblem(t *testing.T) {
	app := map[string]any{"actor_id": float64(42), "actor_type": "Integration", "bypass_mode": "always"}
	other := map[string]any{"actor_id": float64(43), "actor_type": "Integration", "bypass_mode": "always"}
	role := map[string]any{"actor_id": float64(5), "actor_type": "RepositoryRole", "bypass_mode": "always"}
	viaPull := map[string]any{"actor_id": float64(42), "actor_type": "Integration", "bypass_mode": "pull_request"}
	keys := map[string]any{"actor_id": nil, "actor_type": "DeployKey", "bypass_mode": "always"}
	with := []any{appBypass(42)}
	for _, c := range []struct {
		have, want []any
		problem    bool
	}{
		{nil, nil, false},
		{[]any{app}, nil, true},
		{[]any{role}, nil, true},
		{[]any{app}, with, false},
		{nil, with, true},
		{[]any{other}, with, true},
		{[]any{app, role}, with, true},
		{[]any{app, keys}, with, true},
		{[]any{viaPull}, with, true},
	} {
		if got := bypassProblem(c.have, c.want); (got != "") != c.problem {
			t.Errorf("bypassProblem(%v, %v) = %q", c.have, c.want, got)
		}
	}
	// strengthen puts the wanted bypass back, and nothing else.
	f := fake(t)
	h := newHost(t, syncConfig(f, "google"))
	h.app = syncApp{ID: 42, Slug: "s"}
	want := h.wantRuleset()
	have := want
	have.BypassActors = []any{role}
	if got := strengthen(have, want); len(got.BypassActors) != 1 || !sameBypass(got.BypassActors[0], app) {
		t.Errorf("strengthen: %v", got.BypassActors)
	}
}

// For an organisation, the app is made under the organisation, and
// installed on its policy repository.
func TestSyncAppOrganisation(t *testing.T) {
	f := fake(t)
	f.Orgs["acme"] = true
	f.Plans["acme"] = "team"
	c := syncConfig(f, "google")
	c.Owner = "acme"
	c.Browser = browser(f, []string{"acme/policy"}, nil)
	h := newHost(t, c)
	ctx := context.Background()
	if err := h.Preflight(ctx, &ui{}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prepare(ctx, &ui{}, nil); err != nil {
		t.Fatal(err)
	}
	if f.CallCount("POST /organizations/acme/settings/apps/new") != 1 {
		t.Errorf("calls: %v", f.Calls)
	}
	id, _ := strconv.ParseInt(f.Repo("acme", "policy").Variables[SyncAppIDVariable], 10, 64)
	f.Lock()
	app := f.Apps[id]
	f.Unlock()
	if app == nil || app.Owner != "acme" {
		t.Errorf("the app: %+v", app)
	}
}
