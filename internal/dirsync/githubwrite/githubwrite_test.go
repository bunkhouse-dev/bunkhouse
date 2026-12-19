package githubwrite_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/dirsync/githubwrite"
	"bunkhouse.io/internal/githubapp"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/policyhost/github/fakegithub"
)

func fake(t *testing.T) (*fakegithub.Server, *fakegithub.Repo) {
	f := fakegithub.New()
	t.Cleanup(f.Close)
	rp := fakegithub.NewRepo("acme", "bunkhouse-policy", true)
	rp.Files = map[string][]byte{"README.md": []byte("x")}
	f.AddRepo(rp)
	return f, rp
}

// The build workflow the token way dispatches is the one init writes.
func TestBuildWorkflowName(t *testing.T) {
	if !strings.HasSuffix(github.BuildWorkflow, "/"+githubwrite.BuildWorkflow) {
		t.Errorf("init writes %s; the sync job dispatches %s", github.BuildWorkflow, githubwrite.BuildWorkflow)
	}
}

// The token way dispatches the build on the branch, naming the commit the
// push followed; the job's GITHUB_TOKEN carries actions: write.
func TestTokenDispatches(t *testing.T) {
	f, rp := fake(t)
	f.Tokens["ghs_job"] = &fakegithub.Token{Login: "github-actions[bot]", Repos: []string{"acme/bunkhouse-policy"},
		Perms: map[string]string{"contents": "write", "actions": "write"}}
	w := &githubwrite.Token{API: f.URL, Repo: "acme/bunkhouse-policy", Branch: rp.DefaultBranch, Token: "ghs_job"}
	if env, err := w.GitEnv(context.Background()); err != nil || env != nil {
		t.Errorf("GitEnv: %v, %v; the token checkout set up is used", env, err)
	}
	if err := w.Pushed(context.Background(), "abc123", "def456"); err != nil {
		t.Fatal(err)
	}
	if len(rp.Dispatches) != 1 {
		t.Fatalf("dispatches: %v", rp.Dispatches)
	}
	d := rp.Dispatches[0]
	inputs, _ := d["inputs"].(map[string]any)
	if d["workflow"] != githubwrite.BuildWorkflow || d["ref"] != rp.DefaultBranch || inputs[githubwrite.SyncBaseInput] != "abc123" {
		t.Errorf("dispatch: %v", d)
	}
	// Without actions: write, GitHub refuses, and the job says so.
	f.Tokens["ghs_job"].Perms = map[string]string{"contents": "write"}
	if err := w.Pushed(context.Background(), "abc123", "def456"); err == nil || !strings.Contains(err.Error(), "starting the build workflow") {
		t.Errorf("without actions: write: %v", err)
	}
	if !strings.Contains(w.Refused(), "bunkhouse init --repair") {
		t.Errorf("Refused: %s", w.Refused())
	}
}

// The app way mints a token for the policy repository alone, with
// contents: write, keeps it while it is good, and hands it to git.
func TestAppToken(t *testing.T) {
	f, _ := fake(t)
	app, pem := f.AddApp("acme", "bunkhouse-sync-acme", map[string]string{"contents": "write", "metadata": "read"}, "acme/bunkhouse-policy")
	key, err := githubapp.ParseKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	w := &githubwrite.App{App: &githubapp.App{ID: app.ID, Key: key, API: f.URL}, Owner: "acme", Repo: "bunkhouse-policy"}
	env, err := w.GitEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	issued := f.IssuedTokens()
	if len(issued) != 1 || len(issued[0].Repos) != 1 || !strings.EqualFold(issued[0].Repos[0], "acme/bunkhouse-policy") ||
		len(issued[0].Permissions) != 1 || issued[0].Permissions["contents"] != "write" {
		t.Fatalf("issued: %+v", issued)
	}
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + issued[0].Token))
	want := []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.https://github.com/.extraheader", "GIT_CONFIG_VALUE_0=AUTHORIZATION: basic " + basic}
	if strings.Join(env, "\n") != strings.Join(want, "\n") {
		t.Errorf("env:\n%s", strings.Join(env, "\n"))
	}
	// A second call reuses the token.
	if _, err := w.GitEnv(context.Background()); err != nil || len(f.IssuedTokens()) != 1 {
		t.Errorf("a second token: %v, %d issued", err, len(f.IssuedTokens()))
	}
	if err := w.Pushed(context.Background(), "a", "b"); err != nil {
		t.Error(err)
	}
}

// An app that is not installed on the repository is told plainly, with the
// init step that fixes it; so is a key that is not the app's.
func TestAppFailures(t *testing.T) {
	f, _ := fake(t)
	app, pem := f.AddApp("acme", "bunkhouse-sync-acme", map[string]string{"contents": "write", "metadata": "read"})
	key, _ := githubapp.ParseKey(pem)
	w := &githubwrite.App{App: &githubapp.App{ID: app.ID, Key: key, API: f.URL}, Owner: "acme", Repo: "bunkhouse-policy"}
	_, err := w.GitEnv(context.Background())
	if !errors.Is(err, githubapp.ErrNotInstalled) || !strings.Contains(err.Error(), "bunkhouse init --repair") {
		t.Errorf("not installed: %v", err)
	}
	other, otherPEM := f.AddApp("acme", "other", map[string]string{"contents": "write"}, "acme/bunkhouse-policy")
	_ = other
	otherKey, _ := githubapp.ParseKey(otherPEM)
	w.App.Key = otherKey
	if _, err := w.GitEnv(context.Background()); err == nil {
		t.Error("a JWT signed with another app's key was taken")
	}
}

// The JWT is what GitHub asks for: iat a minute back, exp nine ahead.
func TestJWT(t *testing.T) {
	f, _ := fake(t)
	app, pem := f.AddApp("acme", "x", map[string]string{"contents": "write"}, "acme/bunkhouse-policy")
	key, _ := githubapp.ParseKey(pem)
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	a := &githubapp.App{ID: app.ID, Key: key, API: f.URL, Now: func() time.Time { return now }}
	jwt, err := a.JWT()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jwt, ".")
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	for _, want := range []string{`"iat":` + itoa(now.Unix()-60), `"exp":` + itoa(now.Unix()+540), `"iss":"` + itoa(app.ID) + `"`} {
		if !strings.Contains(string(claims), want) {
			t.Errorf("claims %s lack %s", claims, want)
		}
	}
	// The fake checks exp against the real clock: a JWT from the past fails.
	if _, err := a.Installation(context.Background(), "acme", "bunkhouse-policy"); err == nil {
		t.Error("an expired JWT was taken")
	}
	if _, err := githubapp.ParseKey([]byte("not pem")); err == nil {
		t.Error("ParseKey took junk")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
