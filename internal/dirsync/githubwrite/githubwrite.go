// Package githubwrite is how the sync job writes to a policy repository on
// GitHub (C1, "sync.yaml": the job commits to the default branch). It has
// two ways, and bunkhouse init picks one:
//
//   - Token: the job's own GITHUB_TOKEN, for a default branch with no
//     pull-request rule. A push with it starts no workflow, so after each
//     push the job dispatches the build workflow, naming the commit the push
//     followed.
//   - App: a GitHub App of the team's own, on the bypass list of the
//     ruleset that requires pull requests. The job mints a token for the
//     policy repository alone, with contents: write, that lasts an hour. Its
//     push starts the build like any other.
package githubwrite

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"bunkhouse.io/internal/githubapp"
)

// BuildWorkflow is the file name of the build workflow bunkhouse init
// writes, which the token way dispatches.
const BuildWorkflow = "bunkhouse-build.yml"

// SyncBaseInput is the build workflow's input that names the commit before
// the sync job's push: the build checks every commit the job made after it
// (C1, check 13).
const SyncBaseInput = "sync_base"

// Token writes with the job's own GITHUB_TOKEN, which actions/checkout
// leaves in the working copy's configuration.
type Token struct {
	// API is GitHub's REST API; Repo is OWNER/NAME; Branch the default
	// branch.
	API, Repo, Branch string

	// Token is the job's GITHUB_TOKEN. Dispatching a workflow needs
	// actions: write.
	Token string
	HTTP  *http.Client
}

// GitEnv adds nothing: git pushes with the token checkout configured.
func (t *Token) GitEnv(context.Context) ([]string, error) { return nil, nil }

// Pushed dispatches the build workflow on the branch, with the commit the
// push followed as SyncBaseInput: GitHub starts no workflow for a push made
// with GITHUB_TOKEN, and does start one for workflow_dispatch.
func (t *Token) Pushed(ctx context.Context, base, _ string) error {
	body := map[string]any{"ref": t.Branch, "inputs": map[string]string{SyncBaseInput: base}}
	path := "/repos/" + t.Repo + "/actions/workflows/" + BuildWorkflow + "/dispatches"
	if err := call(ctx, t.HTTP, t.API, "Bearer "+t.Token, "POST", path, body); err != nil {
		return fmt.Errorf("starting the build workflow: %w", err)
	}
	return nil
}

// Refused says what to do when a rule refuses the token's push.
func (t *Token) Refused() string {
	return fmt.Sprintf("%s refuses pushes by the job's own token: %s has a rule, such as one that needs pull requests. Run bunkhouse init --repair, which sets up the sync job's GitHub App and its place on the ruleset's bypass list.", t.Repo, t.Branch)
}

// App writes with an installation token of the sync job's GitHub App.
type App struct {
	App *githubapp.App

	// Owner and Repo name the policy repository; Server is GitHub's web
	// address, which git pushes to ("" for https://github.com).
	Owner, Repo, Server string

	mu    sync.Mutex
	token githubapp.Token
}

// GitEnv returns git configuration, through the environment, that sends
// the installation token to GitHub. The token is minted for the policy
// repository alone and kept until five minutes before it expires.
func (a *App) GitEnv(ctx context.Context) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token.Value == "" || time.Until(a.token.Expires) < 5*time.Minute {
		t, err := a.App.RepoToken(ctx, a.Owner, a.Repo)
		if errors.Is(err, githubapp.ErrNotInstalled) {
			return nil, fmt.Errorf("%w: run bunkhouse init --repair, which installs the sync job's GitHub App on %s/%s again", err, a.Owner, a.Repo)
		}
		if err != nil {
			return nil, fmt.Errorf("minting the sync job's GitHub App token: %w (bunkhouse init --check says what is wrong)", err)
		}
		a.token = t
	}
	server := strings.TrimSuffix(a.Server, "/")
	if server == "" {
		server = "https://github.com"
	}
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + a.token.Value))
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http." + server + "/.extraheader",
		"GIT_CONFIG_VALUE_0=AUTHORIZATION: basic " + basic,
	}, nil
}

// Pushed does nothing: a push with an app's token starts the build.
func (a *App) Pushed(context.Context, string, string) error { return nil }

// Refused says what to do when a rule refuses the app's push.
func (a *App) Refused() string {
	return fmt.Sprintf("%s/%s refuses pushes by the sync job's GitHub App: it is no longer on the bypass list of the ruleset, or another rule stops it. Run bunkhouse init --check to see which, and --repair to put it back.", a.Owner, a.Repo)
}

func call(ctx context.Context, hc *http.Client, api, auth, method, path string, in any) error {
	data, err := json.Marshal(in)
	if err != nil {
		return err
	}
	api = strings.TrimSuffix(api, "/")
	if api == "" {
		api = githubapp.DefaultAPI
	}
	if _, err := url.Parse(api + path); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, api+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(body, &e)
		return fmt.Errorf("GitHub: %s %s: %d %s", method, path, resp.StatusCode, e.Message)
	}
	return nil
}
