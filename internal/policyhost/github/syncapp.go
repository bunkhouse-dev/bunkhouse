package github

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"bunkhouse.io/internal/githubapp"
	"bunkhouse.io/internal/policyhost"
)

// syncAppPermissions are the sync job's app's permissions, all of them:
// write the repository's contents, and read its metadata, which GitHub
// gives every app.
var syncAppPermissions = map[string]string{"contents": "write", "metadata": "read"}

// manifestTime is how long the person has to create and install the app:
// GitHub's manifest flow allows an hour for its three steps.
const manifestTime = time.Hour

// createdApp is the answer to POST /app-manifests/{code}/conversions.
type createdApp struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	PEM  string `json:"pem"`
}

// appName is the name the manifest proposes, which the person may change:
// GitHub takes at most 34 characters, and names are unique on GitHub, so
// it ends in a few random characters, and a second app made by repair
// gets another name.
func appName(owner, suffix string) string {
	owner = strings.ToLower(owner)
	if len(owner) > 13 {
		owner = owner[:13]
	}
	return "bunkhouse-sync-" + owner + "-" + suffix
}

// setUpSyncApp makes the sync job's GitHub App with the manifest flow
// (GitHub's "Registering a GitHub App from a manifest") and has the person
// install it on the policy repository alone; then checks the installation,
// stores the key as the secret SyncAppKeySecret and the app's ID and bot
// as repository variables. It takes two steps in the browser: create the
// app, then install it. A local page on 127.0.0.1 posts the manifest and
// receives GitHub's redirects.
func (h *Host) setUpSyncApp(ctx context.Context, ui policyhost.UI) error {
	listen := h.c.Listen
	if listen == nil {
		listen = func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	}
	ln, err := listen()
	if err != nil {
		return fmt.Errorf("listening on 127.0.0.1 for GitHub's redirects: %w", err)
	}
	defer ln.Close()
	base := "http://" + ln.Addr().String()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	state := hex.EncodeToString(b)
	repoURL := h.c.Web + "/" + h.c.Owner + "/" + h.c.Repo
	manifest, err := json.Marshal(map[string]any{
		"name":                appName(h.c.Owner, state[:4]),
		"description":         "Commits the people and groups of the identity provider to " + h.c.Owner + "/" + h.c.Repo + " for bunkhouse sync.",
		"url":                 repoURL,
		"hook_attributes":     map[string]any{"url": repoURL, "active": false},
		"redirect_url":        base + "/created",
		"setup_url":           base + "/installed",
		"setup_on_update":     true,
		"public":              false,
		"default_permissions": syncAppPermissions,
		"default_events":      []string{},
	})
	if err != nil {
		return err
	}
	action := h.c.Web + "/settings/apps/new"
	if !strings.EqualFold(h.c.Owner, h.login) {
		action = h.c.Web + "/organizations/" + esc(h.c.Owner) + "/settings/apps/new"
	}
	action += "?state=" + state

	type result struct {
		app          createdApp
		installation int64
		err          error
	}
	done := make(chan result, 1)
	finish := func(r result) {
		select {
		case done <- r:
		default:
		}
	}
	var mu sync.Mutex
	var made *createdApp
	mux := http.NewServeMux()
	mux.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!DOCTYPE html><title>bunkhouse sync: create its GitHub App</title>
<p>Step 1 of 2: create the sync job's GitHub App on GitHub. You may change its name.</p>
<form id="f" method="post" action="%s"><input type="hidden" name="manifest" value="%s">
<button type="submit">Continue to GitHub</button></form>
<script>document.getElementById("f").submit()</script>
`, html.EscapeString(action), html.EscapeString(string(manifest)))
	})
	mux.HandleFunc("GET /created", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("state") != state {
			http.Error(w, "This page did not start this: close it and run bunkhouse init again.", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if made == nil {
			var app createdApp
			if _, err := h.api.call(ctx, "POST", "/app-manifests/"+esc(q.Get("code"))+"/conversions", nil, &app); err != nil {
				http.Error(w, "GitHub did not hand over the app: "+err.Error(), http.StatusBadGateway)
				finish(result{err: fmt.Errorf("making the sync job's GitHub App: %w", err)})
				return
			}
			made = &app
		}
		http.Redirect(w, r, h.c.Web+"/apps/"+esc(made.Slug)+"/installations/new", http.StatusFound)
	})
	mux.HandleFunc("GET /installed", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		app := made
		mu.Unlock()
		id, _ := strconv.ParseInt(r.URL.Query().Get("installation_id"), 10, 64)
		if app == nil || id <= 0 {
			http.Error(w, "No app was made here yet.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!DOCTYPE html><title>bunkhouse sync</title><p>Done: go back to the terminal.</p>\n")
		finish(result{app: *app, installation: id})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()

	start := base + "/start"
	if ui != nil {
		ui.Say("\nThe sync job needs a GitHub App of its own to commit to %s, which requires pull requests. Two steps in your browser:", h.c.Settings.Branch)
		ui.Say("  1. Create it: GitHub shows the app, with contents write and metadata read and nothing else. You may change its name.")
		ui.Say("  2. Install it: choose \"Only select repositories\" and %s, and nothing else.", h.full(h.c.Repo))
		ui.Say("Open %s if your browser does not open by itself.", start)
	}
	if h.c.Browser != nil {
		if err := h.c.Browser(start); err != nil && ui != nil {
			ui.Say("The browser did not open (%v): open %s yourself.", err, start)
		}
	}
	timeout := h.c.AppTime
	if timeout == 0 {
		timeout = manifestTime
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return fmt.Errorf("the sync job's GitHub App was not created and installed within %s: run bunkhouse init --repair to try again", timeout)
	}
	if res.err != nil {
		return res.err
	}
	if err := h.checkSyncApp(ctx, res.app); err != nil {
		return fmt.Errorf("%w. Delete the app at %s/settings/apps/%s (or the organisation's), then run bunkhouse init --repair to make a new one", err, h.c.Web, res.app.Slug)
	}
	if err := h.setSecretAt(ctx, h.syncSecretsPath(), SyncAppKeySecret, []byte(res.app.PEM)); err != nil {
		return err
	}
	if err := h.setVariable(ctx, false, SyncAppIDVariable, strconv.FormatInt(res.app.ID, 10)); err != nil {
		return err
	}
	if err := h.setVariable(ctx, false, SyncAppBotVariable, res.app.Slug+"[bot]"); err != nil {
		return err
	}
	h.app = syncApp{ID: res.app.ID, Slug: res.app.Slug}
	if ui != nil {
		where := "a secret of the " + SyncEnvironment + " environment"
		if h.noEnvironment {
			where = "a repository secret"
		}
		ui.Say("Made the sync job's GitHub App %s, installed on %s alone, and stored its key as %s, %s; %s and %s are repository variables.", res.app.Slug, h.full(h.c.Repo), SyncAppKeySecret, where, SyncAppIDVariable, SyncAppBotVariable)
	}
	return nil
}

// checkSyncApp checks the app as installed: on the policy repository, it
// alone, with syncAppPermissions and nothing more.
func (h *Host) checkSyncApp(ctx context.Context, made createdApp) error {
	key, err := githubapp.ParseKey([]byte(made.PEM))
	if err != nil {
		return err
	}
	app := &githubapp.App{ID: made.ID, Key: key, API: h.c.API, HTTP: h.api.http}
	id, err := app.Installation(ctx, h.c.Owner, h.c.Repo)
	if errors.Is(err, githubapp.ErrNotInstalled) {
		return fmt.Errorf("the app %s is not installed on %s", made.Slug, h.full(h.c.Repo))
	}
	if err != nil {
		return err
	}
	jwt, err := app.JWT()
	if err != nil {
		return err
	}
	asApp := &client{api: h.c.API, token: jwt, http: h.api.http}
	var inst struct {
		RepositorySelection string            `json:"repository_selection"`
		Permissions         map[string]string `json:"permissions"`
	}
	if _, err := asApp.call(ctx, "GET", fmt.Sprintf("/app/installations/%d", id), nil, &inst); err != nil {
		return err
	}
	if !maps.Equal(inst.Permissions, syncAppPermissions) {
		return fmt.Errorf("the app %s has the permissions %v: the sync job's has contents write and metadata read, nothing else", made.Slug, inst.Permissions)
	}
	// A token for all the installation covers, to list it.
	var tok struct {
		Token string `json:"token"`
	}
	if _, err := asApp.call(ctx, "POST", fmt.Sprintf("/app/installations/%d/access_tokens", id), nil, &tok); err != nil {
		return err
	}
	asInstallation := &client{api: h.c.API, token: tok.Token, http: h.api.http}
	var list struct {
		Repositories []struct {
			FullName string `json:"full_name"`
		} `json:"repositories"`
	}
	if _, err := asInstallation.call(ctx, "GET", "/installation/repositories?per_page=100", nil, &list); err != nil {
		return err
	}
	var names []string
	for _, r := range list.Repositories {
		names = append(names, r.FullName)
	}
	if inst.RepositorySelection != "selected" || len(names) != 1 || !strings.EqualFold(names[0], h.c.Owner+"/"+h.c.Repo) {
		slices.Sort(names)
		return fmt.Errorf("the app %s is installed on %s, and %s alone is wanted (\"Only select repositories\")", made.Slug, strings.Join(names, ", "), h.full(h.c.Repo))
	}
	return nil
}
