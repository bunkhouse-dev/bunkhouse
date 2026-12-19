package fakegithub

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// App is a GitHub App registered on the fake.
type App struct {
	ID       int64
	Slug     string
	ClientID string
	Owner    string
	Key      *rsa.PrivateKey
	// Permissions are the app's, from its manifest.
	Permissions map[string]string
	// Manifest is the manifest it was registered from, if any.
	Manifest map[string]any
}

// Installation is an app installed on an account.
type Installation struct {
	ID      int64
	AppID   int64
	Account string
	// Repos are the repositories it covers, OWNER/REPO in lower case,
	// unless All.
	Repos       []string
	All         bool
	Permissions map[string]string
}

// IssuedToken is an installation token the fake issued.
type IssuedToken struct {
	Token        string
	Installation int64
	Repos        []string
	Permissions  map[string]string
}

// appRoutes serves the web pages of the manifest flow and the app API.
func (s *Server) appRoutes(mux *http.ServeMux, route func(string, func(http.ResponseWriter, *http.Request, *Token))) {
	web := func(pattern string, f func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.Calls = append(s.Calls, r.Method+" "+r.URL.Path)
			f(w, r)
		})
	}
	web("POST /settings/apps/new", s.newAppPage)
	web("POST /organizations/{org}/settings/apps/new", s.newAppPage)
	web("GET /apps/{slug}/installations/new", s.installPage)
	web("POST /apps/{slug}/installations", s.install)
	// GitHub's documentation gives the conversion no authentication: the
	// code is the credential.
	web("POST /app-manifests/{code}/conversions", s.convert)
	web("GET /repos/{o}/{r}/installation", s.asApp(s.repoInstallation))
	web("GET /app/installations/{id}", s.asApp(s.getInstallation))
	web("POST /app/installations/{id}/access_tokens", s.asApp(s.accessToken))
	route("GET /installation/repositories", s.installationRepos)
}

// permits says whether an installation token may make a call that is not
// a GET: workflow dispatches with actions: write.
func permits(t *Token, r *http.Request) bool {
	return t.Perms != nil && strings.HasSuffix(r.URL.Path, "/dispatches") && t.Perms["actions"] == "write"
}

func (s *Server) webLogin() string {
	if s.WebLogin == "" {
		return "tim"
	}
	return s.WebLogin
}

// newAppPage takes the manifest form and redirects to the manifest's
// redirect_url with a code and the state, as the person's click on
// "Create GitHub App" does.
func (s *Server) newAppPage(w http.ResponseWriter, r *http.Request) {
	var m map[string]any
	if err := json.Unmarshal([]byte(r.FormValue("manifest")), &m); err != nil {
		http.Error(w, "the manifest is not JSON", http.StatusBadRequest)
		return
	}
	name, _ := m["name"].(string)
	home, _ := m["url"].(string)
	redirect, _ := m["redirect_url"].(string)
	if home == "" || redirect == "" || len(name) > 34 {
		http.Error(w, "the manifest lacks url or redirect_url, or its name is over 34 characters", http.StatusUnprocessableEntity)
		return
	}
	slug := strings.ToLower(strings.ReplaceAll(name, " ", "-"))
	taken := s.appBySlug(slug) != nil
	for _, a := range s.codes {
		taken = taken || a.Slug == slug
	}
	if taken {
		http.Error(w, "Name is already in use", http.StatusUnprocessableEntity)
		return
	}
	owner := r.PathValue("org")
	if owner == "" {
		owner = s.webLogin()
	}
	perms := map[string]string{}
	if p, ok := m["default_permissions"].(map[string]any); ok {
		for k, v := range p {
			perms[k], _ = v.(string)
		}
	}
	s.next++
	app := &App{ID: s.next, Slug: slug, ClientID: fmt.Sprintf("Iv23li%06d", s.next), Owner: owner, Permissions: perms, Manifest: m}
	code := randomHex()
	s.codes[code] = app
	u, err := url.Parse(redirect)
	if err != nil {
		http.Error(w, "bad redirect_url", http.StatusUnprocessableEntity)
		return
	}
	q := u.Query()
	q.Set("code", code)
	if st := r.URL.Query().Get("state"); st != "" {
		q.Set("state", st)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// convert is POST /app-manifests/{code}/conversions: it registers the app
// and returns its private key, once.
func (s *Server) convert(w http.ResponseWriter, r *http.Request) {
	app := s.codes[r.PathValue("code")]
	if app == nil {
		fail(w, 404, "Not Found")
		return
	}
	delete(s.codes, r.PathValue("code"))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	app.Key = key
	s.Apps[app.ID] = app
	pemText := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	reply(w, 201, map[string]any{
		"id": app.ID, "slug": app.Slug, "client_id": app.ClientID, "pem": string(pemText),
		"webhook_secret": randomHex(), "owner": map[string]any{"login": app.Owner},
		"permissions": app.Permissions,
	})
}

// installPage is the page that asks where to install the app.
func (s *Server) installPage(w http.ResponseWriter, r *http.Request) {
	if s.appBySlug(r.PathValue("slug")) == nil {
		http.Error(w, "no such app", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, "<form method=post><input name=repository></form>")
}

// install installs the app on the repositories of the form's repository
// fields, OWNER/REPO, or on all of the account's with all=1, and redirects
// to the manifest's setup_url, as GitHub does.
func (s *Server) install(w http.ResponseWriter, r *http.Request) {
	app := s.appBySlug(r.PathValue("slug"))
	if app == nil {
		http.Error(w, "no such app", http.StatusNotFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in := s.installOn(app, r.Form["repository"], r.Form.Get("all") == "1")
	setup, _ := app.Manifest["setup_url"].(string)
	if setup == "" {
		fmt.Fprint(w, "installed")
		return
	}
	u, _ := url.Parse(setup)
	q := u.Query()
	q.Set("installation_id", strconv.FormatInt(in.ID, 10))
	q.Set("setup_action", "install")
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) installOn(app *App, repos []string, all bool) *Installation {
	for i, r := range repos {
		repos[i] = strings.ToLower(r)
	}
	account := app.Owner
	if len(repos) > 0 {
		account, _, _ = strings.Cut(repos[0], "/")
	}
	s.next++
	in := &Installation{ID: s.next, AppID: app.ID, Account: account, Repos: repos, All: all, Permissions: app.Permissions}
	s.Installations[in.ID] = in
	return in
}

func (s *Server) appBySlug(slug string) *App {
	for _, a := range s.Apps {
		if a.Slug == slug {
			return a
		}
	}
	return nil
}

// AddApp registers an app with the permissions, owned by owner, and
// installs it on the repositories owner/repo; it returns the app and its
// private key as PEM.
func (s *Server) AddApp(owner, slug string, perms map[string]string, repos ...string) (*App, []byte) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	app := &App{ID: s.next, Slug: slug, ClientID: fmt.Sprintf("Iv23li%06d", s.next), Owner: owner, Key: key, Permissions: perms}
	s.Apps[app.ID] = app
	if len(repos) > 0 {
		s.installOn(app, slices.Clone(repos), false)
	}
	return app, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

// IssuedTokens are the installation tokens issued, in order.
func (s *Server) IssuedTokens() []IssuedToken {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.Issued)
}

// asApp authenticates the app by its JWT, as GitHub's "Generating a JSON
// Web Token (JWT) for a GitHub App" describes: RS256, iss the app's ID or
// client ID, exp in the future and at most 10 minutes ahead, iat not in
// the future.
func (s *Server) asApp(f func(w http.ResponseWriter, r *http.Request, app *App)) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		jwt, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		app, msg := s.verifyJWT(jwt)
		if !ok || app == nil {
			fail(w, 401, "A JSON web token could not be decoded: "+msg)
			return
		}
		f(w, r, app)
	}
}

func (s *Server) verifyJWT(jwt string) (*App, string) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, "not three parts"
	}
	enc := base64.RawURLEncoding
	var header struct {
		Alg string `json:"alg"`
	}
	var claims struct {
		Iat, Exp int64
		Iss      any
	}
	h, err1 := enc.DecodeString(parts[0])
	c, err2 := enc.DecodeString(parts[1])
	sig, err3 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil {
		return nil, "not base64url JSON"
	}
	if header.Alg != "RS256" {
		return nil, "alg is not RS256"
	}
	var app *App
	for _, a := range s.Apps {
		if fmt.Sprint(claims.Iss) == strconv.FormatInt(a.ID, 10) || claims.Iss == a.ClientID {
			app = a
		}
	}
	if app == nil {
		return nil, "no app is the issuer"
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&app.Key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return nil, "the signature does not verify"
	}
	now := time.Now().Unix()
	switch {
	case claims.Exp <= now:
		return nil, "expired"
	case claims.Exp > now+600:
		return nil, "exp is more than 10 minutes ahead"
	case claims.Iat > now+5:
		return nil, "iat is in the future"
	}
	return app, ""
}

func installationJSON(in *Installation) map[string]any {
	sel := "selected"
	if in.All {
		sel = "all"
	}
	return map[string]any{"id": in.ID, "app_id": in.AppID, "account": map[string]any{"login": in.Account},
		"repository_selection": sel, "permissions": in.Permissions}
}

func (in *Installation) covers(full string) bool {
	full = strings.ToLower(full)
	if in.All {
		owner, _, _ := strings.Cut(full, "/")
		return strings.EqualFold(owner, in.Account)
	}
	return slices.Contains(in.Repos, full)
}

func (s *Server) repoInstallation(w http.ResponseWriter, r *http.Request, app *App) {
	full := r.PathValue("o") + "/" + r.PathValue("r")
	for _, in := range s.Installations {
		if in.AppID == app.ID && in.covers(full) {
			reply(w, 200, installationJSON(in))
			return
		}
	}
	fail(w, 404, "Not Found")
}

func (s *Server) getInstallation(w http.ResponseWriter, r *http.Request, app *App) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	in := s.Installations[id]
	if in == nil || in.AppID != app.ID {
		fail(w, 404, "Not Found")
		return
	}
	reply(w, 200, installationJSON(in))
}

// level orders permission levels.
func level(l string) int {
	switch l {
	case "read":
		return 1
	case "write":
		return 2
	case "admin":
		return 3
	}
	return 0
}

// accessToken issues an installation token: for the repositories asked,
// which the installation must cover, or all it covers; with the
// permissions asked, which the installation must have, or all it has.
func (s *Server) accessToken(w http.ResponseWriter, r *http.Request, app *App) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	in := s.Installations[id]
	if in == nil || in.AppID != app.ID {
		fail(w, 404, "Not Found")
		return
	}
	var body struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			fail(w, 400, "Problems parsing JSON")
			return
		}
	}
	var repos []string
	for _, name := range body.Repositories {
		full := strings.ToLower(in.Account + "/" + name)
		if !in.covers(full) {
			fail(w, 422, "There is at least one repository that does not exist or is not accessible to the parent installation.")
			return
		}
		repos = append(repos, full)
	}
	if body.Repositories == nil {
		if in.All {
			for k, rp := range s.Repos {
				if strings.EqualFold(rp.Owner, in.Account) {
					repos = append(repos, k)
				}
			}
			slices.Sort(repos)
		} else {
			repos = slices.Clone(in.Repos)
		}
	}
	perms := body.Permissions
	if perms == nil {
		perms = in.Permissions
	}
	for k, v := range perms {
		if level(v) == 0 || level(in.Permissions[k]) < level(v) {
			fail(w, 422, "The permissions requested are not granted to this installation.")
			return
		}
	}
	tok := "ghs_" + randomHex()
	s.Tokens[tok] = &Token{Login: app.Slug + "[bot]", Repos: repos, Perms: perms, Installation: in.ID}
	s.Issued = append(s.Issued, IssuedToken{Token: tok, Installation: in.ID, Repos: repos, Permissions: perms})
	reply(w, 201, map[string]any{"token": tok, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "permissions": perms})
}

func (s *Server) installationRepos(w http.ResponseWriter, _ *http.Request, t *Token) {
	if t.Installation == 0 {
		fail(w, 403, "You must authenticate with an installation access token")
		return
	}
	var list []map[string]any
	for _, full := range t.Repos {
		owner, name, _ := strings.Cut(full, "/")
		list = append(list, map[string]any{"full_name": full, "name": name, "owner": map[string]any{"login": owner}})
	}
	reply(w, 200, map[string]any{"total_count": len(list), "repositories": list})
}

func randomHex() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
