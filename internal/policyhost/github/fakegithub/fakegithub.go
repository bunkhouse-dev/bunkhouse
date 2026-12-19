// Package fakegithub is a stand-in for the parts of GitHub's REST API that
// bunkhouse init uses, for tests. It keeps its state in memory, answers as
// GitHub documents, and records every call.
//
// A repository's branches and files can come from a bare Git repository on
// disk, so that a test can push to it and see the result through the API.
package fakegithub

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/nacl/box"
)

// Token is what a token may do.
type Token struct {
	Login string

	// Scopes, for a classic token, are sent in X-OAuth-Scopes. Nil for a
	// fine-grained token, which sends no such header.
	Scopes []string

	// Repos are what a fine-grained token reaches: OWNER/REPO.
	Repos []string

	// Expires is sent in GitHub-Authentication-Token-Expiration.
	Expires string

	// Perms, when set, make the token an installation token, as a GitHub
	// App's or Actions' own GITHUB_TOKEN is: it reaches Repos alone, with
	// these permissions (apps.go).
	Perms map[string]string

	// Installation is the installation an installation token is for.
	Installation int64
}

// Env is an Actions environment.
type Env struct {
	Protected, Custom bool
	Policies          map[int64]Policy
	Secrets           map[string]string // sealed, in base64
	Variables         map[string]string
	PublicKey         [32]byte
	PrivateKey        [32]byte
}

// Policy is one deployment branch policy of an environment: a name pattern,
// and whether it matches branches or tags.
type Policy struct {
	Name string
	// Type is "branch" or "tag", as GitHub has it.
	Type string
}

// Repo is one repository.
type Repo struct {
	Owner, Name   string
	Private       bool
	DefaultBranch string

	// GitDir, when set, is a bare repository whose branches and files
	// the API serves.
	GitDir string

	// Files are served when GitDir is empty, from the default branch.
	Files map[string][]byte

	// Heads are further branches when GitDir is empty, as if pushed.
	Heads []string

	// Commits counts the commits that touched each path, for the commits
	// API, when GitDir is empty.
	Commits map[string]int

	WorkflowPermission string
	CanApprove         bool
	Envs               map[string]*Env
	// Secrets are the repository's own Actions secrets, with their key;
	// only Secrets and the key of the Env are used.
	Secrets   *Env
	Variables map[string]string
	Rulesets  map[int64]map[string]any
	// Collaborators are accepted ones, by login, with their permission;
	// Invited are pending.
	Collaborators map[string]string
	Invited       map[string]bool

	// Teams are the organisation's teams that have access, by slug, with
	// their permission as GitHub names a team's: pull, triage, push,
	// maintain or admin.
	Teams      map[string]string
	Dispatches []map[string]any

	// Pulls are the pull requests opened, numbered from 1 in order.
	Pulls []*Pull

	// DeployKeys are the repository's deploy keys, in the order added.
	DeployKeys []*DeployKey
}

// DeployKey is one deploy key. Key is as GitHub lists it: the type and
// the base64, without a comment.
type DeployKey struct {
	ID       int64
	Title    string
	Key      string
	ReadOnly bool
}

// Pull is one pull request.
type Pull struct {
	Number            int
	Title, Body       string
	Head, Base, State string

	// Merged marks a closed one as merged.
	Merged bool

	// Fork is the repository, "owner/name", that Head is in when it is
	// not this one; "gone" stands for a fork that was deleted.
	Fork string

	// SHA is the commit Head is at. Empty, it is read from the
	// repository's bare directory.
	SHA string

	// Comments are the comments on it, oldest first.
	Comments []string
}

// Server is the fake.
type Server struct {
	*httptest.Server

	mu     sync.Mutex
	Tokens map[string]*Token
	// Plans are each account's and organisation's plan, by name. On
	// "free", GitHub refuses every call on the rulesets of a private
	// repository, and lets it have environments, as it does.
	Plans map[string]string
	// FreeWithoutEnvironments has GitHub Free refuse environments for a
	// private repository too, as GitHub's documentation says it may.
	FreeWithoutEnvironments bool
	// Refuse, when set, sees each call first, with the state locked; a
	// call it returns true for is refused as GitHub refuses what the plan
	// lacks.
	Refuse func(r *http.Request) bool
	// Orgs are the organisations, by name.
	Orgs map[string]bool
	// BasePermission is an organisation's base permission, by name:
	// read, write, admin or none. GitHub shows it only to whom may change
	// it; an organisation without an entry here shows none.
	BasePermission map[string]string
	Repos          map[string]*Repo // by OWNER/REPO, in lower case
	Keys           map[string][]string
	// GitDirs are bare repositories, by OWNER/REPO in lower case, that a
	// repository made through the API serves its branches and files from.
	GitDirs map[string]string
	Calls   []string
	next    int64

	// The GitHub Apps, their installations and the installation tokens
	// issued (apps.go).
	Apps          map[int64]*App
	Installations map[int64]*Installation
	Issued        []IssuedToken
	// WebLogin is the account signed in to the web pages, the person who
	// registers and installs an app; "tim" when empty.
	WebLogin string
	codes    map[string]*App
}

// New starts a fake.
func New() *Server {
	s := &Server{
		Tokens:         map[string]*Token{},
		Plans:          map[string]string{},
		Orgs:           map[string]bool{},
		BasePermission: map[string]string{},
		Repos:          map[string]*Repo{},
		Keys:           map[string][]string{},
		GitDirs:        map[string]string{},
		next:           100,
		Apps:           map[int64]*App{},
		Installations:  map[int64]*Installation{},
		codes:          map[string]*App{},
	}
	mux := http.NewServeMux()
	route := func(pattern string, f func(w http.ResponseWriter, r *http.Request, t *Token)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.Calls = append(s.Calls, r.Method+" "+r.URL.Path)
			auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			t := s.Tokens[auth]
			if !ok || t == nil {
				fail(w, 401, "Bad credentials")
				return
			}
			if t.Scopes != nil {
				w.Header().Set("X-OAuth-Scopes", strings.Join(t.Scopes, ", "))
			}
			if t.Expires != "" {
				w.Header().Set("GitHub-Authentication-Token-Expiration", t.Expires)
			}
			if s.Refuse != nil && s.Refuse(r) {
				fail(w, 403, "Upgrade to GitHub Pro or make this repository public to enable this feature.")
				return
			}
			f(w, r, t)
		})
	}
	route("GET /user", s.getUser)
	route("GET /user/repos", s.listRepos)
	route("GET /orgs/{org}", s.getOrg)
	route("POST /user/repos", s.createRepo)
	route("POST /orgs/{org}/repos", s.createRepo)
	route("GET /users/{user}/keys", s.userKeys)
	route("GET /repos/{o}/{r}", s.repo(s.getRepo))
	route("PATCH /repos/{o}/{r}", s.repo(s.patchRepo))
	route("GET /repos/{o}/{r}/branches", s.repo(s.listBranches))
	route("GET /repos/{o}/{r}/branches/{branch...}", s.repo(s.getBranch))
	route("GET /repos/{o}/{r}/contents/{path...}", s.repo(s.getContents))
	route("GET /repos/{o}/{r}/commits", s.repo(s.listCommits))
	route("GET /repos/{o}/{r}/actions/permissions/workflow", s.repo(s.getWorkflowPerms))
	route("PUT /repos/{o}/{r}/actions/permissions/workflow", s.repo(s.putWorkflowPerms))
	route("GET /repos/{o}/{r}/environments/{env}", s.repo(s.getEnv))
	route("PUT /repos/{o}/{r}/environments/{env}", s.repo(s.putEnv))
	route("GET /repos/{o}/{r}/environments/{env}/deployment-branch-policies", s.env(s.listPolicies))
	route("POST /repos/{o}/{r}/environments/{env}/deployment-branch-policies", s.env(s.addPolicy))
	route("DELETE /repos/{o}/{r}/environments/{env}/deployment-branch-policies/{id}", s.env(s.deletePolicy))
	route("GET /repos/{o}/{r}/environments/{env}/secrets/public-key", s.env(s.publicKey))
	route("GET /repos/{o}/{r}/environments/{env}/secrets", s.env(s.listSecrets))
	route("PUT /repos/{o}/{r}/environments/{env}/secrets/{name}", s.env(s.putSecret))
	route("DELETE /repos/{o}/{r}/environments/{env}/secrets/{name}", s.env(s.deleteSecret))
	route("GET /repos/{o}/{r}/actions/secrets/public-key", s.repoSecrets(s.publicKey))
	route("GET /repos/{o}/{r}/actions/secrets", s.repoSecrets(s.listSecrets))
	route("PUT /repos/{o}/{r}/actions/secrets/{name}", s.repoSecrets(s.putSecret))
	route("DELETE /repos/{o}/{r}/actions/secrets/{name}", s.repoSecrets(s.deleteSecret))
	route("GET /repos/{o}/{r}/environments/{env}/variables/{name}", s.env(s.getEnvVar))
	route("POST /repos/{o}/{r}/environments/{env}/variables", s.env(s.addEnvVar))
	route("PATCH /repos/{o}/{r}/environments/{env}/variables/{name}", s.env(s.patchEnvVar))
	route("GET /repos/{o}/{r}/actions/variables/{name}", s.repo(s.getRepoVar))
	route("POST /repos/{o}/{r}/actions/variables", s.repo(s.addRepoVar))
	route("PATCH /repos/{o}/{r}/actions/variables/{name}", s.repo(s.patchRepoVar))
	route("GET /repos/{o}/{r}/rulesets", s.repo(s.listRulesets))
	route("POST /repos/{o}/{r}/rulesets", s.repo(s.addRuleset))
	route("GET /repos/{o}/{r}/rulesets/{id}", s.repo(s.getRuleset))
	route("PUT /repos/{o}/{r}/rulesets/{id}", s.repo(s.putRuleset))
	route("PUT /repos/{o}/{r}/collaborators/{user}", s.repo(s.addCollaborator))
	route("GET /repos/{o}/{r}/collaborators/{user}/permission", s.repo(s.collaboratorPermission))
	route("GET /repos/{o}/{r}/collaborators", s.repo(s.listCollaborators))
	route("GET /repos/{o}/{r}/teams", s.repo(s.listTeams))
	route("POST /repos/{o}/{r}/actions/workflows/{wf}/dispatches", s.repo(s.dispatch))
	route("POST /repos/{o}/{r}/pulls", s.writer(s.openPull))
	route("GET /repos/{o}/{r}/pulls", s.repo(s.listPulls))
	route("GET /repos/{o}/{r}/pulls/{n}", s.repo(s.getPull))
	route("PATCH /repos/{o}/{r}/pulls/{n}", s.repo(s.updatePull))
	route("POST /repos/{o}/{r}/issues/{n}/comments", s.repo(s.comment))
	route("GET /repos/{o}/{r}/keys", s.repo(s.listKeys))
	route("POST /repos/{o}/{r}/keys", s.repo(s.addKey))
	route("DELETE /repos/{o}/{r}/keys/{id}", s.repo(s.deleteKey))
	s.appRoutes(mux, route)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.Calls = append(s.Calls, r.Method+" "+r.URL.Path+" (unknown)")
		s.mu.Unlock()
		fail(w, 404, "Not Found")
	})
	s.Server = httptest.NewServer(mux)
	return s
}

// Lock and Unlock guard the state, for a test that changes it while the
// server runs.
func (s *Server) Lock()   { s.mu.Lock() }
func (s *Server) Unlock() { s.mu.Unlock() }

// Repo returns a repository, or nil.
func (s *Server) Repo(owner, name string) *Repo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Repos[strings.ToLower(owner+"/"+name)]
}

// AddRepo adds a repository as it is.
func (s *Server) AddRepo(r *Repo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Repos[strings.ToLower(r.Owner+"/"+r.Name)] = r
}

// CallCount counts the calls that start with prefix, such as "POST ".
func (s *Server) CallCount(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.Calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// Accept accepts an invitation.
func (s *Server) Accept(owner, repo, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.Repos[strings.ToLower(owner+"/"+repo)]
	if r.Invited[user] {
		delete(r.Invited, user)
		r.Collaborators[user] = "write"
	}
}

// MayDeploy reports whether a job on the branch may use the environment, as
// GitHub decides it: with custom branch policies, a branch policy whose
// name is the branch's lets it (patterns are not modelled), and none listed
// lets every branch, as GitHub showed on 2026-12-18. Protected branches are
// not modelled.
func (s *Server) MayDeploy(owner, repo, env, branch string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.Repos[strings.ToLower(owner+"/"+repo)]
	if r == nil || r.Envs[env] == nil {
		return false
	}
	e := r.Envs[env]
	if !e.Custom || len(e.Policies) == 0 {
		return true
	}
	for _, p := range e.Policies {
		if p.Name == branch && (p.Type == "" || p.Type == "branch") {
			return true
		}
	}
	return false
}

// Open decrypts a secret of an environment, or of the repository when env
// is "", with box.OpenAnonymous.
func (s *Server) Open(owner, repo, env, name string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.Repos[strings.ToLower(owner+"/"+repo)]
	if r == nil {
		return nil, false
	}
	e := r.Envs[env]
	if env == "" {
		e = r.Secrets
	}
	if e == nil {
		return nil, false
	}
	sealed, err := base64.StdEncoding.DecodeString(e.Secrets[name])
	if err != nil {
		return nil, false
	}
	return box.OpenAnonymous(nil, sealed, &e.PublicKey, &e.PrivateKey)
}

func fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"message": msg})
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

func decode(r *http.Request, v any) bool {
	return json.NewDecoder(r.Body).Decode(v) == nil
}

// canSee says whether a token reaches a repository.
func (s *Server) canSee(t *Token, rp *Repo) bool {
	full := strings.ToLower(rp.Owner + "/" + rp.Name)
	if t.Scopes == nil {
		for _, r := range t.Repos {
			if strings.ToLower(r) == full {
				return true
			}
		}
		return !rp.Private
	}
	return strings.EqualFold(rp.Owner, t.Login) || s.Orgs[strings.ToLower(rp.Owner)] || rp.Collaborators[t.Login] != ""
}

// isAdmin says whether a token administers a repository.
func (s *Server) isAdmin(t *Token, rp *Repo) bool {
	return t.Scopes != nil && (strings.EqualFold(rp.Owner, t.Login) || s.Orgs[strings.ToLower(rp.Owner)])
}

func (s *Server) repo(f func(http.ResponseWriter, *http.Request, *Token, *Repo)) func(http.ResponseWriter, *http.Request, *Token) {
	return func(w http.ResponseWriter, r *http.Request, t *Token) {
		rp := s.Repos[strings.ToLower(r.PathValue("o")+"/"+r.PathValue("r"))]
		if rp == nil || !s.canSee(t, rp) {
			fail(w, 404, "Not Found")
			return
		}
		if r.Method != "GET" && !s.isAdmin(t, rp) && !permits(t, r) {
			fail(w, 403, "Resource not accessible by personal access token")
			return
		}
		f(w, r, t, rp)
	}
}

// writer is repo for a call that a collaborator with write access may
// make too, as GitHub lets one open a pull request.
func (s *Server) writer(f func(http.ResponseWriter, *http.Request, *Token, *Repo)) func(http.ResponseWriter, *http.Request, *Token) {
	return func(w http.ResponseWriter, r *http.Request, t *Token) {
		rp := s.Repos[strings.ToLower(r.PathValue("o")+"/"+r.PathValue("r"))]
		if rp != nil && t.Scopes != nil && slices.Contains([]string{"write", "maintain", "admin"}, rp.Collaborators[t.Login]) {
			f(w, r, t, rp)
			return
		}
		s.repo(f)(w, r, t)
	}
}

func (s *Server) env(f func(http.ResponseWriter, *http.Request, *Repo, *Env)) func(http.ResponseWriter, *http.Request, *Token) {
	return s.repo(func(w http.ResponseWriter, r *http.Request, t *Token, rp *Repo) {
		e := rp.Envs[r.PathValue("env")]
		if e == nil {
			fail(w, 404, "Not Found")
			return
		}
		f(w, r, rp, e)
	})
}

// repoSecrets serves the repository's own secrets, which every plan has.
func (s *Server) repoSecrets(f func(http.ResponseWriter, *http.Request, *Repo, *Env)) func(http.ResponseWriter, *http.Request, *Token) {
	return s.repo(func(w http.ResponseWriter, r *http.Request, t *Token, rp *Repo) {
		if rp.Secrets == nil {
			e, err := newSecrets()
			if err != nil {
				fail(w, 500, err.Error())
				return
			}
			rp.Secrets = e
		}
		f(w, r, rp, rp.Secrets)
	})
}

// newSecrets is an empty store of secrets with its key.
func newSecrets() (*Env, error) {
	e := &Env{Policies: map[int64]Policy{}, Secrets: map[string]string{}, Variables: map[string]string{}}
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	e.PublicKey, e.PrivateKey = *pub, *priv
	return e, nil
}

// paid says whether a private repository's owner may use rulesets, or
// environments when environments is set, and refuses as GitHub does when
// not.
func (s *Server) paid(w http.ResponseWriter, rp *Repo, environments bool) bool {
	if rp.Private && s.Plans[strings.ToLower(rp.Owner)] == "free" && (!environments || s.FreeWithoutEnvironments) {
		fail(w, 403, "Upgrade to GitHub Pro or make this repository public to enable this feature.")
		return false
	}
	return true
}

func (s *Server) getUser(w http.ResponseWriter, _ *http.Request, t *Token) {
	u := map[string]any{"login": t.Login}
	if t.Scopes != nil {
		u["plan"] = map[string]string{"name": s.Plans[strings.ToLower(t.Login)]}
	}
	reply(w, 200, u)
}

func (s *Server) getOrg(w http.ResponseWriter, r *http.Request, _ *Token) {
	org := strings.ToLower(r.PathValue("org"))
	if !s.Orgs[org] {
		fail(w, 404, "Not Found")
		return
	}
	o := map[string]any{"login": r.PathValue("org"), "plan": map[string]string{"name": s.Plans[org]}}
	if p := s.BasePermission[org]; p != "" {
		o["default_repository_permission"] = p
	}
	reply(w, 200, o)
}

func (s *Server) repoJSON(t *Token, rp *Repo) map[string]any {
	visibility := "public"
	if rp.Private {
		visibility = "private"
	}
	return map[string]any{
		"full_name": rp.Owner + "/" + rp.Name, "private": rp.Private, "visibility": visibility,
		"default_branch": rp.DefaultBranch, "permissions": map[string]bool{"admin": s.isAdmin(t, rp), "pull": true},
	}
}

func (s *Server) listRepos(w http.ResponseWriter, _ *http.Request, t *Token) {
	var out []map[string]any
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range s.Repos {
			if !yield(k) {
				return
			}
		}
	}) {
		rp := s.Repos[k]
		if t.Scopes == nil {
			if !slices.ContainsFunc(t.Repos, func(r string) bool { return strings.EqualFold(r, rp.Owner+"/"+rp.Name) }) {
				continue
			}
		} else if !s.canSee(t, rp) {
			continue
		}
		out = append(out, s.repoJSON(t, rp))
	}
	reply(w, 200, out)
}

func (s *Server) createRepo(w http.ResponseWriter, r *http.Request, t *Token) {
	owner := t.Login
	if org := r.PathValue("org"); org != "" {
		if !s.Orgs[strings.ToLower(org)] {
			fail(w, 404, "Not Found")
			return
		}
		owner = org
	}
	var body struct {
		Name    string `json:"name"`
		Private bool   `json:"private"`
	}
	if !decode(r, &body) || body.Name == "" {
		fail(w, 422, "Repository creation failed.")
		return
	}
	key := strings.ToLower(owner + "/" + body.Name)
	if s.Repos[key] != nil {
		fail(w, 422, "Repository creation failed: name already exists on this account")
		return
	}
	rp := NewRepo(owner, body.Name, body.Private)
	rp.GitDir = s.GitDirs[key]
	s.Repos[key] = rp
	reply(w, 201, s.repoJSON(t, rp))
}

// NewRepo returns an empty repository with every map made.
func NewRepo(owner, name string, private bool) *Repo {
	return &Repo{Owner: owner, Name: name, Private: private, DefaultBranch: "main",
		Files: map[string][]byte{}, Commits: map[string]int{}, WorkflowPermission: "write", CanApprove: true,
		Envs: map[string]*Env{}, Variables: map[string]string{}, Rulesets: map[int64]map[string]any{},
		Collaborators: map[string]string{}, Invited: map[string]bool{}, Teams: map[string]string{}}
}

func (s *Server) userKeys(w http.ResponseWriter, r *http.Request, _ *Token) {
	keys, ok := s.Keys[r.PathValue("user")]
	if !ok {
		fail(w, 404, "Not Found")
		return
	}
	var out []map[string]any
	for i, k := range keys {
		out = append(out, map[string]any{"id": i + 1, "key": k})
	}
	reply(w, 200, out)
}

func (s *Server) getRepo(w http.ResponseWriter, _ *http.Request, t *Token, rp *Repo) {
	reply(w, 200, s.repoJSON(t, rp))
}

func (s *Server) patchRepo(w http.ResponseWriter, r *http.Request, t *Token, rp *Repo) {
	var body map[string]any
	if !decode(r, &body) {
		fail(w, 400, "Problems parsing JSON")
		return
	}
	if p, ok := body["private"].(bool); ok {
		rp.Private = p
	}
	if b, ok := body["default_branch"].(string); ok {
		if !s.hasBranch(rp, b) {
			fail(w, 422, "Validation Failed")
			return
		}
		rp.DefaultBranch = b
	}
	reply(w, 200, s.repoJSON(t, rp))
}

// git runs git on a repository's bare directory.
func git(rp *Repo, args ...string) (string, error) {
	out, err := exec.Command("git", append([]string{"--git-dir", rp.GitDir}, args...)...).Output()
	return string(out), err
}

func (s *Server) branches(rp *Repo) []string {
	if rp.GitDir == "" {
		// Commits stand for history: a repository with either is not
		// empty.
		if len(rp.Files) == 0 && len(rp.Commits) == 0 {
			return nil
		}
		return append([]string{rp.DefaultBranch}, rp.Heads...)
	}
	out, err := git(rp, "for-each-ref", "--format=%(refname:short)", "refs/heads/")
	if err != nil {
		return nil
	}
	return strings.Fields(out)
}

func (s *Server) hasBranch(rp *Repo, b string) bool { return slices.Contains(s.branches(rp), b) }

func (s *Server) listBranches(w http.ResponseWriter, _ *http.Request, _ *Token, rp *Repo) {
	var out []map[string]string
	for _, b := range s.branches(rp) {
		out = append(out, map[string]string{"name": b})
	}
	reply(w, 200, out)
}

func (s *Server) getBranch(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	if !s.hasBranch(rp, r.PathValue("branch")) {
		fail(w, 404, "Branch not found")
		return
	}
	reply(w, 200, map[string]string{"name": r.PathValue("branch")})
}

func (s *Server) getContents(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	path := r.PathValue("path")
	var data []byte
	if rp.GitDir != "" {
		ref := r.URL.Query().Get("ref")
		if ref == "" {
			ref = rp.DefaultBranch
		}
		out, err := exec.Command("git", "--git-dir", rp.GitDir, "show", ref+":"+path).Output()
		if err != nil {
			fail(w, 404, "Not Found")
			return
		}
		data = out
	} else {
		d, ok := rp.Files[path]
		if !ok {
			if len(rp.Files) == 0 {
				fail(w, 404, "This repository is empty.")
				return
			}
			fail(w, 404, "Not Found")
			return
		}
		data = d
	}
	if r.Header.Get("Accept") == "application/vnd.github.raw+json" {
		// The raw media type: the file's bytes, with its blob's hash as
		// the ETag.
		w.Header().Set("ETag", fmt.Sprintf("%q", fmt.Sprintf("%x", sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(data), data)))))
		w.WriteHeader(200)
		w.Write(data)
		return
	}
	reply(w, 200, map[string]any{"type": "file", "encoding": "base64", "size": len(data), "content": base64.StdEncoding.EncodeToString(data)})
}

func (s *Server) listCommits(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	if len(rp.Files) == 0 && len(rp.Commits) == 0 {
		fail(w, 409, "Git Repository is empty.")
		return
	}
	var out []map[string]string
	for i := 0; i < rp.Commits[r.URL.Query().Get("path")]; i++ {
		out = append(out, map[string]string{"sha": strconv.Itoa(i)})
	}
	reply(w, 200, out)
}

func (s *Server) getWorkflowPerms(w http.ResponseWriter, _ *http.Request, _ *Token, rp *Repo) {
	reply(w, 200, map[string]any{"default_workflow_permissions": rp.WorkflowPermission, "can_approve_pull_request_reviews": rp.CanApprove})
}

func (s *Server) putWorkflowPerms(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	var body struct {
		Perm    string `json:"default_workflow_permissions"`
		Approve bool   `json:"can_approve_pull_request_reviews"`
	}
	if !decode(r, &body) || (body.Perm != "read" && body.Perm != "write") {
		fail(w, 422, "Validation Failed")
		return
	}
	rp.WorkflowPermission, rp.CanApprove = body.Perm, body.Approve
	reply(w, 204, nil)
}

func envJSON(name string, e *Env) map[string]any {
	out := map[string]any{"name": name}
	if e.Protected || e.Custom {
		out["deployment_branch_policy"] = map[string]bool{"protected_branches": e.Protected, "custom_branch_policies": e.Custom}
	} else {
		out["deployment_branch_policy"] = nil
	}
	return out
}

func (s *Server) getEnv(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	e := rp.Envs[r.PathValue("env")]
	if e == nil {
		fail(w, 404, "Not Found")
		return
	}
	reply(w, 200, envJSON(r.PathValue("env"), e))
}

func (s *Server) putEnv(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	if !s.paid(w, rp, true) {
		return
	}
	var body struct {
		Policy *struct {
			Protected bool `json:"protected_branches"`
			Custom    bool `json:"custom_branch_policies"`
		} `json:"deployment_branch_policy"`
	}
	if !decode(r, &body) {
		fail(w, 400, "Problems parsing JSON")
		return
	}
	name := r.PathValue("env")
	e := rp.Envs[name]
	if e == nil {
		var err error
		if e, err = newSecrets(); err != nil {
			fail(w, 500, err.Error())
			return
		}
		rp.Envs[name] = e
	}
	e.Protected, e.Custom = false, false
	if body.Policy != nil {
		if body.Policy.Protected == body.Policy.Custom {
			fail(w, 422, "Only one of protected_branches and custom_branch_policies can be true")
			return
		}
		e.Protected, e.Custom = body.Policy.Protected, body.Policy.Custom
	}
	reply(w, 200, envJSON(name, e))
}

func (s *Server) listPolicies(w http.ResponseWriter, _ *http.Request, _ *Repo, e *Env) {
	var out []map[string]any
	for _, id := range slices.Sorted(func(yield func(int64) bool) {
		for id := range e.Policies {
			if !yield(id) {
				return
			}
		}
	}) {
		out = append(out, map[string]any{"id": id, "name": e.Policies[id].Name, "type": e.Policies[id].Type})
	}
	reply(w, 200, map[string]any{"total_count": len(out), "branch_policies": out})
}

func (s *Server) addPolicy(w http.ResponseWriter, r *http.Request, _ *Repo, e *Env) {
	var body struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if !decode(r, &body) || body.Name == "" || !e.Custom {
		fail(w, 404, "Not Found")
		return
	}
	// GitHub takes a branch policy when no type is given.
	switch body.Type {
	case "":
		body.Type = "branch"
	case "branch", "tag":
	default:
		fail(w, 422, "Validation Failed")
		return
	}
	s.next++
	e.Policies[s.next] = Policy{Name: body.Name, Type: body.Type}
	reply(w, 200, map[string]any{"id": s.next, "name": body.Name, "type": body.Type})
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request, _ *Repo, e *Env) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if _, ok := e.Policies[id]; !ok {
		fail(w, 404, "Not Found")
		return
	}
	delete(e.Policies, id)
	reply(w, 204, nil)
}

func (s *Server) publicKey(w http.ResponseWriter, _ *http.Request, _ *Repo, e *Env) {
	reply(w, 200, map[string]string{"key_id": "key-1", "key": base64.StdEncoding.EncodeToString(e.PublicKey[:])})
}

func (s *Server) listSecrets(w http.ResponseWriter, _ *http.Request, _ *Repo, e *Env) {
	var out []map[string]string
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for n := range e.Secrets {
			if !yield(n) {
				return
			}
		}
	}) {
		out = append(out, map[string]string{"name": name})
	}
	reply(w, 200, map[string]any{"total_count": len(out), "secrets": out})
}

func (s *Server) putSecret(w http.ResponseWriter, r *http.Request, _ *Repo, e *Env) {
	var body struct {
		Value string `json:"encrypted_value"`
		KeyID string `json:"key_id"`
	}
	if !decode(r, &body) || body.KeyID != "key-1" {
		fail(w, 422, "Validation Failed")
		return
	}
	sealed, err := base64.StdEncoding.DecodeString(body.Value)
	if _, ok := box.OpenAnonymous(nil, sealed, &e.PublicKey, &e.PrivateKey); err != nil || !ok {
		fail(w, 422, "Bad encrypted value")
		return
	}
	status := 204
	if _, ok := e.Secrets[r.PathValue("name")]; !ok {
		status = 201
	}
	e.Secrets[r.PathValue("name")] = body.Value
	reply(w, status, nil)
}

func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request, _ *Repo, e *Env) {
	if _, ok := e.Secrets[r.PathValue("name")]; !ok {
		fail(w, 404, "Not Found")
		return
	}
	delete(e.Secrets, r.PathValue("name"))
	reply(w, 204, nil)
}

func getVar(w http.ResponseWriter, vars map[string]string, name string) {
	v, ok := vars[name]
	if !ok {
		fail(w, 404, "Not Found")
		return
	}
	reply(w, 200, map[string]string{"name": name, "value": v})
}

func addVar(w http.ResponseWriter, r *http.Request, vars map[string]string) {
	var body struct{ Name, Value string }
	if !decode(r, &body) || body.Name == "" {
		fail(w, 422, "Validation Failed")
		return
	}
	if _, ok := vars[body.Name]; ok {
		fail(w, 409, "Already exists")
		return
	}
	vars[body.Name] = body.Value
	reply(w, 201, map[string]string{})
}

func patchVar(w http.ResponseWriter, r *http.Request, vars map[string]string) {
	var body struct{ Name, Value string }
	name := r.PathValue("name")
	if _, ok := vars[name]; !ok || !decode(r, &body) {
		fail(w, 404, "Not Found")
		return
	}
	vars[name] = body.Value
	reply(w, 204, nil)
}

func (s *Server) getEnvVar(w http.ResponseWriter, r *http.Request, _ *Repo, e *Env) {
	getVar(w, e.Variables, r.PathValue("name"))
}
func (s *Server) addEnvVar(w http.ResponseWriter, r *http.Request, _ *Repo, e *Env) {
	addVar(w, r, e.Variables)
}
func (s *Server) patchEnvVar(w http.ResponseWriter, r *http.Request, _ *Repo, e *Env) {
	patchVar(w, r, e.Variables)
}
func (s *Server) getRepoVar(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	getVar(w, rp.Variables, r.PathValue("name"))
}
func (s *Server) addRepoVar(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	addVar(w, r, rp.Variables)
}
func (s *Server) patchRepoVar(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	patchVar(w, r, rp.Variables)
}

func (s *Server) listRulesets(w http.ResponseWriter, _ *http.Request, _ *Token, rp *Repo) {
	if !s.paid(w, rp, false) {
		return
	}
	var out []map[string]any
	for _, id := range slices.Sorted(func(yield func(int64) bool) {
		for id := range rp.Rulesets {
			if !yield(id) {
				return
			}
		}
	}) {
		out = append(out, map[string]any{"id": id, "name": rp.Rulesets[id]["name"]})
	}
	reply(w, 200, out)
}

func (s *Server) addRuleset(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	if !s.paid(w, rp, false) {
		return
	}
	var body map[string]any
	if !decode(r, &body) {
		fail(w, 400, "Problems parsing JSON")
		return
	}
	s.next++
	body["id"] = s.next
	rp.Rulesets[s.next] = body
	reply(w, 201, body)
}

func (s *Server) getRuleset(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	if !s.paid(w, rp, false) {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	rs, ok := rp.Rulesets[id]
	if !ok {
		fail(w, 404, "Not Found")
		return
	}
	reply(w, 200, rs)
}

func (s *Server) putRuleset(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	if !s.paid(w, rp, false) {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if _, ok := rp.Rulesets[id]; !ok {
		fail(w, 404, "Not Found")
		return
	}
	var body map[string]any
	if !decode(r, &body) {
		fail(w, 400, "Problems parsing JSON")
		return
	}
	body["id"] = id
	rp.Rulesets[id] = body
	reply(w, 200, body)
}

func (s *Server) addCollaborator(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	user := r.PathValue("user")
	if _, ok := s.Keys[user]; !ok {
		fail(w, 404, "Not Found")
		return
	}
	if rp.Collaborators[user] != "" {
		reply(w, 204, nil)
		return
	}
	rp.Invited[user] = true
	reply(w, 201, map[string]any{"id": 1})
}

func (s *Server) collaboratorPermission(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	user := r.PathValue("user")
	p := rp.Collaborators[user]
	if strings.EqualFold(user, rp.Owner) {
		p = "admin"
	}
	if p == "" {
		if _, ok := s.Keys[user]; !ok {
			fail(w, 404, "Not Found")
			return
		}
		p = "none"
	}
	reply(w, 200, map[string]string{"permission": p})
}

// permissions are what GitHub's lists write for a role: each permission
// the role has.
func permissions(role string) map[string]bool {
	rank := map[string]int{"read": 1, "pull": 1, "triage": 2, "write": 3, "push": 3, "maintain": 4, "admin": 5}[role]
	return map[string]bool{"pull": rank >= 1, "triage": rank >= 2, "push": rank >= 3, "maintain": rank >= 4, "admin": rank >= 5}
}

// listCollaborators lists the accepted collaborators, and the owner of a
// repository a person owns, as affiliation=direct does, on one page.
func (s *Server) listCollaborators(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	out := []map[string]any{}
	if page := r.URL.Query().Get("page"); page != "" && page != "1" {
		reply(w, 200, out)
		return
	}
	if !s.Orgs[strings.ToLower(rp.Owner)] {
		out = append(out, map[string]any{"login": rp.Owner, "role_name": "admin", "permissions": permissions("admin")})
	}
	for _, login := range slices.Sorted(maps.Keys(rp.Collaborators)) {
		role := rp.Collaborators[login]
		out = append(out, map[string]any{"login": login, "role_name": role, "permissions": permissions(role)})
	}
	reply(w, 200, out)
}

// listTeams lists the teams with access, on one page; a repository a
// person owns has none.
func (s *Server) listTeams(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	out := []map[string]any{}
	if page := r.URL.Query().Get("page"); page != "" && page != "1" {
		reply(w, 200, out)
		return
	}
	for _, slug := range slices.Sorted(maps.Keys(rp.Teams)) {
		out = append(out, map[string]any{"slug": slug, "name": slug, "permission": rp.Teams[slug]})
	}
	reply(w, 200, out)
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	var body map[string]any
	if !decode(r, &body) {
		fail(w, 400, "Problems parsing JSON")
		return
	}
	ref, _ := body["ref"].(string)
	if !s.hasBranch(rp, ref) {
		fail(w, 422, fmt.Sprintf("No ref found for: %s", ref))
		return
	}
	body["workflow"] = r.PathValue("wf")
	rp.Dispatches = append(rp.Dispatches, body)
	reply(w, 204, nil)
}

// pullJSON is a pull request as the API writes it.
func (s *Server) pullJSON(rp *Repo, p *Pull) map[string]any {
	owner, repo := rp.Owner, map[string]any{"full_name": rp.Owner + "/" + rp.Name}
	switch p.Fork {
	case "":
	case "gone":
		owner, repo = "unknown", nil
	default:
		owner, _, _ = strings.Cut(p.Fork, "/")
		repo = map[string]any{"full_name": p.Fork}
	}
	sha := p.SHA
	if sha == "" && rp.GitDir != "" && p.Fork == "" {
		out, _ := git(rp, "rev-parse", "--verify", "--quiet", "refs/heads/"+p.Head)
		sha = strings.TrimSpace(out)
	}
	head := map[string]any{"ref": p.Head, "sha": sha, "label": owner + ":" + p.Head, "repo": repo}
	return map[string]any{
		"number":   p.Number,
		"title":    p.Title,
		"state":    p.State,
		"merged":   p.Merged,
		"html_url": fmt.Sprintf("https://github.com/%s/%s/pull/%d", rp.Owner, rp.Name, p.Number),
		"head":     head,
		"base":     map[string]any{"ref": p.Base},
	}
}

func (s *Server) getPull(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	for _, p := range rp.Pulls {
		if fmt.Sprint(p.Number) == r.PathValue("n") {
			reply(w, 200, s.pullJSON(rp, p))
			return
		}
	}
	fail(w, 404, "Not Found")
}

// updatePull closes or reopens a pull request: the state is all it
// changes.
func (s *Server) updatePull(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	var body struct{ State string }
	if !decode(r, &body) || body.State != "open" && body.State != "closed" {
		fail(w, 422, "Validation Failed")
		return
	}
	for _, p := range rp.Pulls {
		if fmt.Sprint(p.Number) == r.PathValue("n") {
			if p.Merged {
				fail(w, 422, "Validation Failed: the pull request is merged")
				return
			}
			p.State = body.State
			reply(w, 200, s.pullJSON(rp, p))
			return
		}
	}
	fail(w, 404, "Not Found")
}

// comment adds a comment to a pull request, which GitHub keeps as an
// issue's.
func (s *Server) comment(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	var body struct{ Body string }
	if !decode(r, &body) || body.Body == "" {
		fail(w, 422, "Validation Failed")
		return
	}
	for _, p := range rp.Pulls {
		if fmt.Sprint(p.Number) == r.PathValue("n") {
			p.Comments = append(p.Comments, body.Body)
			reply(w, 201, map[string]any{"body": body.Body})
			return
		}
	}
	fail(w, 404, "Not Found")
}

func (s *Server) openPull(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	var body struct{ Title, Body, Head, Base string }
	if !decode(r, &body) || body.Title == "" || body.Head == "" || body.Base == "" {
		fail(w, 422, "Validation Failed")
		return
	}
	head := strings.TrimPrefix(body.Head, rp.Owner+":")
	if !s.hasBranch(rp, head) || !s.hasBranch(rp, body.Base) {
		fail(w, 422, "Validation Failed: head or base does not exist")
		return
	}
	for _, p := range rp.Pulls {
		if p.Head == head && p.Base == body.Base && p.State == "open" {
			fail(w, 422, "Validation Failed: A pull request already exists for "+rp.Owner+":"+head+".")
			return
		}
	}
	p := &Pull{Number: len(rp.Pulls) + 1, Title: body.Title, Body: body.Body, Head: head, Base: body.Base, State: "open"}
	rp.Pulls = append(rp.Pulls, p)
	reply(w, 201, s.pullJSON(rp, p))
}

func (s *Server) listPulls(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	q := r.URL.Query()
	state := q.Get("state")
	if state == "" {
		state = "open"
	}
	out := []map[string]any{}
	for _, p := range rp.Pulls {
		if (state == "all" || p.State == state) && (q.Get("head") == "" || q.Get("head") == rp.Owner+":"+p.Head) && (q.Get("base") == "" || q.Get("base") == p.Base) {
			out = append(out, s.pullJSON(rp, p))
		}
	}
	reply(w, 200, out)
}

func keyJSON(k *DeployKey) map[string]any {
	return map[string]any{"id": k.ID, "key": k.Key, "title": k.Title, "read_only": k.ReadOnly, "verified": true}
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, t *Token, rp *Repo) {
	if !s.isAdmin(t, rp) {
		fail(w, 404, "Not Found")
		return
	}
	per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if per <= 0 {
		per = 30
	}
	if page <= 0 {
		page = 1
	}
	out := []map[string]any{}
	for i, k := range rp.DeployKeys {
		if i >= (page-1)*per && i < page*per {
			out = append(out, keyJSON(k))
		}
	}
	reply(w, 200, out)
}

// addKey takes a key GitHub does not hold yet, on any repository: GitHub
// answers "key is already in use" to a key it has.
func (s *Server) addKey(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	var body struct {
		Title    string `json:"title"`
		Key      string `json:"key"`
		ReadOnly *bool  `json:"read_only"`
	}
	if !decode(r, &body) || body.Key == "" {
		fail(w, 422, "Validation Failed")
		return
	}
	fields := strings.Fields(body.Key)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") {
		fail(w, 422, "Validation Failed: key is invalid. You must supply a key in OpenSSH public key format")
		return
	}
	key := fields[0] + " " + fields[1]
	for _, other := range s.Repos {
		for _, k := range other.DeployKeys {
			if k.Key == key {
				fail(w, 422, "Validation Failed: key is already in use")
				return
			}
		}
	}
	s.next++
	k := &DeployKey{ID: s.next, Title: body.Title, Key: key, ReadOnly: body.ReadOnly == nil || *body.ReadOnly}
	rp.DeployKeys = append(rp.DeployKeys, k)
	reply(w, 201, keyJSON(k))
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request, _ *Token, rp *Repo) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	for i, k := range rp.DeployKeys {
		if k.ID == id {
			rp.DeployKeys = slices.Delete(rp.DeployKeys, i, i+1)
			reply(w, 204, nil)
			return
		}
	}
	fail(w, 404, "Not Found")
}

// DeployKeysOf returns a copy of a repository's deploy keys.
func (s *Server) DeployKeysOf(owner, repo string) []DeployKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	rp := s.Repos[strings.ToLower(owner+"/"+repo)]
	if rp == nil {
		return nil
	}
	var out []DeployKey
	for _, k := range rp.DeployKeys {
		out = append(out, *k)
	}
	return out
}
