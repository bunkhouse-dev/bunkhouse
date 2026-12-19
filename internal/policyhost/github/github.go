// Package github keeps the policy in a private GitHub repository and builds
// the bundle there, with GitHub Actions. It talks to GitHub's REST API with
// net/http and no GitHub library.
//
// What it sets up, from the practical guide's "Before the first machine":
//
//   - Two private repositories: the policy repository, and the publishing
//     repository, which holds only bundle.json. A public repository is
//     refused.
//   - Deploy keys on the publishing repository, and no tokens: the build
//     job's, with write access, which init makes and stores only as the
//     build job's secret; and one read-only key per machine, its fetch_key,
//     added when the machine is accepted (deploykeys.go).
//   - A ruleset on the policy repository's default branch: a pull request
//     with the chosen number of approvals, stale approvals dismissed, review
//     by a code owner when there is anyone to review, the bunkhouse check
//     job passing, no force push and no deletion.
//   - The Actions environment publish, which only the default branch can
//     deploy to. It holds the bundle key and the build job's deploy key as
//     secrets, sealed with the environment's public key, and the publishing
//     location as a variable. A workflow run for a pull request, from a
//     fork or not, never gets them. Prepare stores the secrets while no
//     branch deploys to it; the default branch gets it only once nobody
//     but the person who runs init can push to that branch unreviewed:
//     once the ruleset protects it, after the first record has its
//     signatures (the co-signers push them to the open branch), and before
//     anyone is invited.
//   - Actions' default token read-only, and unable to approve pull
//     requests.
//   - The anchor as the repository variable BUNKHOUSE_ANCHOR. It lives
//     outside the files, where a proposed change cannot move it.
//   - The workflows and CODEOWNERS, in the first commit.
//   - With an identity provider (Settings.Directory), the sync job
//     (sync.go): its workflow and its environment bunkhouse-sync, which
//     holds no bundle key. Without a ruleset it pushes with its own
//     GITHUB_TOKEN; with one, with a GitHub App of its own (syncapp.go),
//     the one actor the ruleset lets bypass it, and a second ruleset that
//     nobody bypasses keeps the branch from force pushes and deletion.
//
// The ruleset and the environment are two things GitHub's plan may refuse
// for a private repository: GitHub Free refuses rulesets, and may refuse
// environments. init learns each from GitHub's answer, says what going on
// without it leaves open (Risks), and goes on once the person accepts:
// without a ruleset, anyone with write access pushes to the default branch,
// and so can read the environment's secrets with a workflow there; without
// an environment, the build job's secrets are repository secrets, which a
// workflow on any branch reads. Either way everyone with write access can
// read the bundle key, which is fine only when all of them are trusted like
// an admin. Inspect reports each every time; Repair adds each once GitHub
// allows it.
//
// The person who runs init needs only their own token, as gh gives it:
// everything above is made through the API.
package github

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"

	"bunkhouse.io/internal/policyhost"
)

// DefaultAPI is the base URL of GitHub's REST API.
const DefaultAPI = "https://api.github.com"

// The names init gives things on GitHub.
const (
	// Environment is the Actions environment of the build job.
	Environment = "publish"

	// BundleKeySecret and PublishKeySecret are the environment's secrets:
	// the bundle key, and the build job's deploy key, an OpenSSH private
	// key. The build workflow reads them under these names.
	BundleKeySecret  = "BUNKHOUSE_BUNDLE_KEY"
	PublishKeySecret = "BUNKHOUSE_PUBLISH_KEY"

	// AnchorVariable is a repository variable, which the check job reads
	// too; PublishVariable is the environment's.
	AnchorVariable  = "BUNKHOUSE_ANCHOR"
	PublishVariable = "BUNKHOUSE_PUBLISH"

	// RulesetName is the ruleset init makes on the default branch.
	RulesetName = "bunkhouse"

	// BundleFile is the file the build publishes.
	BundleFile = "bundle.json"

	// actionsAppID is the GitHub App that GitHub Actions runs as. The
	// required check must come from it, so that nobody can pass it by
	// posting a status of the same name.
	actionsAppID = 15368
)

// Config is what the host is told.
type Config struct {
	// API is the base URL of the REST API. Empty means DefaultAPI.
	API string

	// Web is GitHub's web address, for the Git URL.
	// Empty means https://github.com, or the API's host for GitHub
	// Enterprise Server.
	Web string

	// Token is the admin's token. It needs to create repositories and
	// administer them: classic scopes repo and workflow, as gh gives.
	Token string

	// Owner is the account or organisation that owns both repositories.
	// Empty means the token's own account.
	Owner string

	// Repo is the policy repository; PublishRepo holds only bundle.json.
	Repo, PublishRepo string

	// Settings are the team's choices.
	Settings policyhost.Settings

	// PublishBranch is the publishing repository's branch the build job
	// pushes to and machines read. Empty means the repository's default
	// branch, as GitHub says once the repository exists.
	PublishBranch string

	// DevSource is the Bunkhouse source, OWNER/REPO, that the build job
	// installs a development build of Bunkhouse from, over SSH with a
	// read-only deploy key of its own there (devsource.go). Empty for a
	// release, which the jobs install from its module.
	DevSource string

	// AllowUnprotected accepts going on without a ruleset or an
	// environment that GitHub refuses for a private repository on the
	// owner's plan (--allow-unprotected). Without it, the host asks when
	// Interactive, and stops otherwise.
	AllowUnprotected, Interactive bool

	// NoRuleset and NoEnvironment are the setup init made before: the
	// default branch without a ruleset, and the build job's secrets as
	// repository secrets without an environment.
	NoRuleset, NoEnvironment bool

	// OnChange keeps the setup when the host changed NoRuleset or
	// NoEnvironment: GitHub refused one and the person went on without it,
	// or Repair added one GitHub allows now.
	OnChange func() error

	// GitURL, when not empty, is where the first commit is pushed in
	// place of the repository's address on GitHub. For tests.
	GitURL string

	// Client sends the requests. Nil means http.DefaultClient.
	Client *http.Client

	// Wait is how long to wait for GitHub to see a workflow that was just
	// pushed before starting it. Zero means 3 seconds.
	Wait time.Duration

	// Browser opens a page in the person's browser, for making the sync
	// job's GitHub App; nil leaves it to the person, who is told the
	// address. Listen listens on 127.0.0.1 for GitHub's redirects; nil
	// means any free port. AppTime is how long the person has; zero means
	// an hour, as GitHub's manifest flow allows.
	Browser func(url string) error
	Listen  func() (net.Listener, error)
	AppTime time.Duration
}

// Host is a policy repository on GitHub.
type Host struct {
	c   Config
	api *client

	// login is the token's account, once Preflight read it.
	login string

	// noRuleset and noEnvironment are the protections the setup goes
	// without, because GitHub refused them.
	noRuleset, noEnvironment bool

	// app is the sync job's GitHub App, once made or read.
	app syncApp
}

var _ policyhost.Host = (*Host)(nil)

var (
	ownerRule   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	repoRule    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	handleRule  = ownerRule
	versionRule = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	branchRule  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)
)

// CheckHandle says whether s can be a GitHub account name.
func CheckHandle(s string) error {
	if !handleRule.MatchString(s) {
		return fmt.Errorf("%q is not a GitHub account name", s)
	}
	return nil
}

// CheckRepoName says whether s can be a repository name.
func CheckRepoName(s string) error {
	if !repoRule.MatchString(s) || s == "." || s == ".." {
		return fmt.Errorf("%q is not a repository name", s)
	}
	return nil
}

// New returns the host c describes.
func New(c Config) (*Host, error) {
	if c.Token == "" {
		return nil, errors.New("github: no token")
	}
	if c.Owner != "" && !ownerRule.MatchString(c.Owner) {
		return nil, fmt.Errorf("github: %q is not an account or organisation name", c.Owner)
	}
	for _, r := range []string{c.Repo, c.PublishRepo} {
		if err := CheckRepoName(r); err != nil {
			return nil, fmt.Errorf("github: %v", err)
		}
	}
	if strings.EqualFold(c.Repo, c.PublishRepo) {
		return nil, errors.New("github: the policy repository and the publishing repository are two repositories: the keys every machine holds must not reach the policy")
	}
	if !branchRule.MatchString(c.Settings.Branch) || strings.Contains(c.Settings.Branch, "..") {
		return nil, fmt.Errorf("github: %q is not a branch name init accepts", c.Settings.Branch)
	}
	if !versionRule.MatchString(c.Settings.BunkhouseVersion) {
		return nil, fmt.Errorf("github: %q is not a bunkhouse version", c.Settings.BunkhouseVersion)
	}
	for _, h := range slices.Concat(c.Settings.Mergers, c.Settings.CodeOwners) {
		if err := CheckHandle(h); err != nil {
			return nil, fmt.Errorf("github: %v", err)
		}
	}
	if c.Settings.Approvals < 0 || c.Settings.Approvals > 10 {
		return nil, fmt.Errorf("github: %d approvals: GitHub takes 0 to 10", c.Settings.Approvals)
	}
	api := strings.TrimSuffix(c.API, "/")
	if api == "" {
		api = DefaultAPI
	}
	u, err := url.Parse(api)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("github: %q is not an API URL", c.API)
	}
	c.API = api
	if c.Web == "" {
		c.Web = "https://github.com"
		if u.Host != "api.github.com" {
			c.Web = u.Scheme + "://" + strings.TrimPrefix(u.Host, "api.")
		}
	}
	c.Web = strings.TrimSuffix(c.Web, "/")
	if c.PublishBranch != "" && (!branchRule.MatchString(c.PublishBranch) || strings.Contains(c.PublishBranch, "..")) {
		return nil, fmt.Errorf("github: %q is not a branch name init accepts", c.PublishBranch)
	}
	if c.DevSource != "" {
		if err := CheckSource(c.DevSource); err != nil {
			return nil, fmt.Errorf("github: the Bunkhouse source: %v", err)
		}
	}
	if c.Wait == 0 {
		c.Wait = 3 * time.Second
	}
	hc := c.Client
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Host{c: c, api: &client{api: api, token: c.Token, http: hc}, noRuleset: c.NoRuleset, noEnvironment: c.NoEnvironment}, nil
}

// String names the policy repository.
func (h *Host) String() string { return "the GitHub repository " + h.full(h.c.Repo) }

// Owner is the owner of both repositories, once known.
func (h *Host) Owner() string { return h.c.Owner }

func (h *Host) full(repo string) string {
	owner := h.c.Owner
	if owner == "" {
		owner = "(you)"
	}
	return owner + "/" + repo
}

func (h *Host) repoPath(repo string) string {
	return "/repos/" + esc(h.c.Owner) + "/" + esc(repo)
}

// Location is what bunkhouse build --publish takes: the publishing
// repository's branch, pushed over SSH with the build job's deploy key.
func (h *Host) Location() string {
	return "github-ssh:" + h.c.Owner + "/" + h.c.PublishRepo + "/" + BundleFile + "@" + h.publishBranch()
}

// FetchURL is what bunkhoused enroll -bundle takes: the publishing
// repository, read over SSH with the machine's own deploy key, at its
// default branch, which is the one the build job pushes to.
func (h *Host) FetchURL() string {
	return "github:" + h.c.Owner + "/" + h.c.PublishRepo
}

// PublishBranch is the branch the build job pushes to.
func (h *Host) PublishBranch() string { return h.publishBranch() }

// PublishRepository names the publishing repository, OWNER/REPO: where
// each machine's read-only deploy key is.
func (h *Host) PublishRepository() string { return h.full(h.c.PublishRepo) }

func (h *Host) publishBranch() string {
	if h.c.PublishBranch == "" {
		return "main"
	}
	return h.c.PublishBranch
}

// NoRuleset reports whether the default branch goes without a ruleset.
func (h *Host) NoRuleset() bool { return h.noRuleset }

// NoEnvironment reports whether the build job's secrets are repository
// secrets, without an environment.
func (h *Host) NoEnvironment() bool { return h.noEnvironment }

// Risks says, a sentence each, what a setup without a ruleset, or without
// an environment, leaves open.
func Risks(branch string, noRuleset, noEnvironment bool) []string {
	var r []string
	if noRuleset {
		r = append(r, fmt.Sprintf("Anyone with write access to the policy repository can push to %s without a review and without bunkhouse check, and the build job publishes what they push.", branch))
	}
	if noEnvironment {
		r = append(r, "The bundle key and the build job's deploy key are repository secrets, which a workflow on any branch reads: everyone with write access can read the bundle key and the build job's deploy key, and with the bundle key publish a bundle machines accept.")
	} else if noRuleset {
		r = append(r, fmt.Sprintf("The bundle key and the build job's deploy key are in the %s environment, which only %s deploys to; but anyone with write access can push a workflow to %s: everyone with write access can read the bundle key and the build job's deploy key, and with the bundle key publish a bundle machines accept.", Environment, branch, branch))
	}
	if noRuleset || noEnvironment {
		r = append(r, "That is fine only when everyone with write access to the policy repository is trusted like an admin.")
	}
	return append(r, "Signatures still guard everything admins sign: admins.yaml and the signed files of C1.")
}

// writers are the mergers init gives write access, the person who runs it
// aside.
func (h *Host) writers() []string {
	var out []string
	for _, m := range h.c.Settings.Mergers {
		if !strings.EqualFold(m, h.login) {
			out = append(out, m)
		}
	}
	return out
}

// goWithout says what the setup leaves open without the protections GitHub
// refused, a ruleset or an environment or both, and goes on without them
// when the person accepted that with --allow-unprotected or answers yes
// now. refusal is GitHub's answer.
func (h *Host) goWithout(ui policyhost.UI, refusal error, ruleset, environment bool) error {
	ruleset = ruleset && !h.noRuleset
	environment = environment && !h.noEnvironment
	if !ruleset && !environment {
		return nil
	}
	say := func(format string, args ...any) {
		if ui != nil {
			ui.Say(format, args...)
		}
	}
	what := "a ruleset"
	switch {
	case ruleset && environment:
		what = "a ruleset and an environment"
	case environment:
		what = "an environment"
	}
	why := fmt.Sprintf("GitHub refuses %s for the private repository %s, on the plan of %s.", what, h.full(h.c.Repo), h.c.Owner)
	say("\n%s init can go on without, and then:", why)
	for _, r := range Risks(h.c.Settings.Branch, ruleset || h.noRuleset, environment || h.noEnvironment) {
		say("  - %s", r)
	}
	if w := h.writers(); len(w) > 0 {
		say("init gives %s write access to %s: each of them can then read the bundle key.", strings.Join(w, ", "), h.full(h.c.Repo))
	}
	say("Once GitHub allows it, bunkhouse init --repair adds what is missing.")
	switch {
	case h.c.AllowUnprotected:
		say("Going on without, as --allow-unprotected says.")
	case h.c.Interactive && ui != nil:
		ok, err := ui.Confirm("Go on without that protection?", false)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("stopped: upgrade the plan of %s to GitHub Pro, Team or Enterprise, or keep the policy in a local Git repository (--host git)", h.c.Owner)
		}
	default:
		return fmt.Errorf("%s Give --allow-unprotected to go on without (%w)", why, refusal)
	}
	h.noRuleset = h.noRuleset || ruleset
	h.noEnvironment = h.noEnvironment || environment
	return h.changed()
}

// changed keeps the setup after NoRuleset or NoEnvironment changed.
func (h *Host) changed() error {
	if h.c.OnChange == nil {
		return nil
	}
	return h.c.OnChange()
}

// Plan says what init sets up.
func (h *Host) Plan() []string {
	s := h.c.Settings
	review := fmt.Sprintf("%d approval", s.Approvals)
	if s.Approvals != 1 {
		review += "s"
	}
	if s.Approvals > 0 {
		review += ", from an admin for the signed files"
	}
	mergers := "only you"
	if len(s.Mergers) > 0 {
		mergers = strings.Join(s.Mergers, ", ")
	}
	protection := []string{
		fmt.Sprintf("a ruleset on %s: a pull request with %s and the %q check; no force push, no deletion; stale approvals dismissed", s.Branch, review, CheckName),
		fmt.Sprintf("who can merge: %s", mergers),
	}
	if h.noRuleset {
		protection = []string{
			fmt.Sprintf("NO RULESET on %s, which GitHub refuses on this plan: anyone with write access pushes to it without a review, and can read the bundle key and the build job's deploy key with a workflow there", s.Branch),
			fmt.Sprintf("who can push and merge: %s", mergers),
		}
	}
	if h.noEnvironment {
		protection = append(protection, "the bundle key and the build job's deploy key as REPOSITORY SECRETS, which GitHub allows in place of an environment: anyone with write access can read them")
	} else {
		protection = append(protection, fmt.Sprintf("the Actions environment %s, holding the bundle key and the build job's deploy key, which %s deploys to once it is protected and the first record has its signatures", Environment, s.Branch))
	}
	lines := append([]string{
		fmt.Sprintf("the private repository %s for the policy, default branch %s", h.full(h.c.Repo), s.Branch),
		fmt.Sprintf("the private repository %s, which holds only %s", h.full(h.c.PublishRepo), BundleFile),
	}, append(protection,
		"Actions' default token read-only",
		fmt.Sprintf("the workflows %s and %s, and %s", CheckWorkflow, BuildWorkflow, CodeOwners),
		fmt.Sprintf("a deploy key with write access to %s for the build job, made here and kept only as its secret", h.full(h.c.PublishRepo)),
		fmt.Sprintf("for each machine, a read-only deploy key of its own on %s, added when you accept the machine", h.full(h.c.PublishRepo)),
	)...)
	lines = append(lines, h.syncPlan()...)
	if h.c.DevSource != "" {
		lines = append(lines, fmt.Sprintf("for this development build, a read-only deploy key on %s, the Bunkhouse source, kept only as the repository secret %s, which both jobs install bunkhouse with", h.c.DevSource, DevSourceKeySecret))
	}
	return lines
}

// user is the part of GET /user that is used.
type user struct {
	Login string `json:"login"`
}

// repo is the part of a repository that is used.
type repo struct {
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	DefaultBranch string `json:"default_branch"`
	Permissions   *struct {
		Admin bool `json:"admin"`
	} `json:"permissions"`
}

// Preflight checks the token, the owner and the repositories that exist
// already, before anything is created. Whether GitHub allows a ruleset and
// an environment it learns in Prepare, from GitHub's answers.
func (h *Host) Preflight(ctx context.Context, ui policyhost.UI) error {
	var me user
	a, err := h.api.call(ctx, "GET", "/user", nil, &me)
	if err != nil {
		if a != nil && a.status == http.StatusUnauthorized {
			return errors.New("GitHub does not accept the token")
		}
		return err
	}
	h.login = me.Login
	// A classic or OAuth token lists its scopes; a fine-grained one does
	// not, and GitHub refuses what it cannot do later.
	if scopes := a.header.Get("X-OAuth-Scopes"); a.header.Values("X-OAuth-Scopes") != nil {
		have := map[string]bool{}
		for _, s := range strings.Split(scopes, ",") {
			have[strings.TrimSpace(s)] = true
		}
		var missing []string
		for _, s := range []string{"repo", "workflow"} {
			if !have[s] {
				missing = append(missing, s)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("the GitHub token lacks the scopes %s: run `gh auth refresh --scopes %s`", strings.Join(missing, ", "), strings.Join(missing, ","))
		}
	}
	if h.c.Owner == "" {
		h.c.Owner = me.Login
	}
	if !strings.EqualFold(h.c.Owner, me.Login) {
		if _, err := h.api.call(ctx, "GET", "/orgs/"+esc(h.c.Owner), nil, nil); err != nil {
			if errors.Is(err, errNotFound) {
				return fmt.Errorf("%s is neither your account (%s) nor an organisation you belong to", h.c.Owner, me.Login)
			}
			return err
		}
	}

	for _, name := range []string{h.c.Repo, h.c.PublishRepo} {
		r, err := h.getRepo(ctx, name)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if !r.Private {
			return fmt.Errorf("%s is public: the policy and its bundles live in private repositories. Make it private on GitHub, or choose another name", r.FullName)
		}
		if r.Permissions == nil || !r.Permissions.Admin {
			return fmt.Errorf("you are not an admin of %s, so init cannot protect it", r.FullName)
		}
	}
	// A policy repository that holds commits is someone's policy already.
	var branches []json.RawMessage
	if _, err := h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/branches?per_page=1", nil, &branches); err == nil && len(branches) > 0 {
		return fmt.Errorf("%s has commits already: init starts a policy repository from nothing", h.full(h.c.Repo))
	} else if err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	if _, err := h.api.call(ctx, "GET", h.repoPath(h.c.PublishRepo)+"/contents/"+BundleFile, nil, nil); err == nil {
		return fmt.Errorf("%s holds a %s already: the first build publishes into a repository without one", h.full(h.c.PublishRepo), BundleFile)
	} else if !errors.Is(err, errNotFound) {
		return err
	}
	// Only the build job's key may write to the publishing repository.
	// init does not delete the keys of a repository it did not make: it
	// stops, before anything is made, and names them. A key of the build
	// job's title is from an init that stopped, and is replaced.
	if keys, err := h.deployKeys(ctx, h.keysPath()); err != nil && !errors.Is(err, errNotFound) {
		return err
	} else {
		var writers []string
		for _, k := range keys {
			if !k.ReadOnly && k.Title != WriteKeyTitle {
				writers = append(writers, fmt.Sprintf("%q", k.Title))
			}
		}
		if len(writers) > 0 {
			return fmt.Errorf("%s has deploy keys with write access, %s, and only the build job's may write there: delete them on GitHub, or choose another publishing repository", h.full(h.c.PublishRepo), strings.Join(writers, ", "))
		}
	}
	if err := h.checkDevSource(ctx); err != nil {
		return err
	}
	if ui != nil {
		ui.Say("GitHub: you are %s; the repositories go under %s.", me.Login, h.c.Owner)
	}
	return nil
}

func (h *Host) getRepo(ctx context.Context, name string) (*repo, error) {
	var r repo
	if _, err := h.api.call(ctx, "GET", h.repoPath(name), nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Prepare makes the repositories first, then the build job's environment,
// its deploy key and its secrets. It asks only when GitHub refuses a
// ruleset or an environment for the private policy repository.
func (h *Host) Prepare(ctx context.Context, ui policyhost.UI, bundleKey ed25519.PrivateKey) (*policyhost.Publishing, error) {
	if _, err := h.WhoAmI(ctx); err != nil {
		return nil, err
	}
	for _, r := range []struct{ name, what string }{
		{h.c.Repo, "the Bunkhouse policy: who may log in where"},
		{h.c.PublishRepo, "the Bunkhouse bundle, built and signed from the policy"},
	} {
		if err := h.ensureRepo(ctx, ui, r.name, r.what); err != nil {
			return nil, err
		}
	}
	if h.c.PublishBranch == "" {
		// Machines read the default branch, so the build pushes to it.
		pub, err := h.getRepo(ctx, h.c.PublishRepo)
		if err != nil {
			return nil, err
		}
		if pub.DefaultBranch != "" {
			h.c.PublishBranch = pub.DefaultBranch
		}
	}
	if err := h.setActions(ctx); err != nil {
		return nil, err
	}
	// The practical guide: "Keep the repo private and protect its main
	// branch." GitHub's answers say whether the owner's plan allows a
	// ruleset and an environment for this private repository: the ruleset
	// is only read here, and made in Finish, once the first push is in.
	var refusal error
	var noRuleset, noEnvironment bool
	if !h.noRuleset {
		if _, err := h.findRuleset(ctx); errors.Is(err, ErrPlan) {
			noRuleset, refusal = true, err
		} else if err != nil {
			return nil, err
		}
	}
	if !h.noEnvironment {
		// No branch deploys to the environment yet: the secrets go there
		// now, and the default branch gets it in Finish, once protected.
		if err := h.ensureEnvironment(ctx, false); errors.Is(err, ErrPlan) {
			noEnvironment, refusal = true, err
		} else if err != nil {
			return nil, err
		}
	}
	if err := h.goWithout(ui, refusal, noRuleset, noEnvironment); err != nil {
		return nil, err
	}
	if err := h.ensureWriteKey(ctx, false); err != nil {
		return nil, err
	}
	if err := h.ensureDevSourceKey(ctx, false); err != nil {
		return nil, err
	}
	if err := h.prepareSync(ctx, ui, true); err != nil {
		return nil, err
	}
	if bundleKey != nil {
		if err := h.SetBundleKey(ctx, bundleKey); err != nil {
			return nil, err
		}
	}
	if err := h.setVariable(ctx, !h.noEnvironment, PublishVariable, h.Location()); err != nil {
		return nil, err
	}
	where := "secrets of the " + Environment + " environment, which no branch deploys to until " + h.c.Settings.Branch + " is protected"
	if h.noEnvironment {
		where = "repository secrets"
	}
	ui.Say("Made the build job a deploy key with write access to %s, and stored it and the bundle key as %s; %s=%s.", h.full(h.c.PublishRepo), where, PublishVariable, h.Location())
	if h.c.DevSource != "" {
		ui.Say("Made the jobs a read-only deploy key on %s, the Bunkhouse source they install this development build from, and stored it as the repository secret %s, which the check job reads too.", h.c.DevSource, DevSourceKeySecret)
	}
	return &policyhost.Publishing{Location: h.Location(), FetchURL: h.FetchURL()}, nil
}

// SetBundleKey stores key as the build job's bundle key: the secret
// BundleKeySecret of the environment, or of the repository in a setup
// without one.
func (h *Host) SetBundleKey(ctx context.Context, key ed25519.PrivateKey) error {
	if _, err := h.WhoAmI(ctx); err != nil {
		return err
	}
	return h.setSecret(ctx, BundleKeySecret, []byte(base64.StdEncoding.EncodeToString(key.Seed())))
}

// ensureRepo makes a private repository, or checks the one there.
func (h *Host) ensureRepo(ctx context.Context, ui policyhost.UI, name, what string) error {
	r, err := h.getRepo(ctx, name)
	if err == nil {
		if !r.Private {
			return fmt.Errorf("%s is public: the policy and its bundles live in private repositories", r.FullName)
		}
		return nil
	}
	if !errors.Is(err, errNotFound) {
		return err
	}
	path := "/user/repos"
	if !strings.EqualFold(h.c.Owner, h.login) {
		path = "/orgs/" + esc(h.c.Owner) + "/repos"
	}
	body := map[string]any{
		"name": name, "description": what, "private": true, "auto_init": false,
		"has_issues": false, "has_projects": false, "has_wiki": false,
	}
	var made repo
	if _, err := h.api.call(ctx, "POST", path, body, &made); err != nil {
		return err
	}
	if !made.Private {
		return fmt.Errorf("GitHub made %s public: make it private before going on", made.FullName)
	}
	ui.Say("Created the private repository %s.", h.full(name))
	return nil
}

// actionsPermissions is the repository's default workflow token.
type actionsPermissions struct {
	DefaultWorkflowPermissions   string `json:"default_workflow_permissions"`
	CanApprovePullRequestReviews bool   `json:"can_approve_pull_request_reviews"`
}

func (h *Host) setActions(ctx context.Context) error {
	_, err := h.api.call(ctx, "PUT", h.repoPath(h.c.Repo)+"/actions/permissions/workflow",
		actionsPermissions{DefaultWorkflowPermissions: "read", CanApprovePullRequestReviews: false}, nil)
	return err
}

// environment is the part of an environment that is used.
type environment struct {
	DeploymentBranchPolicy *struct {
		ProtectedBranches    bool `json:"protected_branches"`
		CustomBranchPolicies bool `json:"custom_branch_policies"`
	} `json:"deployment_branch_policy"`
}

type branchPolicy struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// isBranch reports whether p is a policy for the branch name: a policy of
// type tag lets a tag of that name deploy. GitHub calls a policy without a
// type a branch policy, as GitHub Enterprise Server did before tag
// policies.
func (p branchPolicy) isBranch(name string) bool {
	return p.Name == name && (p.Type == "" || p.Type == "branch")
}

// NoBranch names the branch policy that keeps every branch from deploying:
// Git refuses ".." in a ref name, so no branch can have it. An environment
// with custom branch policies and none listed lets any branch deploy, as
// GitHub showed on 2026-12-18; so "no branch" needs a policy that matches
// nothing.
const NoBranch = "bunkhouse..no-branch"

// ensureEnvironment makes the publish environment, with custom branch
// policies: the default branch's alone when deploy is set, and NoBranch's
// alone otherwise, so that no branch deploys to it.
func (h *Host) ensureEnvironment(ctx context.Context, deploy bool) error {
	return h.ensureEnvironmentNamed(ctx, Environment, deploy)
}

// ensureEnvironmentNamed makes the environment name as ensureEnvironment
// makes the publish environment.
func (h *Host) ensureEnvironmentNamed(ctx context.Context, name string, deploy bool) error {
	envPath := h.repoPath(h.c.Repo) + "/environments/" + esc(name)
	body := map[string]any{"deployment_branch_policy": map[string]bool{"protected_branches": false, "custom_branch_policies": true}}
	if _, err := h.api.call(ctx, "PUT", envPath, body, nil); err != nil {
		return err
	}
	policies, err := h.branchPolicies(ctx, name)
	if err != nil {
		return err
	}
	want := NoBranch
	if deploy {
		want = h.c.Settings.Branch
	}
	// The wanted policy goes in before any other comes out, so that the
	// list is never empty: an empty list lets every branch deploy.
	have := false
	for _, p := range policies {
		if p.isBranch(want) {
			have = true
		}
	}
	if !have {
		if _, err := h.api.call(ctx, "POST", envPath+"/deployment-branch-policies", map[string]string{"name": want, "type": "branch"}, nil); err != nil {
			return err
		}
	}
	kept := false
	for _, p := range policies {
		if !kept && p.isBranch(want) {
			kept = true
			continue
		}
		if _, err := h.api.call(ctx, "DELETE", fmt.Sprintf("%s/deployment-branch-policies/%d", envPath, p.ID), nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// branchPolicies lists the deployment branch policies of the environment
// name.
func (h *Host) branchPolicies(ctx context.Context, name string) ([]branchPolicy, error) {
	var list struct {
		BranchPolicies []branchPolicy `json:"branch_policies"`
	}
	_, err := h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/environments/"+esc(name)+"/deployment-branch-policies?per_page=100", nil, &list)
	return list.BranchPolicies, err
}

// publicKey is an environment's key for secrets.
type publicKey struct {
	KeyID string `json:"key_id"`
	Key   string `json:"key"`
}

// Seal encrypts value for a key GitHub gave, as GitHub takes secrets: a
// libsodium sealed box, in base64.
func Seal(key string, value []byte) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return "", errors.New("github: the public key for secrets is not 32 bytes of base64")
	}
	var pk [32]byte
	copy(pk[:], raw)
	sealed, err := box.SealAnonymous(nil, value, &pk, rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// secretsPath is the path of the environment's secrets, or of the
// repository's.
func (h *Host) secretsPath(inEnvironment bool) string {
	if inEnvironment {
		return h.envSecretsPath(Environment)
	}
	return h.envSecretsPath("")
}

// envSecretsPath is the path of the secrets of the environment env, or of
// the repository's when env is "".
func (h *Host) envSecretsPath(env string) string {
	if env != "" {
		return h.repoPath(h.c.Repo) + "/environments/" + esc(env) + "/secrets"
	}
	return h.repoPath(h.c.Repo) + "/actions/secrets"
}

// setSecret stores one secret of the build job: the environment's, or the
// repository's in a setup without an environment.
func (h *Host) setSecret(ctx context.Context, name string, value []byte) error {
	return h.setSecretIn(ctx, !h.noEnvironment, name, value)
}

// setSecretIn stores one secret in the environment, or in the
// repository's secrets.
func (h *Host) setSecretIn(ctx context.Context, inEnvironment bool, name string, value []byte) error {
	return h.setSecretAt(ctx, h.secretsPath(inEnvironment), name, value)
}

// setSecretAt stores one secret at path, a path of envSecretsPath.
func (h *Host) setSecretAt(ctx context.Context, path, name string, value []byte) error {
	var pk publicKey
	if _, err := h.api.call(ctx, "GET", path+"/public-key", nil, &pk); err != nil {
		return err
	}
	sealed, err := Seal(pk.Key, value)
	if err != nil {
		return err
	}
	_, err = h.api.call(ctx, "PUT", path+"/"+esc(name), map[string]string{"encrypted_value": sealed, "key_id": pk.KeyID}, nil)
	return err
}

// variablePath is the path of the variables of the environment, or of the
// repository.
func (h *Host) variablePath(inEnvironment bool) string {
	if inEnvironment {
		return h.repoPath(h.c.Repo) + "/environments/" + esc(Environment) + "/variables"
	}
	return h.repoPath(h.c.Repo) + "/actions/variables"
}

// variable reads one variable, or "" with errNotFound.
func (h *Host) variable(ctx context.Context, inEnvironment bool, name string) (string, error) {
	var v struct {
		Value string `json:"value"`
	}
	_, err := h.api.call(ctx, "GET", h.variablePath(inEnvironment)+"/"+esc(name), nil, &v)
	return v.Value, err
}

// setVariable creates or updates one variable.
func (h *Host) setVariable(ctx context.Context, inEnvironment bool, name, value string) error {
	current, err := h.variable(ctx, inEnvironment, name)
	switch {
	case errors.Is(err, errNotFound):
		_, err = h.api.call(ctx, "POST", h.variablePath(inEnvironment), map[string]string{"name": name, "value": value}, nil)
		return err
	case err != nil:
		return err
	case current == value:
		return nil
	}
	_, err = h.api.call(ctx, "PATCH", h.variablePath(inEnvironment)+"/"+esc(name), map[string]string{"name": name, "value": value}, nil)
	return err
}

// Files are the workflows and CODEOWNERS, and the sync workflow when the
// team has an identity provider.
func (h *Host) Files() map[string][]byte {
	s := h.c.Settings
	files := map[string][]byte{
		CheckWorkflow: checkWorkflow(s.Branch, s.BunkhouseVersion, h.c.DevSource),
		BuildWorkflow: buildWorkflow(s.Branch, h.environment(), s.BunkhouseVersion, h.c.DevSource, s.Directory),
		CodeOwners:    codeOwners(s.CodeOwners),
	}
	if s.Directory != "" {
		files[SyncWorkflow] = syncWorkflow(s.Branch, h.syncEnvironment(), s.BunkhouseVersion, h.c.DevSource, s.Directory, h.SyncWriter())
	}
	return files
}

// environment is the build job's environment: none in a setup without
// one.
func (h *Host) environment() string {
	if h.noEnvironment {
		return ""
	}
	return Environment
}

// Remote is the policy repository, with the admin's token.
func (h *Host) Remote() *policyhost.Remote {
	u := h.c.GitURL
	if u == "" {
		u = h.c.Web + "/" + h.c.Owner + "/" + h.c.Repo + ".git"
	}
	return &policyhost.Remote{URL: u, Env: authEnv(h.c.Web+"/", h.c.Token)}
}

// authEnv has git send the token to prefix only, as HTTP basic
// authentication, without putting it on a command line or in a file.
func authEnv(prefix, token string) []string {
	header := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http." + prefix + ".extraHeader",
		"GIT_CONFIG_VALUE_0=" + header,
		"GIT_TERMINAL_PROMPT=0",
	}
}

// Finish protects the branch, which would have refused the first push,
// then lets it deploy to the environment that holds the build job's
// secrets, then lets the mergers in, gives the build job the anchor and
// starts the first build. While the first record waits for co-signers, the
// mergers are let in to push their signatures, and the branch stays open
// and deploys to nothing.
func (h *Host) Finish(ctx context.Context, ui policyhost.UI, anchor string) error {
	if _, err := h.WhoAmI(ctx); err != nil {
		return err
	}
	if err := h.ensureDefaultBranch(ctx); err != nil {
		return err
	}
	if anchor == "" {
		if err := h.inviteMergers(ctx, ui); err != nil {
			return err
		}
	}
	if anchor == "" && h.noRuleset {
		ui.Say("The first record waits for the other admins' signatures. Each runs bunkhouse init --cosign in a clone of %s; then run bunkhouse init --repair: it gives the build job the anchor and starts the first build.", h.full(h.c.Repo))
		return nil
	}
	if anchor == "" {
		// The co-signers push their signatures to the branch, so it is
		// protected once the first record has its quorum.
		ui.Say("The first record waits for the other admins' signatures, so %s stays open for them to push to. Each runs bunkhouse init --cosign in a clone of %s; then run bunkhouse init --repair: it protects %s, gives the build job the anchor and starts the first build.",
			h.c.Settings.Branch, h.full(h.c.Repo), h.c.Settings.Branch)
		return nil
	}
	made, err := h.protectBranch(ctx, ui)
	if err != nil {
		return err
	}
	if made {
		ui.Say("Protected %s of %s with the ruleset %q.", h.c.Settings.Branch, h.full(h.c.Repo), RulesetName)
	} else {
		ui.Say("%s", h.unprotected())
	}
	if err := h.deployFromBranch(ctx, ui); err != nil {
		return err
	}
	if err := h.inviteMergers(ctx, ui); err != nil {
		return err
	}
	if err := h.setVariable(ctx, false, AnchorVariable, anchor); err != nil {
		return err
	}
	ui.Say("Set the repository variable %s to the anchor.", AnchorVariable)
	return h.firstPublish(ctx, ui)
}

// unprotected says that the default branch has no ruleset, and what that
// leaves open.
func (h *Host) unprotected() string {
	return fmt.Sprintf("%s of %s is NOT protected: anyone with write access can push to it, and so read the bundle key and the build job's deploy key. That is fine only when everyone with write access is trusted like an admin. bunkhouse init --check says so each time.", h.c.Settings.Branch, h.full(h.c.Repo))
}

// deployFromBranch lets the default branch, and it alone, deploy to the
// environment, once Finish or Repair protected it or the person went on
// without a ruleset.
func (h *Host) deployFromBranch(ctx context.Context, ui policyhost.UI) error {
	if h.noEnvironment {
		return nil
	}
	if err := h.ensureEnvironment(ctx, true); err != nil {
		return err
	}
	ui.Say("Let only %s deploy to the %s environment, which holds the build job's secrets.", h.c.Settings.Branch, Environment)
	if h.c.Settings.Directory != "" {
		if err := h.ensureEnvironmentNamed(ctx, SyncEnvironment, true); err != nil {
			return err
		}
		ui.Say("Let only %s deploy to the %s environment, which holds the sync job's secrets.", h.c.Settings.Branch, SyncEnvironment)
	}
	return nil
}

// mayDeploy reports whether the default branch may deploy to the
// environment: once the first record has its signatures (anchor), and the
// branch has init's ruleset, or the setup goes without one.
func (h *Host) mayDeploy(ctx context.Context, anchor string) (bool, error) {
	if anchor == "" {
		return false, nil
	}
	if h.noRuleset {
		return true, nil
	}
	if err := h.loadSyncApp(ctx); err != nil {
		return false, err
	}
	have, err := h.findRuleset(ctx)
	if errors.Is(err, ErrPlan) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return have != nil && rulesetProblem(have, h.wantRuleset()) == "", nil
}

// inviteMergers gives each merger write access, the person who runs init
// aside.
func (h *Host) inviteMergers(ctx context.Context, ui policyhost.UI) error {
	for _, m := range h.writers() {
		if err := h.addMerger(ctx, m); err != nil {
			return err
		}
		ui.Say("Invited %s to %s with write access; they can merge once they accept.", m, h.full(h.c.Repo))
	}
	return nil
}

func (h *Host) whoami(ctx context.Context) (string, error) {
	var me user
	if _, err := h.api.call(ctx, "GET", "/user", nil, &me); err != nil {
		return "", err
	}
	h.login = me.Login
	if h.c.Owner == "" {
		h.c.Owner = me.Login
	}
	return me.Login, nil
}

// ensureDefaultBranch makes the policy branch the repository's default.
func (h *Host) ensureDefaultBranch(ctx context.Context) error {
	r, err := h.getRepo(ctx, h.c.Repo)
	if err != nil {
		return err
	}
	if r.DefaultBranch == h.c.Settings.Branch {
		return nil
	}
	_, err = h.api.call(ctx, "PATCH", h.repoPath(h.c.Repo), map[string]string{"default_branch": h.c.Settings.Branch}, nil)
	return err
}

// rule is one rule of a ruleset.
type rule struct {
	Type       string         `json:"type"`
	Parameters map[string]any `json:"parameters,omitempty"`
}

// ruleset is a ruleset, as sent and as read back.
type ruleset struct {
	ID           int64  `json:"id,omitempty"`
	Name         string `json:"name"`
	Target       string `json:"target"`
	Enforcement  string `json:"enforcement"`
	BypassActors []any  `json:"bypass_actors"`
	Conditions   struct {
		RefName struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		} `json:"ref_name"`
	} `json:"conditions"`
	Rules []rule `json:"rules"`
}

// wantRuleset is the ruleset init sets on the default branch.
func (h *Host) wantRuleset() ruleset {
	s := h.c.Settings
	r := ruleset{Name: RulesetName, Target: "branch", Enforcement: "active", BypassActors: []any{}}
	if h.SyncWriter() == SyncWriterApp && h.app.ID != 0 {
		// The sync job commits to the branch with its GitHub App, the one
		// actor that bypasses the ruleset (sync.go).
		r.BypassActors = []any{appBypass(h.app.ID)}
	}
	r.Conditions.RefName.Include = []string{"~DEFAULT_BRANCH"}
	r.Conditions.RefName.Exclude = []string{}
	r.Rules = []rule{
		{Type: "deletion"},
		{Type: "non_fast_forward"},
		{Type: "pull_request", Parameters: map[string]any{
			"required_approving_review_count": s.Approvals,
			"dismiss_stale_reviews_on_push":   true,
			// With nobody else to approve, a code owner's review would
			// block every merge: GitHub does not let a person approve
			// their own pull request.
			"require_code_owner_review":         s.Approvals > 0,
			"require_last_push_approval":        false,
			"required_review_thread_resolution": false,
			"allowed_merge_methods":             []string{"merge", "squash", "rebase"},
		}},
		{Type: "required_status_checks", Parameters: map[string]any{
			"strict_required_status_checks_policy": false,
			"required_status_checks":               []map[string]any{{"context": CheckName, "integration_id": actionsAppID}},
		}},
	}
	return r
}

// findRuleset returns init's ruleset as GitHub holds it, or nil.
func (h *Host) findRuleset(ctx context.Context) (*ruleset, error) {
	return h.findRulesetNamed(ctx, RulesetName)
}

// findRulesetNamed returns the repository's ruleset of that name, or nil.
func (h *Host) findRulesetNamed(ctx context.Context, name string) (*ruleset, error) {
	var list []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if _, err := h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/rulesets?includes_parents=false&per_page=100", nil, &list); err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.Name != name {
			continue
		}
		var full ruleset
		if _, err := h.api.call(ctx, "GET", fmt.Sprintf("%s/rulesets/%d", h.repoPath(h.c.Repo), r.ID), nil, &full); err != nil {
			return nil, err
		}
		return &full, nil
	}
	return nil, nil
}

// protectBranch makes init's ruleset on the default branch, and reports
// whether there is one. When GitHub refuses rulesets for the private
// repository, the person may go on without one.
func (h *Host) protectBranch(ctx context.Context, ui policyhost.UI) (bool, error) {
	if h.noRuleset {
		return false, nil
	}
	err := h.ensureRuleset(ctx)
	if errors.Is(err, ErrPlan) {
		return false, h.goWithout(ui, err, true, false)
	}
	return err == nil, err
}

// ensureRuleset makes init's ruleset, or makes the one there at least as
// strong as init's (strengthen); and with the sync job's app, which
// bypasses it, the ruleset that keeps the branch, which nobody bypasses.
func (h *Host) ensureRuleset(ctx context.Context) error {
	if err := h.loadSyncApp(ctx); err != nil {
		return err
	}
	if err := h.ensureNamedRuleset(ctx, h.wantRuleset()); err != nil {
		return err
	}
	if h.SyncWriter() == SyncWriterApp {
		return h.ensureNamedRuleset(ctx, wantKeepRuleset())
	}
	return nil
}

// ensureNamedRuleset makes the ruleset want, or makes the one of its name
// there at least as strong.
func (h *Host) ensureNamedRuleset(ctx context.Context, want ruleset) error {
	have, err := h.findRulesetNamed(ctx, want.Name)
	if err != nil {
		return err
	}
	if have == nil {
		_, err = h.api.call(ctx, "POST", h.repoPath(h.c.Repo)+"/rulesets", want, nil)
		return err
	}
	if rulesetProblem(have, want) == "" {
		return nil
	}
	_, err = h.api.call(ctx, "PUT", fmt.Sprintf("%s/rulesets/%d", h.repoPath(h.c.Repo), have.ID), strengthen(*have, want), nil)
	return err
}

// number reads a number of a rule's parameters, as JSON gives it, or as
// wantRuleset sets it.
func number(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	}
	return 0
}

// requiresCheck reports whether a required_status_checks rule requires
// init's check from GitHub Actions.
func requiresCheck(r rule) bool {
	checks, _ := r.Parameters["required_status_checks"].([]any)
	for _, c := range checks {
		m, _ := c.(map[string]any)
		if m["context"] == CheckName && number(m["integration_id"]) == actionsAppID {
			return true
		}
	}
	return false
}

// rulesetProblem says how have is weaker than want, or "". What have holds
// beyond want, a rule more or a stronger parameter, is no problem.
func rulesetProblem(have *ruleset, want ruleset) string {
	switch {
	case have.Enforcement != "active":
		return "it is not enforced (" + have.Enforcement + ")"
	case have.Target != "branch" || !slices.Contains(have.Conditions.RefName.Include, "~DEFAULT_BRANCH") || len(have.Conditions.RefName.Exclude) > 0:
		return "it does not apply to the default branch"
	}
	if p := bypassProblem(have.BypassActors, want.BypassActors); p != "" {
		return p
	}
	byType := map[string]rule{}
	for _, r := range have.Rules {
		byType[r.Type] = r
	}
	for _, w := range want.Rules {
		r, ok := byType[w.Type]
		if !ok {
			return "it lacks the rule " + w.Type
		}
		switch w.Type {
		case "pull_request":
			const count = "required_approving_review_count"
			if number(r.Parameters[count]) < number(w.Parameters[count]) {
				return fmt.Sprintf("its pull request rule has %s %v, fewer than %v", count, r.Parameters[count], w.Parameters[count])
			}
			for _, key := range []string{"dismiss_stale_reviews_on_push", "require_code_owner_review"} {
				if w.Parameters[key] == true && r.Parameters[key] != true {
					return fmt.Sprintf("its pull request rule has %s %v, not true", key, r.Parameters[key])
				}
			}
		case "required_status_checks":
			if !requiresCheck(r) {
				return fmt.Sprintf("it does not require the %q check from GitHub Actions", CheckName)
			}
		}
	}
	return ""
}

// strengthen is have with what it lacks of want added, and all it holds
// beyond want kept: further rules, branches and parameters, a higher
// count of approvals.
func strengthen(have, want ruleset) ruleset {
	out := have
	out.ID = 0
	out.Enforcement = "active"
	out.Target = "branch"
	out.BypassActors = want.BypassActors
	out.Conditions.RefName.Include = slices.Clone(have.Conditions.RefName.Include)
	if !slices.Contains(out.Conditions.RefName.Include, "~DEFAULT_BRANCH") {
		out.Conditions.RefName.Include = append(out.Conditions.RefName.Include, "~DEFAULT_BRANCH")
	}
	out.Conditions.RefName.Exclude = []string{}
	out.Rules = nil
	wanted := map[string]rule{}
	for _, w := range want.Rules {
		wanted[w.Type] = w
	}
	seen := map[string]bool{}
	for _, r := range have.Rules {
		w, ok := wanted[r.Type]
		if !ok || seen[r.Type] {
			out.Rules = append(out.Rules, r)
			continue
		}
		seen[r.Type] = true
		params := map[string]any{}
		for k, v := range w.Parameters {
			params[k] = v
		}
		for k, v := range r.Parameters {
			params[k] = v
		}
		switch r.Type {
		case "pull_request":
			const count = "required_approving_review_count"
			params[count] = max(number(r.Parameters[count]), number(w.Parameters[count]))
			for _, key := range []string{"dismiss_stale_reviews_on_push", "require_code_owner_review"} {
				params[key] = r.Parameters[key] == true || w.Parameters[key] == true
			}
		case "required_status_checks":
			if !requiresCheck(r) {
				checks, _ := r.Parameters["required_status_checks"].([]any)
				params["required_status_checks"] = append(slices.Clone(checks), map[string]any{"context": CheckName, "integration_id": actionsAppID})
			}
		}
		if len(params) == 0 {
			params = nil
		}
		out.Rules = append(out.Rules, rule{Type: r.Type, Parameters: params})
	}
	for _, w := range want.Rules {
		if !seen[w.Type] {
			out.Rules = append(out.Rules, w)
		}
	}
	return out
}

// addMerger gives a person write access: an invitation, until accepted.
func (h *Host) addMerger(ctx context.Context, handle string) error {
	_, err := h.api.call(ctx, "PUT", h.repoPath(h.c.Repo)+"/collaborators/"+esc(handle), map[string]string{"permission": "push"}, nil)
	if errors.Is(err, errNotFound) {
		return fmt.Errorf("GitHub has no account %s", handle)
	}
	return err
}

// published says whether bundle.json is on the branch the build job
// publishes to, and whether the publishing repository is empty, as init
// makes it: no branch at all. Each publish replaces the branch with one
// commit, so a branch without bundle.json says nothing of whether a bundle
// was ever published; only an empty repository says none was.
func (h *Host) published(ctx context.Context) (now, empty bool, err error) {
	_, err = h.api.call(ctx, "GET", h.repoPath(h.c.PublishRepo)+"/contents/"+BundleFile+"?ref="+url.QueryEscape(h.publishBranch()), nil, nil)
	switch {
	case err == nil:
		return true, false, nil
	case !errors.Is(err, errNotFound):
		return false, false, err
	}
	var branches []json.RawMessage
	if _, err := h.api.call(ctx, "GET", h.repoPath(h.c.PublishRepo)+"/branches?per_page=1", nil, &branches); err != nil {
		return false, false, err
	}
	return false, len(branches) == 0, nil
}

// firstPublish starts the build in its first-publish mode, once, when
// the publishing repository is empty. C2: "First publish is an explicit
// mode: serial 1, written only if no object exists." A repository that
// holds commits but no bundle.json may have had one, which machines hold:
// the person decides how to go on.
func (h *Host) firstPublish(ctx context.Context, ui policyhost.UI) error {
	now, empty, err := h.published(ctx)
	if err != nil {
		return err
	}
	if now {
		return nil
	}
	if !empty {
		ui.Say("%s holds commits and no %s on %s, so init starts no first publish: if no machine ever had a bundle from it, run the build by hand in its first-publish mode; otherwise in its recover mode (C2, Publishing).", h.full(h.c.PublishRepo), BundleFile, h.publishBranch())
		return nil
	}
	path := h.repoPath(h.c.Repo) + "/actions/workflows/" + esc(strings.TrimPrefix(BuildWorkflow, ".github/workflows/")) + "/dispatches"
	body := map[string]any{"ref": h.c.Settings.Branch, "inputs": map[string]string{"mode": "first-publish"}}
	// GitHub may take a moment to see a workflow that was just pushed.
	for attempt := 0; ; attempt++ {
		_, err = h.api.call(ctx, "POST", path, body, nil)
		if err == nil {
			ui.Say("Started the first build, in its first-publish mode. Follow it under Actions in %s.", h.full(h.c.Repo))
			return nil
		}
		if attempt == 4 {
			return fmt.Errorf("starting the first build: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(h.c.Wait):
		}
	}
}

// Login returns the account a token belongs to.
func Login(ctx context.Context, api, token string, hc *http.Client) (string, error) {
	c := newClient(api, token, hc)
	var me user
	a, err := c.call(ctx, "GET", "/user", nil, &me)
	if a != nil && a.status == http.StatusUnauthorized {
		return "", errors.New("GitHub does not accept the token")
	}
	return me.Login, err
}

// UserKeys returns the public keys GitHub lists for an account, a key line
// each.
func UserKeys(ctx context.Context, api, token string, hc *http.Client, handle string) ([]string, error) {
	if err := CheckHandle(handle); err != nil {
		return nil, err
	}
	c := newClient(api, token, hc)
	var keys []struct {
		Key string `json:"key"`
	}
	if _, err := c.call(ctx, "GET", "/users/"+esc(handle)+"/keys", nil, &keys); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("GitHub has no account %s", handle)
		}
		return nil, err
	}
	var lines []string
	for _, k := range keys {
		lines = append(lines, strings.TrimSpace(k.Key))
	}
	return lines, nil
}

// newClient is a client for api, DefaultAPI when empty.
func newClient(api, token string, hc *http.Client) *client {
	if api == "" {
		api = DefaultAPI
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	return &client{api: strings.TrimSuffix(api, "/"), token: token, http: hc}
}

// WhoAmI returns the token's account.
func (h *Host) WhoAmI(ctx context.Context) (string, error) {
	if h.login != "" {
		return h.login, nil
	}
	return h.whoami(ctx)
}
