package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"bunkhouse.io/internal/policyhost"
)

// Reviewed is true where the ruleset lets a change reach the default branch
// only through a pull request. A setup without a ruleset has none, so the
// commands commit to the branch there.
func (h *Host) Reviewed() bool { return !h.noRuleset }

// pull is a pull request as the API writes it.
type pull struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
	Head    struct {
		Ref  string `json:"ref"`
		SHA  string `json:"sha"`
		Repo *struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

// fromPolicyRepo reports whether p's branch is in the policy repository
// itself. A fork's is not, nor is one whose repository is gone.
func (h *Host) fromPolicyRepo(p pull) bool {
	return p.Head.Repo != nil && strings.EqualFold(p.Head.Repo.FullName, h.c.Owner+"/"+h.c.Repo)
}

// Proposals are the pull requests open into the default branch from the
// policy repository itself; one from a fork has no branch there.
func (h *Host) Proposals(ctx context.Context) ([]policyhost.Proposal, error) {
	if _, err := h.WhoAmI(ctx); err != nil {
		return nil, err
	}
	var branches []policyhost.Proposal
	for page := 1; ; page++ {
		var open []pull
		q := url.Values{"base": {h.c.Settings.Branch}, "state": {"open"}, "per_page": {"100"}, "page": {fmt.Sprint(page)}}
		if _, err := h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/pulls?"+q.Encode(), nil, &open); err != nil {
			return nil, err
		}
		for _, p := range open {
			if h.fromPolicyRepo(p) {
				branches = append(branches, policyhost.Proposal{Branch: p.Head.Ref, Title: p.Title, Link: p.HTMLURL, Number: p.Number})
			}
		}
		if len(open) < 100 {
			return branches, nil
		}
	}
}

// PullRequest reads pull request number of the policy repository.
func (h *Host) PullRequest(ctx context.Context, number int) (*policyhost.PullRequest, error) {
	if number <= 0 {
		return nil, fmt.Errorf("github: %d is not a pull request's number", number)
	}
	if _, err := h.WhoAmI(ctx); err != nil {
		return nil, err
	}
	var p pull
	if _, err := h.api.call(ctx, "GET", fmt.Sprintf("%s/pulls/%d", h.repoPath(h.c.Repo), number), nil, &p); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("%s has no pull request %d", h.c.Owner+"/"+h.c.Repo, number)
		}
		return nil, err
	}
	pr := &policyhost.PullRequest{
		Number: p.Number, Title: p.Title, Link: p.HTMLURL,
		Branch: p.Head.Ref, Head: p.Head.SHA, Base: p.Base.Ref,
		Open: p.State == "open", Merged: p.Merged,
		Fork: !h.fromPolicyRepo(p),
	}
	if p.Head.Repo != nil {
		pr.HeadRepo = p.Head.Repo.FullName
	}
	return pr, nil
}

// Decline comments on pull request number and closes it without merging.
// The comment comes first, so that a pull request that is closed has it.
func (h *Host) Decline(ctx context.Context, number int, comment string) error {
	if number <= 0 {
		return fmt.Errorf("github: %d is not a pull request's number", number)
	}
	if _, err := h.WhoAmI(ctx); err != nil {
		return err
	}
	if _, err := h.api.call(ctx, "POST", fmt.Sprintf("%s/issues/%d/comments", h.repoPath(h.c.Repo), number), map[string]string{"body": comment}, nil); err != nil {
		return fmt.Errorf("commenting on pull request %d: %w", number, err)
	}
	if _, err := h.api.call(ctx, "PATCH", fmt.Sprintf("%s/pulls/%d", h.repoPath(h.c.Repo), number), map[string]string{"state": "closed"}, nil); err != nil {
		return fmt.Errorf("closing pull request %d: %w", number, err)
	}
	return nil
}

// Propose opens a pull request from branch into the default branch, or
// finds the one that is open, and returns its address.
func (h *Host) Propose(ctx context.Context, branch, title, body string) (string, error) {
	if _, err := h.WhoAmI(ctx); err != nil {
		return "", err
	}
	if !branchRule.MatchString(branch) {
		return "", fmt.Errorf("github: %q is not a branch name", branch)
	}
	var p pull
	a, err := h.api.call(ctx, "POST", h.repoPath(h.c.Repo)+"/pulls",
		map[string]string{"title": title, "body": body, "head": branch, "base": h.c.Settings.Branch}, &p)
	if err == nil {
		return p.HTMLURL, nil
	}
	if a == nil || a.status != http.StatusUnprocessableEntity {
		return "", err
	}
	// GitHub refuses a second pull request for the same branch: find the
	// one that is open.
	var open []pull
	q := url.Values{"head": {h.c.Owner + ":" + branch}, "base": {h.c.Settings.Branch}, "state": {"open"}}
	if _, lerr := h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/pulls?"+q.Encode(), nil, &open); lerr != nil {
		return "", lerr
	}
	if len(open) == 0 {
		return "", err
	}
	return open[0].HTMLURL, nil
}

// PullRequests reads the pull requests of one repository that no settings
// name: an admin's own clone of the policy repository, as bunkhouse sign
// --pr finds it on a machine where init did not run. It reads and changes
// nothing else.
type PullRequests struct{ h *Host }

// NewPullRequests returns the reader of c.Owner/c.Repo, with c.Token and
// c.API. Every other field of c is ignored.
func NewPullRequests(c Config) (*PullRequests, error) {
	if c.Token == "" {
		return nil, errors.New("github: no token")
	}
	if !ownerRule.MatchString(c.Owner) {
		return nil, fmt.Errorf("github: %q is not an account or organisation name", c.Owner)
	}
	if err := CheckRepoName(c.Repo); err != nil {
		return nil, fmt.Errorf("github: %v", err)
	}
	api := strings.TrimSuffix(c.API, "/")
	if api == "" {
		api = DefaultAPI
	}
	if u, err := url.Parse(api); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("github: %q is not an API URL", c.API)
	}
	hc := c.Client
	if hc == nil {
		hc = http.DefaultClient
	}
	r := Config{API: api, Token: c.Token, Owner: c.Owner, Repo: c.Repo, Client: hc}
	return &PullRequests{h: &Host{c: r, api: &client{api: api, token: c.Token, http: hc}}}, nil
}

// String names the repository.
func (p *PullRequests) String() string { return p.h.String() }

// PullRequest reads pull request number, as Host.PullRequest does.
func (p *PullRequests) PullRequest(ctx context.Context, number int) (*policyhost.PullRequest, error) {
	return p.h.PullRequest(ctx, number)
}

// Propose opens a pull request from branch into base, or finds the one
// that is open, as Host.Propose does into the default branch.
func (p *PullRequests) Propose(ctx context.Context, branch, base, title, body string) (string, error) {
	p.h.c.Settings.Branch = base
	return p.h.Propose(ctx, branch, title, body)
}

// Decline closes pull request number with comment, as Host.Decline does.
func (p *PullRequests) Decline(ctx context.Context, number int, comment string) error {
	return p.h.Decline(ctx, number, comment)
}

// RepoOfRemote returns the owner and name of the repository on github.com
// that a Git remote's URL names, in its SSH or HTTPS form:
// git@github.com:OWNER/REPO.git, ssh://git@github.com/OWNER/REPO.git or
// https://github.com/OWNER/REPO.git, ".git" optional. Any other URL,
// GitHub Enterprise Server's among them, gives ok false.
func RepoOfRemote(remote string) (owner, repo string, ok bool) {
	var path string
	if rest, found := strings.CutPrefix(remote, "git@github.com:"); found {
		path = rest
	} else {
		u, err := url.Parse(remote)
		if err != nil || !strings.EqualFold(u.Host, "github.com") || u.RawQuery != "" || u.Fragment != "" {
			return "", "", false
		}
		switch {
		case u.Scheme == "https" && (u.User == nil || u.User.Username() != ""):
		case u.Scheme == "ssh" && u.User != nil && u.User.Username() == "git":
		default:
			return "", "", false
		}
		path = strings.TrimPrefix(u.Path, "/")
	}
	path = strings.TrimSuffix(strings.TrimSuffix(path, "/"), ".git")
	owner, repo, found := strings.Cut(path, "/")
	if !found || !ownerRule.MatchString(owner) || CheckRepoName(repo) != nil || strings.HasSuffix(repo, ".git") {
		return "", "", false
	}
	return owner, repo, true
}
