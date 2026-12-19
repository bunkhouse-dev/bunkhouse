package github

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// MachineKeys lets machines' own keys read the bundle, and takes that away,
// from an admin's clone of the policy repository that no settings name:
// another admin's laptop, where init did not run. The publishing repository
// is the one the build job publishes to, as the policy repository's Actions
// variable PublishVariable names it. It reads and changes nothing else.
type MachineKeys struct{ h *Host }

// NewMachineKeys finds the publishing repository of c.Owner/c.Repo, with
// c.Token and c.API. Every other field of c is ignored.
func NewMachineKeys(ctx context.Context, c Config) (*MachineKeys, error) {
	p, err := NewPullRequests(c)
	if err != nil {
		return nil, err
	}
	h := p.h
	loc, err := h.variable(ctx, true, PublishVariable)
	if errors.Is(err, errNotFound) {
		// A setup without an environment keeps it as a repository variable.
		loc, err = h.variable(ctx, false, PublishVariable)
	}
	if errors.Is(err, errNotFound) {
		return nil, fmt.Errorf("%s has no Actions variable %s, which says where its build job publishes the bundle: bunkhouse init --repair, where init ran, sets it", h, PublishVariable)
	}
	if err != nil {
		return nil, err
	}
	owner, repo, branch, ok := parseLocation(loc)
	switch {
	case !ok:
		return nil, fmt.Errorf("%s's Actions variable %s is %q, which is not a GitHub repository the build job publishes to", h, PublishVariable, loc)
	case !strings.EqualFold(owner, c.Owner) || strings.EqualFold(repo, c.Repo):
		return nil, fmt.Errorf("%s's Actions variable %s is %q, and Bunkhouse publishes to another repository of %s", h, PublishVariable, loc, c.Owner)
	}
	h.c.PublishRepo, h.c.PublishBranch = repo, branch
	return &MachineKeys{h: h}, nil
}

// parseLocation reads a location as Location writes it:
// github-ssh:OWNER/REPO/bundle.json@BRANCH.
func parseLocation(loc string) (owner, repo, branch string, ok bool) {
	rest, found := strings.CutPrefix(loc, "github-ssh:")
	if !found {
		return "", "", "", false
	}
	rest, branch, found = strings.Cut(rest, "@")
	if !found || !branchRule.MatchString(branch) || strings.Contains(branch, "..") {
		return "", "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[2] != BundleFile || !ownerRule.MatchString(parts[0]) || CheckRepoName(parts[1]) != nil {
		return "", "", "", false
	}
	return parts[0], parts[1], branch, true
}

// PublishRepository names the publishing repository, OWNER/REPO.
func (m *MachineKeys) PublishRepository() string { return m.h.PublishRepository() }

// RegisterMachine gives the machine's key read access, as
// Host.RegisterMachine does.
func (m *MachineKeys) RegisterMachine(ctx context.Context, name, fetchKey, previous string) ([]string, error) {
	return m.h.RegisterMachine(ctx, name, fetchKey, previous)
}

// UnregisterMachine takes the key's access away, as
// Host.UnregisterMachine does.
func (m *MachineKeys) UnregisterMachine(ctx context.Context, name, fetchKey string) error {
	return m.h.UnregisterMachine(ctx, name, fetchKey)
}
