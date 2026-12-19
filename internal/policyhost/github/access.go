package github

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/policyhost"
)

// The drifts of access that init did not give. They are warnings: init
// cannot tell a person who should write to a repository from one who
// should not, and --repair changes no one's access.
const (
	// DriftWriterPrefix is followed by REPO/LOGIN: a person who can write
	// to the repository and is not one init invited.
	DriftWriterPrefix = "writer:"
	// DriftTeamPrefix is followed by REPO/SLUG: a team that can write.
	DriftTeamPrefix = "team:"
	// DriftBasePermission: the organisation's base permission lets every
	// member write to its repositories.
	DriftBasePermission = "base-permission"
	// DriftAccessUnread: who can write could not be read.
	DriftAccessUnread = "access-unread"
)

// collaborator is a collaborator as the API lists it.
type collaborator struct {
	Login       string `json:"login"`
	Permissions struct {
		Push bool `json:"push"`
	} `json:"permissions"`
}

// team is a team with access as the API lists it.
type team struct {
	Slug       string `json:"slug"`
	Permission string `json:"permission"`
}

// writes reports whether a team's permission lets it write.
func writes(permission string) bool {
	return slices.Contains([]string{"push", "maintain", "admin"}, permission)
}

// list reads every page of a list at path, which has no query yet.
func list[T any](ctx context.Context, h *Host, path string) ([]T, error) {
	var all []T
	for page := 1; ; page++ {
		var got []T
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		if _, err := h.api.call(ctx, "GET", fmt.Sprintf("%s%sper_page=100&page=%d", path, sep, page), nil, &got); err != nil {
			return nil, err
		}
		all = append(all, got...)
		if len(got) < 100 {
			return all, nil
		}
	}
}

// accessDrifts warns of everyone who can write to the policy repository or
// the publishing one and is not someone init gave that access: the
// collaborators and teams with write access, and an organisation's base
// permission when it is write or admin. Init invites the mergers to the
// policy repository and nobody to the publishing one; the account that owns
// both, and the one that runs the check, have it already.
func (h *Host) accessDrifts(ctx context.Context) ([]policyhost.Drift, error) {
	var d []policyhost.Drift
	unread := func(what string, err error) {
		d = append(d, policyhost.Drift{ID: DriftAccessUnread,
			Problem: fmt.Sprintf("%s could not be read (%v), so who else can write is not checked", what, err),
			Fix:     "run --check with a token that administers the repositories and reads the organisation", Warning: true})
	}
	org := false
	var o struct {
		BasePermission *string `json:"default_repository_permission"`
	}
	switch _, err := h.api.call(ctx, "GET", "/orgs/"+esc(h.c.Owner), nil, &o); {
	case errors.Is(err, errNotFound):
		// An account's own repositories: no teams, no base permission.
	case err != nil:
		unread("whether "+h.c.Owner+" is an organisation", err)
		return d, nil
	default:
		org = true
		switch {
		case o.BasePermission == nil:
			unread(fmt.Sprintf("the base permission of the organisation %s", h.c.Owner), errors.New("GitHub shows it only to whom may change it"))
		case *o.BasePermission == "write" || *o.BasePermission == "admin":
			d = append(d, policyhost.Drift{ID: DriftBasePermission,
				Problem: fmt.Sprintf("the base permission of the organisation %s is %s: every member can write to %s and %s, and init invited none of them", h.c.Owner, *o.BasePermission, h.full(h.c.Repo), h.full(h.c.PublishRepo)),
				Fix:     fmt.Sprintf("set the base permission of %s to read or none on GitHub, and give write access to the people who need it", h.c.Owner), Warning: true})
		}
	}

	for _, r := range []struct {
		name, risk string
		invited    []string
	}{
		{h.c.Repo, "can push branches and run workflows on them, and the build job's secrets are readable from any branch when the setup has no environment", h.c.Settings.Mergers},
		{h.c.PublishRepo, "can replace or delete the published bundle, which machines then cannot fetch", nil},
	} {
		invited := append([]string{h.c.Owner, h.login}, r.invited...)
		people, err := list[collaborator](ctx, h, h.repoPath(r.name)+"/collaborators?affiliation=direct")
		if err != nil {
			unread("the collaborators of "+h.full(r.name), err)
			continue
		}
		for _, p := range people {
			if !p.Permissions.Push || slices.ContainsFunc(invited, func(i string) bool { return strings.EqualFold(i, p.Login) }) {
				continue
			}
			d = append(d, policyhost.Drift{ID: DriftWriterPrefix + r.name + "/" + p.Login,
				Problem: fmt.Sprintf("%s can write to %s, and init did not invite them: whoever can write %s", p.Login, h.full(r.name), r.risk),
				Fix:     "if they should not, take their access away on GitHub; --repair changes no one's access", Warning: true})
		}
		if !org {
			continue
		}
		teams, err := list[team](ctx, h, h.repoPath(r.name)+"/teams")
		if err != nil {
			unread("the teams of "+h.full(r.name), err)
			continue
		}
		for _, t := range teams {
			if !writes(t.Permission) {
				continue
			}
			d = append(d, policyhost.Drift{ID: DriftTeamPrefix + r.name + "/" + t.Slug,
				Problem: fmt.Sprintf("the team %s can write to %s (%s), and init gave no team access: whoever can write %s", t.Slug, h.full(r.name), t.Permission, r.risk),
				Fix:     "if its members should not, take the team's access away on GitHub; --repair changes no one's access", Warning: true})
		}
	}
	return d, nil
}
