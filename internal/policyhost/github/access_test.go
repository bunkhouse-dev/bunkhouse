package github

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policyhost"
)

// warningIDs are the IDs of the drifts that are warnings with a prefix of
// prefixes, and fails the test on one of them that is not a warning.
func warningIDs(t *testing.T, drifts []policyhost.Drift, prefixes ...string) []string {
	t.Helper()
	var ids []string
	for _, d := range drifts {
		for _, p := range prefixes {
			if strings.HasPrefix(d.ID, p) {
				if !d.Warning || d.Repairable || d.Problem == "" || d.Fix == "" {
					t.Errorf("not a plain warning: %+v", d)
				}
				ids = append(ids, d.ID)
			}
		}
	}
	return ids
}

// --check warns of each collaborator with write access who is not one init
// invited: the mergers to the policy repository, nobody to the publishing
// one. Read access, and the owner and the person checking, are no warning.
func TestAccessOfPeople(t *testing.T) {
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:anchor")
	f.Accept("tim", "policy", "priya")
	f.Lock()
	f.Repos["tim/policy"].Collaborators["mallory"] = "maintain"
	f.Repos["tim/policy"].Collaborators["rita"] = "read"
	f.Repos["tim/bundles"].Collaborators["priya"] = "write"
	f.Unlock()

	drifts, err := h.Inspect(context.Background(), policyhost.Want{Anchor: "bha1:anchor"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := warningIDs(t, drifts, DriftWriterPrefix, DriftTeamPrefix, DriftBasePermission, DriftAccessUnread)
	want := []string{DriftWriterPrefix + "policy/mallory", DriftWriterPrefix + "bundles/priya"}
	if !slices.Equal(got, want) {
		t.Errorf("warnings:\n got %v\nwant %v", got, want)
	}
	for _, d := range drifts {
		if d.ID == want[1] && !strings.Contains(d.Problem, "replace or delete the published bundle") {
			t.Errorf("%s: %s", d.ID, d.Problem)
		}
	}
}

// In an organisation, --check warns of teams with write access and of a
// base permission that lets every member write, and says when it cannot
// read the base permission.
func TestAccessInOrganisation(t *testing.T) {
	f := fake(t)
	f.Orgs["acme"] = true
	f.Plans["acme"] = "team"
	c := config(f)
	c.Owner = "acme"
	h := newHost(t, c)
	ctx := context.Background()
	u := &ui{}
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prepare(ctx, u, nil); err != nil {
		t.Fatal(err)
	}
	f.Lock()
	f.Repos["acme/policy"].Teams["ops"] = "push"
	f.Repos["acme/policy"].Teams["everyone"] = "pull"
	f.Repos["acme/bundles"].Teams["admins"] = "admin"
	f.BasePermission["acme"] = "write"
	f.Unlock()

	drifts, err := h.accessDrifts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := warningIDs(t, drifts, DriftWriterPrefix, DriftTeamPrefix, DriftBasePermission, DriftAccessUnread)
	want := []string{DriftBasePermission, DriftTeamPrefix + "policy/ops", DriftTeamPrefix + "bundles/admins"}
	if !slices.Equal(got, want) {
		t.Errorf("warnings:\n got %v\nwant %v", got, want)
	}

	f.Lock()
	f.BasePermission["acme"] = "read"
	f.Unlock()
	if drifts, _ = h.accessDrifts(ctx); slices.Contains(warningIDs(t, drifts, DriftBasePermission), DriftBasePermission) {
		t.Error("a read base permission is warned of")
	}
	f.Lock()
	delete(f.BasePermission, "acme")
	f.Unlock()
	if drifts, _ = h.accessDrifts(ctx); !slices.Contains(warningIDs(t, drifts, DriftAccessUnread), DriftAccessUnread) {
		t.Errorf("a base permission GitHub does not show: %v", driftIDs(drifts))
	}
}
