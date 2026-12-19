package github

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github/fakegithub"
)

// The findings of the review of 2026-12-17, area setup.

// C3: a tag named like the default branch may not deploy to the publish
// environment. Inspect counts only a branch policy, and Repair puts the
// branch policy back in place of the tag's.
func TestReviewSetupC3(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:anchor")
	f.Accept("tim", "policy", "priya")

	f.Lock()
	env := f.Repos["tim/policy"].Envs[Environment]
	env.Policies = map[int64]fakegithub.Policy{7: {Name: "main", Type: "tag"}}
	f.Unlock()
	drifts, err := h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(driftIDs(drifts), DriftEnvironment) {
		t.Fatalf("a tag policy named main passes: %v", driftIDs(drifts))
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	f.Lock()
	policies := slices.Collect(func(yield func(fakegithub.Policy) bool) {
		for _, p := range env.Policies {
			if !yield(p) {
				return
			}
		}
	})
	f.Unlock()
	if !slices.Equal(policies, []fakegithub.Policy{{Name: "main", Type: "branch"}}) {
		t.Errorf("after repair: %+v", policies)
	}
}

// firstCall is the index of the first call to the fake that starts with
// prefix, or -1.
func firstCall(f *fakegithub.Server, prefix string) int {
	f.Lock()
	defer f.Unlock()
	return slices.IndexFunc(f.Calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

// lastCall is the index of the last call whose method and path start with
// prefix, or -1.
func lastCall(f *fakegithub.Server, prefix string) int {
	f.Lock()
	defer f.Unlock()
	for i := len(f.Calls) - 1; i >= 0; i-- {
		if strings.HasPrefix(f.Calls[i], prefix) {
			return i
		}
	}
	return -1
}

// branchPolicies are the names of the publish environment's policies.
func branchPolicies(f *fakegithub.Server) []string {
	f.Lock()
	defer f.Unlock()
	var names []string
	for _, p := range f.Repos["tim/policy"].Envs[Environment].Policies {
		names = append(names, p.Type+" "+p.Name)
	}
	return names
}

// C1: the build job's secrets are readable from the default branch only
// once nobody but the person who runs init can push to it. The secrets go
// into an environment that no branch deploys to; the branch gets it once
// the ruleset protects it, and the mergers are invited after that. While
// the first record waits for co-signers, who push to the open branch, the
// environment takes no branch. "No branch" is a policy no branch matches:
// GitHub lets every branch deploy when the list is empty.
func TestReviewSetupC1(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	const policies = "POST /repos/tim/policy/environments/publish/deployment-branch-policies"

	// With the anchor at once: protected, then the environment, then the
	// invitations.
	f := fake(t)
	h := newHost(t, config(f))
	u := &ui{}
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := h.Prepare(ctx, u, key); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"main", "feature"} {
		if f.MayDeploy("tim", "policy", Environment, b) {
			t.Errorf("after Prepare, with the secrets in it, %s deploys to the environment: %v", b, branchPolicies(f))
		}
	}
	if _, ok := f.Open("tim", "policy", Environment, BundleKeySecret); !ok {
		t.Error("Prepare stored no bundle key")
	}
	push(f, h)
	if err := h.Finish(ctx, u, "bha1:anchor"); err != nil {
		t.Fatal(err)
	}
	ruleset, policy, invite := firstCall(f, "POST /repos/tim/policy/rulesets"), lastCall(f, policies), firstCall(f, "PUT /repos/tim/policy/collaborators/priya")
	if ruleset < 0 || policy < ruleset || invite < policy {
		t.Errorf("calls: ruleset %d, branch policy %d, invitation %d", ruleset, policy, invite)
	}
	if got := branchPolicies(f); !slices.Equal(got, []string{"branch main"}) {
		t.Errorf("after Finish: %v", got)
	}

	// Waiting for a co-signer: priya may push to main, and main does not
	// deploy to the environment until repair has protected it.
	f = fake(t)
	h = newHost(t, config(f))
	setUp(t, f, h, "")
	if f.MayDeploy("tim", "policy", Environment, "main") || f.MayDeploy("tim", "policy", Environment, "feature") || !f.Repo("tim", "policy").Invited["priya"] {
		t.Errorf("while waiting: policies %v, invited %v", branchPolicies(f), f.Repo("tim", "policy").Invited)
	}
	f.Accept("tim", "policy", "priya")
	drifts, err := h.Inspect(ctx, policyhost.Want{MachinesRead: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range drifts {
		if d.ID == DriftEnvironment && (!d.Warning || d.Repairable) {
			t.Errorf("while waiting: %+v", d)
		}
	}
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	if drifts, err = h.Inspect(ctx, want, now); err != nil {
		t.Fatal(err)
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	// Main's policy, the last one added, comes after the ruleset.
	ruleset, policy = firstCall(f, "POST /repos/tim/policy/rulesets"), lastCall(f, policies)
	if ruleset < 0 || policy < ruleset || !slices.Equal(branchPolicies(f), []string{"branch main"}) {
		t.Errorf("repair: ruleset %d, branch policy %d, policies %v", ruleset, policy, branchPolicies(f))
	}

	// A setup from before, whose branch deploys while it is open for the
	// co-signers: repair takes the branch away from the environment.
	f = fake(t)
	h = newHost(t, config(f))
	setUp(t, f, h, "")
	f.Lock()
	f.Repos["tim/policy"].Envs[Environment].Policies[5] = fakegithub.Policy{Name: "main", Type: "branch"}
	f.Unlock()
	if drifts, err = h.Inspect(ctx, policyhost.Want{MachinesRead: true}, now); err != nil {
		t.Fatal(err)
	}
	if err := h.Repair(ctx, &ui{}, drifts, policyhost.Want{MachinesRead: true}); err != nil {
		t.Fatal(err)
	}
	if f.MayDeploy("tim", "policy", Environment, "main") {
		t.Errorf("an open branch deploys after repair: %v", branchPolicies(f))
	}

	// Without a ruleset, every writer can read the secrets: init says so,
	// naming whom it invites.
	f = fake(t)
	f.Plans["tim"] = "free"
	c := config(f)
	c.Interactive = true
	h = newHost(t, c)
	u = &ui{no: true}
	if err := h.Preflight(ctx, u); err != nil {
		t.Fatal(err)
	}
	h.Prepare(ctx, u, nil)
	for _, said := range []string{"everyone with write access", "can read the bundle key and the build job's deploy key", "trusted like an admin", "priya"} {
		if !strings.Contains(u.text(), said) {
			t.Errorf("what is left open lacks %q:\n%s", said, u.text())
		}
	}
}

// H11: a ruleset stronger than init's is not drift, and a repair of one
// that lacks something adds what it lacks and keeps what is stronger.
func TestReviewSetupH11(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:anchor")
	f.Accept("tim", "policy", "priya")

	// rules returns the ruleset's rules by type, under the lock.
	rules := func() (map[string]map[string]any, map[string]any) {
		f.Lock()
		defer f.Unlock()
		for _, rs := range f.Repos["tim/policy"].Rulesets {
			out := map[string]map[string]any{}
			for _, r := range rs["rules"].([]any) {
				m := r.(map[string]any)
				out[m["type"].(string)] = m
			}
			return out, rs
		}
		return nil, nil
	}
	// The admins make it stronger: three approvals, the last push
	// approved, a linear history.
	f.Lock()
	for _, rs := range f.Repos["tim/policy"].Rulesets {
		var kept []any
		for _, r := range rs["rules"].([]any) {
			m := r.(map[string]any)
			if m["type"] == "pull_request" {
				p := m["parameters"].(map[string]any)
				p["required_approving_review_count"] = float64(3)
				p["require_last_push_approval"] = true
			}
			kept = append(kept, m)
		}
		rs["rules"] = append(kept, map[string]any{"type": "required_linear_history"})
	}
	f.Unlock()
	drifts, err := h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(driftIDs(drifts), DriftRuleset) {
		t.Errorf("a stronger ruleset is drift: %+v", drifts)
	}

	// Someone takes the deletion rule away: repair puts it back, and
	// keeps the rest.
	f.Lock()
	for _, rs := range f.Repos["tim/policy"].Rulesets {
		rs["rules"] = slices.DeleteFunc(rs["rules"].([]any), func(r any) bool { return r.(map[string]any)["type"] == "deletion" })
	}
	f.Unlock()
	if drifts, err = h.Inspect(ctx, want, now); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(driftIDs(drifts), DriftRuleset) {
		t.Fatalf("no deletion rule: %v", driftIDs(drifts))
	}
	if err := h.Repair(ctx, &ui{}, drifts, want); err != nil {
		t.Fatal(err)
	}
	got, _ := rules()
	pr, _ := got["pull_request"]["parameters"].(map[string]any)
	if got["deletion"] == nil || got["required_linear_history"] == nil || pr["required_approving_review_count"] != float64(3) || pr["require_last_push_approval"] != true {
		t.Errorf("after repair: %v", got)
	}
}

// H12: an existing publishing repository whose deploy keys may write is
// refused before anything is made, and its keys stay; an answer from
// GitHub other than "not found" about bundle.json stops Preflight.
func TestReviewSetupH12(t *testing.T) {
	ctx := context.Background()
	f := fake(t)
	bundles := fakegithub.NewRepo("tim", "bundles", true)
	bundles.DeployKeys = []*fakegithub.DeployKey{
		{ID: 7, Title: "laptop", Key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"},
		{ID: 8, Title: "reader", Key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNy7/mbQV0xwToBMyXR4qhK1BHwlappNDmGLf6Kssr2", ReadOnly: true},
	}
	f.AddRepo(bundles)
	err := newHost(t, config(f)).Preflight(ctx, &ui{})
	if err == nil || !strings.Contains(err.Error(), `"laptop"`) {
		t.Errorf("a publishing repository with a key that writes: %v", err)
	}
	if keys := f.DeployKeysOf("tim", "bundles"); len(keys) != 2 || f.CallCount("POST ")+f.CallCount("DELETE ") != 0 {
		t.Errorf("Preflight changed something: %+v", keys)
	}

	f = fake(t)
	f.AddRepo(fakegithub.NewRepo("tim", "bundles", true))
	f.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/contents/"+BundleFile) }
	if err := newHost(t, config(f)).Preflight(ctx, &ui{}); err == nil {
		t.Error("Preflight took a refusal for no bundle")
	}
}

// M13: a publishing branch replaced by one without bundle.json is an
// incident, not a first publish: repair starts no build in its
// first-publish mode, which would publish serial 1 again.
func TestReviewSetupM13(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := policyhost.Want{MachinesRead: true, Anchor: "bha1:anchor"}
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "bha1:anchor")
	f.Accept("tim", "policy", "priya")
	f.Lock()
	f.Repos["tim/bundles"].Files = map[string][]byte{"README.md": []byte("replaced\n")}
	f.Repos["tim/bundles"].Commits = map[string]int{"README.md": 1}
	f.Unlock()

	drifts, err := h.Inspect(ctx, want, now)
	if err != nil {
		t.Fatal(err)
	}
	if ids := driftIDs(drifts); !slices.Equal(ids, []string{DriftBundleMissing}) || drifts[0].Repairable {
		t.Errorf("a replaced publishing branch: %+v", drifts)
	}
	if err := h.Repair(ctx, &ui{}, append(drifts, policyhost.Drift{ID: DriftFirstPublish, Repairable: true}), want); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Repo("tim", "policy").Dispatches); n != 1 {
		t.Errorf("%d first publishes", n)
	}
}

// An environment whose custom branch policies list none lets every branch
// deploy on GitHub, so the check must call it open, and repair must close it.
func TestEmptyBranchPoliciesAreOpen(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	f := fake(t)
	h := newHost(t, config(f))
	setUp(t, f, h, "")
	f.Lock()
	for id := range f.Repos["tim/policy"].Envs[Environment].Policies {
		delete(f.Repos["tim/policy"].Envs[Environment].Policies, id)
	}
	f.Unlock()
	if !f.MayDeploy("tim", "policy", Environment, "feature") {
		t.Fatal("the fake does not let every branch deploy with an empty list")
	}
	drifts, err := h.Inspect(ctx, policyhost.Want{MachinesRead: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range drifts {
		if d.ID == DriftEnvironment {
			found = true
			if !strings.Contains(d.Problem, "any branch can deploy") {
				t.Errorf("drift: %+v", d)
			}
		}
	}
	if !found {
		t.Error("an environment open to every branch is not drift")
	}
}
