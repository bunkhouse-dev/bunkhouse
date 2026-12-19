package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policyhost"
)

// The IDs of the drifts Inspect reports.
const (
	DriftRepoMissing      = "repo-missing"
	DriftRepoPublic       = "repo-public"
	DriftPublishMissing   = "publish-repo-missing"
	DriftPublishPublic    = "publish-repo-public"
	DriftBranchMissing    = "branch-missing"
	DriftDefaultBranch    = "default-branch"
	DriftActionsToken     = "actions-token"
	DriftEnvironment      = "environment"
	DriftBundleKeySecret  = "bundle-key-secret"
	DriftPublishKeySecret = "publish-key-secret"
	DriftPublishVariable  = "publish-variable"
	DriftAnchorMissing    = "anchor-variable"
	DriftAnchorDiffers    = "anchor-differs"
	DriftRuleset          = "ruleset"
	DriftMergerPrefix     = "merger:"
	DriftFilePrefix       = "file:"
	DriftFirstPublish     = "first-publish"
	DriftBundleMissing    = "bundle-missing"
	DriftNoRuleset        = "no-ruleset"
	DriftNoEnvironment    = "no-environment"
	DriftRepoSecretPrefix = "repository-secret:"

	// The deploy keys of the publishing repository (deploykeys.go): the
	// build job's is missing; a key with write access that is not the
	// build job's, by its ID; a key that is no machine's fetch_key, by its
	// ID; a machine whose fetch_key is missing, by its name; the machines
	// of the accepted policy, which were not read.
	DriftWriteKey            = "write-key"
	DriftExtraWriteKeyPrefix = "extra-write-key:"
	DriftExtraKeyPrefix      = "extra-key:"
	DriftMachineKeyPrefix    = "machine-key:"
	DriftMachinesUnread      = "machines-unread"

	// The build job's deploy key on the Bunkhouse source, for a
	// development build (devsource.go): missing, or more than it needs.
	DriftDevSourceKey      = "dev-source-key"
	DriftExtraDevSourceKey = "extra-dev-source-key"
)

// Inspect reads every setting init made, and the publishing repository's
// deploy keys, and reports how each differs.
func (h *Host) Inspect(ctx context.Context, want policyhost.Want, _ time.Time) ([]policyhost.Drift, error) {
	anchor := want.Anchor
	if _, err := h.WhoAmI(ctx); err != nil {
		return nil, err
	}
	var d []policyhost.Drift
	add := func(id, problem, fix string, repairable bool) {
		d = append(d, policyhost.Drift{ID: id, Problem: problem, Fix: fix, Repairable: repairable})
	}
	warn := func(id, problem, fix string, repairable bool) {
		d = append(d, policyhost.Drift{ID: id, Problem: problem, Fix: fix, Repairable: repairable, Warning: true})
	}

	pol, err := h.getRepo(ctx, h.c.Repo)
	if errors.Is(err, errNotFound) {
		add(DriftRepoMissing, h.full(h.c.Repo)+" is gone, or the token cannot see it", "restore it from a working copy with init on a new organisation; repair cannot", false)
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	if !pol.Private {
		add(DriftRepoPublic, h.full(h.c.Repo)+" is public: everyone can read who may log in where, and every key", "make it private", true)
	}
	pub, err := h.getRepo(ctx, h.c.PublishRepo)
	switch {
	case errors.Is(err, errNotFound):
		add(DriftPublishMissing, h.full(h.c.PublishRepo)+" is gone, or the token cannot see it", "make it again, private, and recover the bundle", false)
	case err != nil:
		return nil, err
	case !pub.Private:
		add(DriftPublishPublic, h.full(h.c.PublishRepo)+" is public: everyone can read your usernames, SSH public keys and machines", "make it private", true)
	}

	branch := h.c.Settings.Branch
	if _, err := h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/branches/"+esc(branch), nil, nil); errors.Is(err, errNotFound) {
		add(DriftBranchMissing, fmt.Sprintf("%s has no branch %s: the first commit was not pushed", h.full(h.c.Repo), branch), "push it from the working copy", true)
	} else if err != nil {
		return nil, err
	} else if pol.DefaultBranch != branch {
		add(DriftDefaultBranch, fmt.Sprintf("the default branch is %s, not %s", pol.DefaultBranch, branch), "make "+branch+" the default branch", true)
	}

	var perms actionsPermissions
	if _, err := h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/actions/permissions/workflow", nil, &perms); err != nil {
		return nil, err
	}
	if perms.DefaultWorkflowPermissions != "read" || perms.CanApprovePullRequestReviews {
		add(DriftActionsToken, "Actions' default token can write, or approve pull requests", "make it read-only", true)
	}

	// Without an environment there is nothing to read that says whether
	// GitHub allows one now: Repair asks GitHub each time.
	if h.noEnvironment {
		warn(DriftNoEnvironment, "NO ENVIRONMENT: GitHub refused the "+Environment+" environment for this private repository. "+strings.Join(Risks(branch, false, true)[:1], " "),
			fmt.Sprintf("--repair asks GitHub for the %s environment again; once GitHub allows it, the build workflow and the secrets move there", Environment), true)
	} else if problem, waits, err := h.environmentProblem(ctx, Environment, "the build job's", anchor); err != nil {
		return nil, err
	} else if waits {
		warn(DriftEnvironment, problem, fmt.Sprintf("bunkhouse init --repair lets %s deploy to it once the first record has its signatures and %s is protected", branch, branch), false)
	} else if problem != "" {
		fix := fmt.Sprintf("let only %s deploy to %s, once %s is protected", branch, Environment, branch)
		if anchor == "" {
			fix = fmt.Sprintf("let no branch deploy to %s until the first record has its signatures", Environment)
		}
		add(DriftEnvironment, problem, fix, true)
	}
	// The build job's secrets: the environment's, or the repository's in a
	// setup without an environment. With an environment, a repository
	// secret of the same name is readable by a workflow on any branch.
	repoSecrets, err := h.secretNames(ctx, false)
	if err != nil {
		return nil, err
	}
	secrets := repoSecrets
	if !h.noEnvironment {
		if secrets, err = h.secretNames(ctx, true); err != nil {
			return nil, err
		}
		for _, name := range []string{BundleKeySecret, PublishKeySecret} {
			switch {
			case !slices.Contains(repoSecrets, name):
			case slices.Contains(secrets, name):
				add(DriftRepoSecretPrefix+name, fmt.Sprintf("a copy of %s is a repository secret, which a workflow on any branch can read", name), "delete the repository secret", true)
			case name == PublishKeySecret:
				secrets = append(secrets, name)
				add(DriftRepoSecretPrefix+name, "the build job's deploy key is a repository secret, which a workflow on any branch can read",
					fmt.Sprintf("make the build job a new deploy key, stored in the %s environment, and delete the repository secret and the old key", Environment), true)
			default:
				secrets = append(secrets, name)
				add(DriftRepoSecretPrefix+name, "the bundle key is a repository secret, which a workflow on any branch can read, and could have been read while the setup had no environment",
					fmt.Sprintf("replace the bundle key: bunkhouse bundle-key replace --retire with its name, signed by the admins, and the new key stored in the %s environment; then delete the repository secret. The build uses the old one until then", Environment), false)
			}
		}
	}
	if !slices.Contains(secrets, BundleKeySecret) {
		add(DriftBundleKeySecret, "the build job has no bundle key", "make a new bundle key with bunkhouse bundle-key replace and sign it; repair cannot, since the key was never kept anywhere else", false)
	}
	if !slices.Contains(secrets, PublishKeySecret) {
		add(DriftPublishKeySecret, "the build job has no deploy key to push the bundle with", "make it a new one, on the publishing repository and as its secret", true)
	}
	var envSecrets []string
	if !h.noEnvironment {
		envSecrets = secrets
	}
	ds, err := h.devSourceDrifts(ctx, envSecrets, repoSecrets)
	if err != nil {
		return nil, err
	}
	d = append(d, ds...)
	if v, err := h.variable(ctx, !h.noEnvironment, PublishVariable); err != nil && !errors.Is(err, errNotFound) {
		return nil, err
	} else if v != h.Location() {
		add(DriftPublishVariable, fmt.Sprintf("%s is %q, not %q", PublishVariable, v, h.Location()), "set it", true)
	}
	if v, err := h.variable(ctx, false, AnchorVariable); err != nil && !errors.Is(err, errNotFound) {
		return nil, err
	} else if v == "" {
		add(DriftAnchorMissing, "the build job has no anchor, so it builds nothing", "set it to your anchor", anchor != "")
	} else if anchor != "" && v != anchor {
		// Admins move the builder's anchor forward on purpose, so a
		// difference is reported and left alone.
		warn(DriftAnchorDiffers, fmt.Sprintf("the build job's anchor is not yours:\n      build job: %s\n      yours:     %s", v, anchor), "move the older of the two forward, after checking the newer with another admin", false)
	}

	// GitHub refuses to list the rulesets of a private repository when
	// the owner's plan has none, so the list says whether it allows one.
	// The ruleset names the sync job's app.
	if err := h.loadSyncApp(ctx); err != nil {
		return nil, err
	}
	have, err := h.findRuleset(ctx)
	refused := errors.Is(err, ErrPlan)
	if err != nil && !refused {
		return nil, err
	}
	switch {
	case h.noRuleset && refused:
		warn(DriftNoRuleset, fmt.Sprintf("NO RULESET: GitHub refuses rulesets for the private repository %s on the plan of %s. %s", h.full(h.c.Repo), h.c.Owner, strings.Join(Risks(branch, true, h.noEnvironment), " ")),
			fmt.Sprintf("upgrade the plan of %s to GitHub Pro, Team or Enterprise; then bunkhouse init --repair makes the ruleset", h.c.Owner), false)
	case h.noRuleset:
		add(DriftNoRuleset, fmt.Sprintf("NO RULESET: GitHub now offers rulesets for %s, and %s has none", h.full(h.c.Repo), branch),
			"make it; while the first record waits for co-signers, once it has their signatures", true)
	case refused:
		add(DriftRuleset, fmt.Sprintf("%s is not protected: GitHub refuses rulesets for the private repository %s on the plan of %s", branch, h.full(h.c.Repo), h.c.Owner),
			"go on without a ruleset: --repair says what that leaves open and asks, or takes --allow-unprotected. Or upgrade the plan, then --repair makes it", true)
	case have == nil && anchor == "":
		warn(DriftRuleset, fmt.Sprintf("%s is not protected yet: it stays open for the co-signers to push their signatures", branch),
			"run bunkhouse init --repair once the first record has its signatures", false)
	case have == nil:
		add(DriftRuleset, fmt.Sprintf("%s is not protected: there is no ruleset %q", branch, RulesetName), "make it", true)
	default:
		if p := rulesetProblem(have, h.wantRuleset()); p != "" {
			add(DriftRuleset, fmt.Sprintf("the ruleset %q is weaker than init made it: %s", RulesetName, p), "put it back", true)
		}
	}

	for _, m := range h.c.Settings.Mergers {
		if strings.EqualFold(m, h.login) {
			continue
		}
		var p struct {
			Permission string `json:"permission"`
		}
		_, err := h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/collaborators/"+esc(m)+"/permission", nil, &p)
		if err != nil && !errors.Is(err, errNotFound) {
			return nil, err
		}
		if !slices.Contains([]string{"write", "maintain", "admin"}, p.Permission) {
			add(DriftMergerPrefix+m, m+" cannot merge yet: the invitation is not accepted, or was withdrawn", "invite them again", true)
		}
	}

	access, err := h.accessDrifts(ctx)
	if err != nil {
		return nil, err
	}
	d = append(d, access...)

	for _, path := range slices.Sorted(func(yield func(string) bool) {
		for p := range h.Files() {
			if !yield(p) {
				return
			}
		}
	}) {
		got, err := h.file(ctx, h.c.Repo, path, branch)
		switch {
		case errors.Is(err, errNotFound):
			add(DriftFilePrefix+path, fmt.Sprintf("%s (%s) is missing from %s", FileName(path), path, branch), h.fileFix(), true)
		case err != nil:
			return nil, err
		case !bytes.Equal(got, h.Files()[path]):
			add(DriftFilePrefix+path, fmt.Sprintf("%s (%s) on %s is out of date: this bunkhouse writes it otherwise for this setup", FileName(path), path, branch), h.fileFix(), true)
		}
	}

	sd, err := h.syncDrifts(ctx, anchor, have != nil)
	if err != nil {
		return nil, err
	}
	d = append(d, sd...)

	if pub != nil {
		kd, err := h.keyDrifts(ctx, want)
		if err != nil {
			return nil, err
		}
		d = append(d, kd...)
		now, empty, err := h.published(ctx)
		if err != nil {
			return nil, err
		}
		switch {
		case now:
		case empty:
			// Pending rather than wrong: the first build may be running.
			warn(DriftFirstPublish, "nothing is published yet", "start the first build in its first-publish mode, once there is an anchor; if it was started, see its run under Actions", anchor != "")
		default:
			add(DriftBundleMissing, fmt.Sprintf("%s has no %s on %s, and holds commits: a bundle was published and is gone, or the branch was replaced", h.full(h.c.PublishRepo), BundleFile, h.publishBranch()),
				"an incident: run the build by hand in its recover mode, with the highest serial bunkhouse status shows on any host (C2, Publishing); only if no machine ever had a bundle, in its first-publish mode", false)
		}
	}

	return d, nil
}

// environmentProblem says how the environment name, which holds whose
// secrets ("the build job's"), differs, or "". The
// default branch alone deploys to it once there is an anchor; before, while
// the branch is open for the co-signers, no branch does, and waits reports
// that this is so.
func (h *Host) environmentProblem(ctx context.Context, name, whose, anchor string) (problem string, waits bool, err error) {
	var env environment
	_, err = h.api.call(ctx, "GET", h.repoPath(h.c.Repo)+"/environments/"+esc(name), nil, &env)
	if errors.Is(err, errNotFound) {
		return "there is no " + name + " environment", false, nil
	}
	if err != nil {
		return "", false, err
	}
	p := env.DeploymentBranchPolicy
	if p == nil || !p.CustomBranchPolicies || p.ProtectedBranches {
		return "any branch can deploy to the " + name + " environment and read its secrets", false, nil
	}
	policies, err := h.branchPolicies(ctx, name)
	if err != nil {
		return "", false, err
	}
	if len(policies) == 0 {
		// GitHub lets every branch deploy when custom branch policies
		// list none.
		return "any branch can deploy to the " + name + " environment and read its secrets: it lists no branch policy", false, nil
	}
	noBranch := len(policies) == 1 && policies[0].isBranch(NoBranch)
	if anchor == "" {
		if noBranch {
			return fmt.Sprintf("no branch deploys to the %s environment yet: %s is open for the co-signers to push their signatures, so %s job does not get the secrets", name, h.c.Settings.Branch, strings.TrimSuffix(whose, "'s")), true, nil
		}
		return fmt.Sprintf("%s is open for the co-signers to push their signatures, and the %s environment lets a branch deploy to it: whoever can push there can read %s secrets", h.c.Settings.Branch, name, whose), false, nil
	}
	if noBranch {
		return fmt.Sprintf("no branch deploys to the %s environment, so %s job cannot read its secrets", name, strings.TrimSuffix(whose, "'s")), false, nil
	}
	var names []string
	for _, b := range policies {
		kind := b.Type
		if kind == "" {
			kind = "branch"
		}
		names = append(names, kind+" "+b.Name)
	}
	if len(policies) != 1 || !policies[0].isBranch(h.c.Settings.Branch) {
		return fmt.Sprintf("the %s environment takes %s, not the branch %s alone", name, strings.Join(names, ", "), h.c.Settings.Branch), false, nil
	}
	return "", false, nil
}

// secretNames lists the environment's secrets, or the repository's, by
// name.
func (h *Host) secretNames(ctx context.Context, inEnvironment bool) ([]string, error) {
	return h.secretNamesAt(ctx, h.secretsPath(inEnvironment))
}

// secretNamesAt lists the secrets at path, a path of envSecretsPath, by
// name.
func (h *Host) secretNamesAt(ctx context.Context, path string) ([]string, error) {
	var list struct {
		Secrets []struct {
			Name string `json:"name"`
		} `json:"secrets"`
	}
	_, err := h.api.call(ctx, "GET", path+"?per_page=100", nil, &list)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	var names []string
	for _, s := range list.Secrets {
		names = append(names, s.Name)
	}
	return names, err
}

// file reads one file of a repository at ref.
func (h *Host) file(ctx context.Context, repo, path, ref string) ([]byte, error) {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = esc(s)
	}
	var c struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if _, err := h.api.call(ctx, "GET", h.repoPath(repo)+"/contents/"+strings.Join(segs, "/")+"?ref="+esc(ref), nil, &c); err != nil {
		return nil, err
	}
	if c.Encoding != "base64" {
		return nil, fmt.Errorf("github: %s: content in %q", path, c.Encoding)
	}
	return base64.StdEncoding.DecodeString(strings.ReplaceAll(c.Content, "\n", ""))
}

// FileName names a file of Files for messages: "the build workflow".
func FileName(path string) string {
	switch path {
	case BuildWorkflow:
		return "the build workflow"
	case CheckWorkflow:
		return "the check workflow"
	case CodeOwners:
		return "CODEOWNERS"
	case SyncWorkflow:
		return "the sync workflow"
	}
	return path
}

// fileFix says how --repair brings a file of Files up to date: the way the
// day-to-day commands change files, by a pull request where the ruleset
// reviews changes, else by a commit to the default branch.
func (h *Host) fileFix() string {
	if h.Reviewed() {
		return "put this bunkhouse's version on a branch of its own and open a pull request"
	}
	return fmt.Sprintf("commit this bunkhouse's version to %s, which has no ruleset to review it", h.c.Settings.Branch)
}

// Repair fixes the repairable drifts. A branch that was never pushed is the
// caller's to push, and the files of Files the caller's to commit, from the
// working copy.
func (h *Host) Repair(ctx context.Context, ui policyhost.UI, drifts []policyhost.Drift, want policyhost.Want) error {
	anchor := want.Anchor
	ids := map[string]bool{}
	for _, d := range drifts {
		if d.Repairable {
			ids[d.ID] = true
		}
	}
	if _, err := h.WhoAmI(ctx); err != nil {
		return err
	}
	for _, r := range []struct{ id, name string }{{DriftRepoPublic, h.c.Repo}, {DriftPublishPublic, h.c.PublishRepo}} {
		if ids[r.id] {
			if _, err := h.api.call(ctx, "PATCH", h.repoPath(r.name), map[string]bool{"private": true}, nil); err != nil {
				return err
			}
			ui.Say("Made %s private.", h.full(r.name))
		}
	}
	// The sync job's app comes before the ruleset that names it. The
	// branch is protected, or the person goes on without, before it
	// deploys to the environment that holds the build job's secrets, as in
	// Finish.
	if err := h.repairSyncApp(ctx, ui, ids); err != nil {
		return err
	}
	if ids[DriftNoRuleset] {
		if err := h.addRuleset(ctx, ui, anchor); err != nil {
			return err
		}
	}
	if ids[DriftRuleset] {
		made, err := h.protectBranch(ctx, ui)
		if err != nil {
			return err
		}
		if made {
			ui.Say("Put back the ruleset %q.", RulesetName)
		} else {
			ui.Say("%s", h.unprotected())
		}
	}
	if ids[DriftNoEnvironment] || ids[DriftEnvironment] {
		deploy, err := h.mayDeploy(ctx, anchor)
		if err != nil {
			return err
		}
		if ids[DriftNoEnvironment] {
			if err := h.addEnvironment(ctx, ui, deploy); err != nil {
				return err
			}
		} else if err := h.ensureEnvironment(ctx, deploy); err != nil {
			return err
		} else if deploy {
			ui.Say("Let only %s deploy to %s.", h.c.Settings.Branch, Environment)
		} else {
			ui.Say("Let no branch deploy to %s until %s is protected and the first record has its signatures.", Environment, h.c.Settings.Branch)
		}
	}
	if ids[DriftDefaultBranch] {
		if err := h.ensureDefaultBranch(ctx); err != nil {
			return err
		}
		ui.Say("Made %s the default branch.", h.c.Settings.Branch)
	}
	if ids[DriftActionsToken] {
		if err := h.setActions(ctx); err != nil {
			return err
		}
		ui.Say("Made Actions' default token read-only.")
	}
	if err := h.repairKeys(ctx, ui, ids, want); err != nil {
		return err
	}
	if err := h.repairDevSource(ctx, ui, ids); err != nil {
		return err
	}
	if err := h.repairSync(ctx, ui, ids, anchor); err != nil {
		return err
	}
	for _, name := range []string{BundleKeySecret, PublishKeySecret} {
		if !ids[DriftRepoSecretPrefix+name] {
			continue
		}
		// Only a secret the environment holds too is deleted, so that
		// the build never loses the one it has.
		have, err := h.secretNames(ctx, true)
		if err != nil {
			return err
		}
		if !slices.Contains(have, name) {
			continue
		}
		if _, err := h.api.call(ctx, "DELETE", h.secretsPath(false)+"/"+esc(name), nil, nil); err != nil {
			return err
		}
		ui.Say("Deleted the repository secret %s; the %s environment holds it.", name, Environment)
	}
	if ids[DriftPublishVariable] {
		if err := h.setVariable(ctx, !h.noEnvironment, PublishVariable, h.Location()); err != nil {
			return err
		}
		ui.Say("Set %s.", PublishVariable)
	}
	if ids[DriftAnchorMissing] && anchor != "" {
		if err := h.setVariable(ctx, false, AnchorVariable, anchor); err != nil {
			return err
		}
		ui.Say("Set %s to your anchor.", AnchorVariable)
	}
	for id := range ids {
		if m, ok := strings.CutPrefix(id, DriftMergerPrefix); ok {
			if err := h.addMerger(ctx, m); err != nil {
				return err
			}
			ui.Say("Invited %s again.", m)
		}
	}
	if ids[DriftFirstPublish] && anchor != "" {
		if err := h.firstPublish(ctx, ui); err != nil {
			return err
		}
	}
	return nil
}

// addEnvironment makes the publish environment, and the publishing
// location in it, for a setup that went without one, once GitHub allows it;
// the default branch deploys to it when deploy is set. The build workflow
// moves to it with a pull request, and the secrets after; Inspect reports
// both.
func (h *Host) addEnvironment(ctx context.Context, ui policyhost.UI, deploy bool) error {
	err := h.ensureEnvironment(ctx, deploy)
	if errors.Is(err, ErrPlan) {
		ui.Say("GitHub still refuses the %s environment for %s.", Environment, h.full(h.c.Repo))
		return nil
	}
	if err != nil {
		return err
	}
	h.noEnvironment = false
	if err := h.setVariable(ctx, true, PublishVariable, h.Location()); err != nil {
		return err
	}
	if deploy {
		ui.Say("Made the %s environment, which only %s deploys to.", Environment, h.c.Settings.Branch)
	} else {
		ui.Say("Made the %s environment, which no branch deploys to until %s is protected and the first record has its signatures.", Environment, h.c.Settings.Branch)
	}
	return h.changed()
}

// addRuleset makes init's ruleset for a setup that went without one, once
// GitHub allows it. While the first record waits for co-signers, the
// branch stays open for them, and the ruleset comes with the anchor. With
// an identity provider the sync job then needs its GitHub App, which is
// made first, and its workflow changes with it (Inspect reports the file).
func (h *Host) addRuleset(ctx context.Context, ui policyhost.UI, anchor string) error {
	if _, err := h.findRuleset(ctx); errors.Is(err, ErrPlan) {
		ui.Say("GitHub still refuses rulesets for %s.", h.full(h.c.Repo))
		return nil
	} else if err != nil {
		return err
	}
	h.noRuleset = false
	if err := h.prepareSync(ctx, ui, false); err != nil {
		h.noRuleset = true
		return err
	}
	if anchor == "" {
		ui.Say("GitHub offers rulesets for %s now: init's ruleset protects %s once the first record has its signatures.", h.full(h.c.Repo), h.c.Settings.Branch)
		return h.changed()
	}
	if err := h.ensureRuleset(ctx); err != nil {
		return err
	}
	h.noRuleset = false
	ui.Say("Protected %s with the ruleset %q.", h.c.Settings.Branch, RulesetName)
	return h.changed()
}
