package github

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/policyhost"
)

// A development build of Bunkhouse has no release for the jobs to install,
// so both jobs install it from its source, which may be a private
// repository: the module's own, or the one Config.DevSource names. They
// read it with a read-only deploy key, titled DevSourceKeyTitle and the
// policy repository, whose private half only the secret DevSourceKeySecret
// holds. It is a repository secret, not the environment's, so that the
// check job on a pull request reads it too: it grants reading the
// Bunkhouse source and nothing else, and GitHub gives no repository secret
// to a pull request from a fork. With a release, none of this is set up.

// DevSourceKeySecret is the repository secret that holds the jobs' deploy
// key on the Bunkhouse source.
const DevSourceKeySecret = "BUNKHOUSE_DEV_SOURCE_KEY"

// DevSourceKeyTitle starts the title of the build job's deploy key on the
// Bunkhouse source; the policy repository, OWNER/REPO, ends it, so that the
// source can hold the keys of several teams.
const DevSourceKeyTitle = "bunkhouse build job of "

// ModuleSource is the repository of Bunkhouse's module, OWNER/REPO: where a
// development build's jobs install from unless told otherwise.
func ModuleSource() string { return ModuleRepo }

// CheckSource says whether s can be OWNER/REPO.
func CheckSource(s string) error {
	owner, repo, ok := strings.Cut(s, "/")
	if !ok || !ownerRule.MatchString(owner) || CheckRepoName(repo) != nil {
		return fmt.Errorf("%q is not OWNER/REPO", s)
	}
	return nil
}

// DevSource is the Bunkhouse source the build job installs a development
// build from, or "" for a release.
func (h *Host) DevSource() string { return h.c.DevSource }

// AdoptDevSource is for a development build of bunkhouse whose setup names
// no Bunkhouse source, as a setup made before development builds had one
// does: when the module's own repository is private, or not one the token
// can see, the jobs cannot install the build without a deploy key there, so
// it becomes their source. It reports whether it did; Files and Inspect
// follow.
func (h *Host) AdoptDevSource(ctx context.Context) (bool, error) {
	if h.c.DevSource != "" {
		return false, nil
	}
	source := ModuleSource()
	owner, name, _ := strings.Cut(source, "/")
	var r repo
	_, err := h.api.call(ctx, "GET", "/repos/"+esc(owner)+"/"+esc(name), nil, &r)
	switch {
	case errors.Is(err, errNotFound):
	case err != nil:
		return false, err
	case !r.Private:
		return false, nil
	}
	h.c.DevSource = source
	return true, nil
}

func (h *Host) sourceKeysPath() string {
	owner, repo, _ := strings.Cut(h.c.DevSource, "/")
	return "/repos/" + esc(owner) + "/" + esc(repo) + "/keys"
}

func (h *Host) devSourceKeyTitle() string { return DevSourceKeyTitle + h.full(h.c.Repo) }

// checkDevSource is Preflight's for the source: init adds a deploy key
// there, which takes an admin.
func (h *Host) checkDevSource(ctx context.Context) error {
	if h.c.DevSource == "" {
		return nil
	}
	owner, name, _ := strings.Cut(h.c.DevSource, "/")
	var r repo
	_, err := h.api.call(ctx, "GET", "/repos/"+esc(owner)+"/"+esc(name), nil, &r)
	if errors.Is(err, errNotFound) {
		return fmt.Errorf("the Bunkhouse source %s is not a repository your token can see, and this development build installs from it: give --dev-source OWNER/REPO, or run a release of bunkhouse", h.c.DevSource)
	}
	if err != nil {
		return err
	}
	if r.Permissions == nil || !r.Permissions.Admin {
		return fmt.Errorf("you are not an admin of %s, so init cannot give the build job a deploy key there to install this development build: give --dev-source OWNER/REPO of a copy you administer, or run a release of bunkhouse", h.c.DevSource)
	}
	return nil
}

// ensureDevSourceKey gives the build job a read-only deploy key on the
// Bunkhouse source, unless it has one and renew is false: a new deploy key
// and the secret, in that order, and then it takes away the other keys of
// that title. The private half goes from memory into the sealed secret and
// nowhere else.
func (h *Host) ensureDevSourceKey(ctx context.Context, renew bool) error {
	if h.c.DevSource == "" {
		return nil
	}
	keys := h.sourceKeysPath()
	title := h.devSourceKeyTitle()
	before, err := h.deployKeys(ctx, keys)
	if err != nil {
		return err
	}
	var ours []deployKey
	for _, k := range before {
		if k.Title == title {
			ours = append(ours, k)
		}
	}
	if !renew && len(ours) == 1 && ours[0].ReadOnly {
		names, err := h.secretNames(ctx, false)
		if err != nil {
			return err
		}
		if slices.Contains(names, DevSourceKeySecret) {
			return nil
		}
	}
	public, private, err := newDeployKey(title)
	if err != nil {
		return err
	}
	if err := h.addDeployKey(ctx, keys, title, public, true); err != nil {
		return err
	}
	if err := h.setSecretIn(ctx, false, DevSourceKeySecret, private); err != nil {
		return err
	}
	for _, k := range ours {
		if err := h.deleteDeployKey(ctx, keys, k.ID); err != nil {
			return err
		}
	}
	return nil
}

// devSourceDrifts compares the jobs' deploy key on the Bunkhouse source,
// and its secret, with the setup: one read-only key and the repository
// secret for a development build, and no such secret anywhere for a
// release. envSecrets and repoSecrets are the names of the environment's
// secrets and the repository's.
func (h *Host) devSourceDrifts(ctx context.Context, envSecrets, repoSecrets []string) ([]policyhost.Drift, error) {
	var d []policyhost.Drift
	inEnv, inRepo := slices.Contains(envSecrets, DevSourceKeySecret), slices.Contains(repoSecrets, DevSourceKeySecret)
	if h.c.DevSource == "" {
		if inEnv || inRepo {
			d = append(d, policyhost.Drift{ID: DriftExtraDevSourceKey,
				Problem:    fmt.Sprintf("the jobs hold %s, a deploy key on a Bunkhouse source, which a release does not install from", DevSourceKeySecret),
				Fix:        "delete the secret; delete its deploy key on the source by hand, titled " + h.devSourceKeyTitle(),
				Repairable: true})
		}
		return d, nil
	}
	keys, err := h.deployKeys(ctx, h.sourceKeysPath())
	if errors.Is(err, errNotFound) {
		d = append(d, policyhost.Drift{ID: DriftDevSourceKey,
			Problem: fmt.Sprintf("the token cannot see the deploy keys of %s, which the jobs install this development build from", h.c.DevSource),
			Fix:     "run --check with an admin of " + h.c.DevSource + ", or set the jobs up anew with a release of bunkhouse"})
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	title := h.devSourceKeyTitle()
	var ours []deployKey
	for _, k := range keys {
		if k.Title == title {
			ours = append(ours, k)
		}
	}
	switch {
	case len(ours) == 0 || !inRepo:
		d = append(d, policyhost.Drift{ID: DriftDevSourceKey,
			Problem:    fmt.Sprintf("the jobs have no deploy key on %s and its repository secret %s, so they cannot install this development build", h.c.DevSource, DevSourceKeySecret),
			Fix:        "make a new read-only one, on " + h.c.DevSource + " and as the repository secret",
			Repairable: true})
	case len(ours) > 1 || !ours[0].ReadOnly || inEnv:
		d = append(d, policyhost.Drift{ID: DriftExtraDevSourceKey,
			Problem:    fmt.Sprintf("%s holds %d deploy keys titled %q, or one with write access, or the %s environment holds a copy of %s: the jobs need one read-only key, as a repository secret", h.c.DevSource, len(ours), title, Environment, DevSourceKeySecret),
			Fix:        "make a new read-only one, delete the other keys and the environment's copy",
			Repairable: true})
	}
	return d, nil
}

// repairDevSource fixes the drifts of devSourceDrifts.
func (h *Host) repairDevSource(ctx context.Context, ui policyhost.UI, ids map[string]bool) error {
	dev := h.c.DevSource != ""
	if dev && (ids[DriftDevSourceKey] || ids[DriftExtraDevSourceKey]) {
		if err := h.ensureDevSourceKey(ctx, true); err != nil {
			return err
		}
		ui.Say("Made the jobs a new read-only deploy key on %s and stored it as the repository secret %s.", h.c.DevSource, DevSourceKeySecret)
	}
	if !ids[DriftExtraDevSourceKey] {
		return nil
	}
	// A release keeps it nowhere; a development build only in the
	// repository's secrets.
	for _, inEnv := range []bool{true, false} {
		if inEnv && h.noEnvironment || !inEnv && dev {
			continue
		}
		names, err := h.secretNames(ctx, inEnv)
		if err != nil {
			return err
		}
		if !slices.Contains(names, DevSourceKeySecret) {
			continue
		}
		if _, err := h.api.call(ctx, "DELETE", h.secretsPath(inEnv)+"/"+esc(DevSourceKeySecret), nil, nil); err != nil {
			return err
		}
		ui.Say("Deleted a copy of the secret %s where it does not belong.", DevSourceKeySecret)
	}
	return nil
}
