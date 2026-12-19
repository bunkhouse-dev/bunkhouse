package github

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/policyhost"
)

// The sync job (C1, "sync.yaml"), when the team has an identity provider
// (Settings.Directory): a workflow that runs bunkhouse sync and commits
// what it changes straight to the default branch. It holds no stored
// credential that can write unless the branch needs one:
//
//   - With no ruleset on the default branch (GitHub Free, for a private
//     repository), it pushes with the job's own GITHUB_TOKEN, contents:
//     write. That token cannot change workflow files, and a push made with
//     it starts no workflow, so the job starts the build itself with a
//     workflow dispatch (actions: write).
//   - With init's ruleset, which requires pull requests, it pushes with a
//     short-lived installation token of a GitHub App of its own (syncapp.go):
//     contents write and metadata read, nothing else, installed on the
//     policy repository alone, and the one actor the ruleset lets bypass it.
//     A second ruleset, which nobody bypasses, keeps the default branch
//     from being force-pushed or deleted. The app's private key is a secret
//     of the sync job's environment.
//
// The sync job's environment holds the directory's credentials and, with
// the app, its key; never the bundle key.
const (
	SyncWorkflow = ".github/workflows/bunkhouse-sync.yml"

	// SyncEnvironment is the Actions environment of the sync job.
	SyncEnvironment = "bunkhouse-sync"

	// SyncAppIDVariable and SyncAppBotVariable are repository variables:
	// the sync job's GitHub App's ID, and the account its pushes show, the
	// app's slug and "[bot]". The build workflow reads the second to know a
	// push of the sync job. SyncAppKeySecret is the app's private key, PEM,
	// a secret of SyncEnvironment.
	SyncAppIDVariable  = "BUNKHOUSE_SYNC_APP_ID"
	SyncAppBotVariable = "BUNKHOUSE_SYNC_APP_BOT"
	SyncAppKeySecret   = "BUNKHOUSE_SYNC_APP_KEY"

	// KeepRulesetName is the ruleset that keeps the default branch from
	// being deleted or force-pushed, which nobody bypasses: not even the
	// sync job's app, which bypasses RulesetName.
	KeepRulesetName = "bunkhouse: keep main"

	// GoogleKeySecret is a Google service-account key file, for a team
	// that does not use workload identity federation. The person who
	// sets up the identity provider stores it.
	GoogleKeySecret = "BUNKHOUSE_GOOGLE_KEY"

	// syncWaitMinutes is how long the sync job waits for the build job to
	// publish its removals before it gives up on phase two.
	syncWaitMinutes = 30
)

// The two ways the sync job writes.
const (
	SyncWriterToken = "github-token"
	SyncWriterApp   = "github-app"
)

// The drifts of the sync job.
const (
	// DriftSyncEnvironment: the sync job's environment is missing, or
	// takes another branch than the default one.
	DriftSyncEnvironment = "sync-environment"
	// DriftSyncBuildSecretPrefix: the sync job's environment holds one of
	// the build job's secrets, by its name.
	DriftSyncBuildSecretPrefix = "sync-build-secret:"
	// DriftSyncApp: the sync job has no GitHub App, or not all of what
	// it needs of one: its variables and its key.
	DriftSyncApp = "sync-app"
	// DriftKeepRuleset: the ruleset KeepRulesetName is missing or weaker.
	DriftKeepRuleset = "keep-ruleset"
)

// syncApp is the sync job's GitHub App, as the repository variables name
// it.
type syncApp struct {
	ID   int64
	Slug string
}

// directoryName is the identity provider as people know it.
func directoryName(directory string) string {
	switch directory {
	case "google":
		return "Google Workspace"
	case "microsoft":
		return "Microsoft Entra ID"
	}
	return directory
}

// SyncWriter is how the sync job writes to the policy repository: "" with
// no identity provider, SyncWriterApp when the default branch has init's
// ruleset, which requires pull requests, and SyncWriterToken without one.
func (h *Host) SyncWriter() string {
	switch {
	case h.c.Settings.Directory == "":
		return ""
	case h.noRuleset:
		return SyncWriterToken
	}
	return SyncWriterApp
}

// syncEnvironment is the sync job's environment: none in a setup without
// environments.
func (h *Host) syncEnvironment() string {
	if h.noEnvironment {
		return ""
	}
	return SyncEnvironment
}

// syncSecretsPath is where the sync job's secrets are: its environment's,
// or the repository's in a setup without environments.
func (h *Host) syncSecretsPath() string {
	return h.envSecretsPath(h.syncEnvironment())
}

// appBypass is the ruleset's bypass for the sync job's app, as GitHub's
// rulesets API takes it.
func appBypass(id int64) map[string]any {
	return map[string]any{"actor_id": id, "actor_type": "Integration", "bypass_mode": "always"}
}

// sameBypass reports whether two bypass actors, as sent or read back, are
// one.
func sameBypass(a, b any) bool {
	ma, _ := a.(map[string]any)
	mb, _ := b.(map[string]any)
	return ma["actor_type"] == mb["actor_type"] && ma["bypass_mode"] == mb["bypass_mode"] && number(ma["actor_id"]) == number(mb["actor_id"])
}

// bypassProblem says how a ruleset's bypass list differs from want's, or
// "". Only the sync job's app is ever wanted, and only with an identity
// provider.
func bypassProblem(have, want []any) string {
	for _, b := range have {
		ok := false
		for _, w := range want {
			ok = ok || sameBypass(b, w)
		}
		if !ok {
			return "someone may bypass it"
		}
	}
	for _, w := range want {
		ok := false
		for _, b := range have {
			ok = ok || sameBypass(b, w)
		}
		if !ok {
			return "the sync job's GitHub App may not bypass it, so the sync job cannot commit"
		}
	}
	return ""
}

// wantKeepRuleset is KeepRulesetName: no deletion and no force push of the
// default branch, and no bypass.
func wantKeepRuleset() ruleset {
	r := ruleset{Name: KeepRulesetName, Target: "branch", Enforcement: "active", BypassActors: []any{}}
	r.Conditions.RefName.Include = []string{"~DEFAULT_BRANCH"}
	r.Conditions.RefName.Exclude = []string{}
	r.Rules = []rule{{Type: "deletion"}, {Type: "non_fast_forward"}}
	return r
}

// loadSyncApp reads the sync job's app from the repository variables, when
// the host does not know it yet.
func (h *Host) loadSyncApp(ctx context.Context) error {
	if h.SyncWriter() != SyncWriterApp || h.app.ID != 0 {
		return nil
	}
	id, err := h.variable(ctx, false, SyncAppIDVariable)
	if errors.Is(err, errNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	bot, err := h.variable(ctx, false, SyncAppBotVariable)
	if err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	h.app = syncApp{ID: n, Slug: strings.TrimSuffix(bot, "[bot]")}
	return nil
}

// syncPlan says what init sets up for the sync job.
func (h *Host) syncPlan() []string {
	s := h.c.Settings
	if s.Directory == "" {
		return nil
	}
	lines := []string{fmt.Sprintf("the workflow %s: every hour and by hand, bunkhouse sync mirrors people and groups from %s and commits them to %s", SyncWorkflow, directoryName(s.Directory), s.Branch)}
	where := fmt.Sprintf("the Actions environment %s, which %s deploys to once it is protected, for the identity provider's credentials; the bundle key is never there", SyncEnvironment, s.Branch)
	if h.noEnvironment {
		where = "no environment, as GitHub refuses one: the identity provider's credentials are repository secrets, which anyone with write access can read"
	}
	lines = append(lines, where)
	if h.SyncWriter() == SyncWriterToken {
		return append(lines, fmt.Sprintf("the sync job pushes with its own GITHUB_TOKEN, as %s has no ruleset: no stored credential writes, and it starts the build itself", s.Branch))
	}
	return append(lines,
		fmt.Sprintf("a GitHub App for the sync job, made in your browser (two clicks: create it, then install it on %s only): contents write and metadata read, nothing else. Its key is kept only in %s", h.full(h.c.Repo), SyncEnvironment),
		fmt.Sprintf("the ruleset lets that app alone bypass it, so the sync job commits to %s without a pull request; a second ruleset, %q, which nobody bypasses, keeps %s from force pushes and deletion", s.Branch, KeepRulesetName, s.Branch),
	)
}

// prepareSync makes the sync job's environment when makeEnv is set, which
// no branch deploys to yet, and with init's ruleset, its GitHub App.
func (h *Host) prepareSync(ctx context.Context, ui policyhost.UI, makeEnv bool) error {
	if h.c.Settings.Directory == "" {
		return nil
	}
	if makeEnv && !h.noEnvironment {
		if err := h.ensureEnvironmentNamed(ctx, SyncEnvironment, false); err != nil {
			return err
		}
	}
	if h.SyncWriter() == SyncWriterToken {
		if ui != nil {
			ui.Say("The sync job pushes to %s with its own GITHUB_TOKEN, as %s has no ruleset: nothing is stored for it to write with.", h.c.Settings.Branch, h.c.Settings.Branch)
		}
		return nil
	}
	if err := h.loadSyncApp(ctx); err != nil {
		return err
	}
	if h.app.ID != 0 {
		names, err := h.secretNamesAt(ctx, h.syncSecretsPath())
		if err != nil {
			return err
		}
		if slices.Contains(names, SyncAppKeySecret) {
			return nil
		}
	}
	return h.setUpSyncApp(ctx, ui)
}

// syncDrifts compares the sync job's environment, and its app and the
// ruleset that keeps the branch, with what init makes.
func (h *Host) syncDrifts(ctx context.Context, anchor string, mainRuleset bool) ([]policyhost.Drift, error) {
	if h.c.Settings.Directory == "" {
		return nil, nil
	}
	var d []policyhost.Drift
	secrets, err := h.secretNamesAt(ctx, h.syncSecretsPath())
	if err != nil {
		return nil, err
	}
	if h.SyncWriter() == SyncWriterApp {
		if err := h.loadSyncApp(ctx); err != nil {
			return nil, err
		}
		switch {
		case h.app.ID == 0 || h.app.Slug == "":
			d = append(d, policyhost.Drift{ID: DriftSyncApp, Repairable: true,
				Problem: fmt.Sprintf("the sync job has no GitHub App: the variables %s and %s are not set, so it cannot commit to %s, which requires pull requests", SyncAppIDVariable, SyncAppBotVariable, h.c.Settings.Branch),
				Fix:     "make one in your browser, install it on " + h.full(h.c.Repo) + " only, and store its key"})
		case !slices.Contains(secrets, SyncAppKeySecret):
			d = append(d, policyhost.Drift{ID: DriftSyncApp, Repairable: true,
				Problem: fmt.Sprintf("the sync job's GitHub App %s has no key: the secret %s is missing, so the job cannot commit", h.app.Slug, SyncAppKeySecret),
				Fix:     fmt.Sprintf("make a new app in your browser and store its key; then delete %s at %s/settings/apps/%s", h.app.Slug, h.c.Web, h.app.Slug)})
		}
		if mainRuleset {
			have, err := h.findRulesetNamed(ctx, KeepRulesetName)
			if err != nil && !errors.Is(err, ErrPlan) {
				return nil, err
			}
			switch {
			case err != nil:
			case have == nil:
				d = append(d, policyhost.Drift{ID: DriftKeepRuleset, Repairable: true,
					Problem: fmt.Sprintf("there is no ruleset %q: the sync job's app, which bypasses %q, could force-push or delete %s", KeepRulesetName, RulesetName, h.c.Settings.Branch),
					Fix:     "make it"})
			default:
				if p := rulesetProblem(have, wantKeepRuleset()); p != "" {
					d = append(d, policyhost.Drift{ID: DriftKeepRuleset, Repairable: true,
						Problem: fmt.Sprintf("the ruleset %q is weaker than init made it: %s", KeepRulesetName, p),
						Fix:     "put it back"})
				}
			}
		}
	}
	if h.noEnvironment {
		return d, nil
	}
	for _, name := range []string{BundleKeySecret, PublishKeySecret} {
		if slices.Contains(secrets, name) {
			d = append(d, policyhost.Drift{ID: DriftSyncBuildSecretPrefix + name,
				Problem:    fmt.Sprintf("the %s environment holds the build job's secret %s: the sync job never holds it", SyncEnvironment, name),
				Fix:        "delete it there; the " + Environment + " environment keeps its own",
				Repairable: true})
		}
	}
	problem, waits, err := h.environmentProblem(ctx, SyncEnvironment, "the sync job's", anchor)
	switch {
	case err != nil:
		return nil, err
	case waits:
		d = append(d, policyhost.Drift{ID: DriftSyncEnvironment, Problem: problem, Warning: true,
			Fix: fmt.Sprintf("bunkhouse init --repair lets %s deploy to it once the first record has its signatures and %s is protected", h.c.Settings.Branch, h.c.Settings.Branch)})
	case problem != "":
		d = append(d, policyhost.Drift{ID: DriftSyncEnvironment, Problem: problem, Repairable: true,
			Fix: fmt.Sprintf("let only %s deploy to %s, once %s is protected and the first record has its signatures", h.c.Settings.Branch, SyncEnvironment, h.c.Settings.Branch)})
	}
	return d, nil
}

// repairSyncApp makes the sync job a new app, before the rulesets are
// repaired: the ruleset names the app.
func (h *Host) repairSyncApp(ctx context.Context, ui policyhost.UI, ids map[string]bool) error {
	if !ids[DriftSyncApp] || h.SyncWriter() != SyncWriterApp {
		return nil
	}
	h.app = syncApp{}
	if err := h.setUpSyncApp(ctx, ui); err != nil {
		return err
	}
	// A ruleset that is there names the old app, or none.
	have, err := h.findRuleset(ctx)
	if err != nil || have == nil {
		return err
	}
	return h.ensureRuleset(ctx)
}

// repairSync fixes the other drifts of syncDrifts.
func (h *Host) repairSync(ctx context.Context, ui policyhost.UI, ids map[string]bool, anchor string) error {
	if h.c.Settings.Directory == "" {
		return nil
	}
	if ids[DriftKeepRuleset] {
		if err := h.ensureNamedRuleset(ctx, wantKeepRuleset()); err != nil {
			return err
		}
		ui.Say("Put back the ruleset %q.", KeepRulesetName)
	}
	if ids[DriftSyncEnvironment] {
		deploy, err := h.mayDeploy(ctx, anchor)
		if err != nil {
			return err
		}
		if err := h.ensureEnvironmentNamed(ctx, SyncEnvironment, deploy); err != nil {
			return err
		}
		if deploy {
			ui.Say("Let only %s deploy to %s.", h.c.Settings.Branch, SyncEnvironment)
		} else {
			ui.Say("Let no branch deploy to %s until %s is protected and the first record has its signatures.", SyncEnvironment, h.c.Settings.Branch)
		}
	}
	for _, name := range []string{BundleKeySecret, PublishKeySecret} {
		if !ids[DriftSyncBuildSecretPrefix+name] {
			continue
		}
		if _, err := h.api.call(ctx, "DELETE", h.envSecretsPath(SyncEnvironment)+"/"+esc(name), nil, nil); err != nil && !errors.Is(err, errNotFound) {
			return err
		}
		ui.Say("Deleted the secret %s of the %s environment.", name, SyncEnvironment)
	}
	return nil
}

// syncCredentials are the environment lines of the sync step for the
// identity provider: the variables and secrets bunkhouse sync reads its
// read-only credential from. Each is empty until the person who sets up
// the identity provider stores it.
func syncCredentials(directory string) string {
	switch directory {
	case "google":
		return `          # An admin of the domain the job acts as, with domain-wide
          # delegation, and one of: workload identity federation (the job's
          # OIDC token; nothing stored), or a service-account key file.
          BUNKHOUSE_GOOGLE_SUBJECT: ${{ vars.BUNKHOUSE_GOOGLE_SUBJECT }}
          BUNKHOUSE_GOOGLE_WORKLOAD_PROVIDER: ${{ vars.BUNKHOUSE_GOOGLE_WORKLOAD_PROVIDER }}
          BUNKHOUSE_GOOGLE_SERVICE_ACCOUNT: ${{ vars.BUNKHOUSE_GOOGLE_SERVICE_ACCOUNT }}
          ` + GoogleKeySecret + `: ${{ secrets.` + GoogleKeySecret + ` }}
`
	case "microsoft":
		return `          # The app registration, and its client secret; without one, the
          # job's OIDC token is the app's federated credential.
          BUNKHOUSE_MICROSOFT_CLIENT_ID: ${{ vars.BUNKHOUSE_MICROSOFT_CLIENT_ID }}
          BUNKHOUSE_MICROSOFT_CLIENT_SECRET: ${{ secrets.BUNKHOUSE_MICROSOFT_CLIENT_SECRET }}
`
	}
	return ""
}

// syncWorkflow runs bunkhouse sync on a schedule and by hand, on the
// default branch alone, in the sync job's environment. writer is how it
// pushes, SyncWriterToken or SyncWriterApp. Before phase two the job waits
// until a build of the phase-one commit, or of a later one, has succeeded
// (C1, "A run": the removals are published first).
func syncWorkflow(branch, environment, version, devSource, directory, writer string) []byte {
	envLine := "    environment: " + environment + "\n"
	holder := `the ` + environment + ` environment, which takes only ` + branch + `,
# holds its secrets`
	if environment == "" {
		envLine = ""
		holder = `NO ENVIRONMENT: its secrets are repository secrets,
# because GitHub refused an environment for this private repository`
	}
	keyFile := ""
	if directory == "google" {
		keyFile = `          if [ -n "$` + GoogleKeySecret + `" ]; then
            export BUNKHOUSE_GOOGLE_KEY_FILE="$RUNNER_TEMP/google-key.json"
            trap 'rm -f "$BUNKHOUSE_GOOGLE_KEY_FILE"' EXIT
            printf '%s' "$` + GoogleKeySecret + `" > "$BUNKHOUSE_GOOGLE_KEY_FILE"
          fi
          unset ` + GoogleKeySecret + `
`
	}
	how := `It pushes with the job's own GITHUB_TOKEN, which may write the
# repository's contents but no workflow file, and starts the build itself:
# a push made with that token starts no workflow.`
	permissions := `permissions:
  # git push with the job's own token, as ` + branch + ` has no ruleset.
  contents: write
  # Start the build after each push, and see whether it has published.
  actions: write
  # The job's OIDC token, which the identity provider can trust in place
  # of a stored credential.
  id-token: write
`
	checkout := `          fetch-depth: 0
          # git pushes each phase with the job's own token.
          persist-credentials: true
`
	writerEnv := ""
	if writer == SyncWriterApp {
		how = `It pushes with a short-lived token of the sync job's GitHub App,
# the one actor ` + branch + `'s ruleset lets bypass it; it may write the
# repository's contents but no workflow file.`
		permissions = `permissions:
  contents: read
  # gh run list: whether the build job has published the removals.
  actions: read
  # The job's OIDC token, which the identity provider can trust in place
  # of a stored credential.
  id-token: write
`
		checkout = `          fetch-depth: 0
          # The job's own token is read-only; git pushes with the app's.
          persist-credentials: false
`
		writerEnv = `          # The sync job's GitHub App, which pushes each phase.
          ` + SyncAppIDVariable + `: ${{ vars.` + SyncAppIDVariable + ` }}
          ` + SyncAppKeySecret + `: ${{ secrets.` + SyncAppKeySecret + ` }}
`
	}
	build := path.Base(BuildWorkflow)
	return []byte(`# bunkhouse sync: mirrors people and groups from ` + directoryName(directory) + `
# into the policy (sync.yaml). Written by bunkhouse init.
#
# It runs every hour and by hand, one run at a time, on ` + branch + ` alone, and
# commits to ` + branch + ` as the sync job. ` + how + `
# It never holds the bundle key: ` + holder + `.
# Phase two waits until the removals of phase one are published.

name: bunkhouse sync

on:
  schedule:
    - cron: "41 * * * *"
  workflow_dispatch:
    inputs:
      confirm_removals:
        description: "the exact usernames, comma-separated, a run may remove when they are more than max_removals_per_run"
        type: string
        default: ""

# One sync at a time; a run is never cancelled half way through.
concurrency:
  group: bunkhouse-sync
  cancel-in-progress: false

` + permissions + `
jobs:
  sync:
    # Only the accepted policy is synced, whatever started the run.
    if: github.ref == 'refs/heads/` + branch + `'
    runs-on: ubuntu-24.04
` + envLine + `    timeout-minutes: ` + fmt.Sprint(syncWaitMinutes+15) + `
    steps:
` + checkoutAction + `
        with:
` + checkout + `
` + setupGo(version, devSource) + `
      - name: Write the wait for publication
        run: |
          cat > "$RUNNER_TEMP/bunkhouse-sync-wait" <<'EOF'
          # Waits until the build job of a run of the build workflow on
          # ` + branch + ` built $BUNKHOUSE_SYNC_COMMIT or a commit after it, and
          # succeeded: then the removals of phase one are published. A run
          # that failed may have failed after the publish, in its tailscale
          # job, so its build job is asked. Gives up after ` + fmt.Sprint(syncWaitMinutes) + ` minutes.
          set -euo pipefail
          deadline=$((SECONDS + ` + fmt.Sprint(syncWaitMinutes*60) + `))
          while [ "$SECONDS" -lt "$deadline" ]; do
            for run in $(gh run list --workflow ` + build + ` --branch ` + branch + ` --limit 20 \
                --json databaseId,headSha,status,conclusion \
                --jq '.[] | select(.status == "completed" and (.conclusion == "success" or .conclusion == "failure")) | "\(.databaseId):\(.conclusion):\(.headSha)"'); do
              id=${run%%:*}
              rest=${run#*:}
              conclusion=${rest%%:*}
              sha=${rest#*:}
              # GitHub compares the two: identical, or ahead when sha
              # comes after the commit.
              status=$(gh api "repos/$GH_REPO/compare/$BUNKHOUSE_SYNC_COMMIT...$sha" --jq .status 2>/dev/null || true)
              if [ "$status" != identical ] && [ "$status" != ahead ]; then
                continue
              fi
              if [ "$conclusion" = failure ]; then
                built=$(gh run view "$id" --json jobs --jq '.jobs[] | select(.name == "build") | .conclusion' 2>/dev/null || true)
                if [ "$built" != success ]; then
                  continue
                fi
              fi
              echo "The build job published $sha."
              exit 0
            done
            sleep 20
          done
          echo "No build of $BUNKHOUSE_SYNC_COMMIT succeeded within ` + fmt.Sprint(syncWaitMinutes) + ` minutes; the next run does phase two." >&2
          exit 1
          EOF

      - name: Sync people and groups
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
` + writerEnv + syncCredentials(directory) + `          # Empty on schedule.
          CONFIRM: ${{ github.event_name == 'workflow_dispatch' && inputs.confirm_removals || '' }}
        run: |
          set -euo pipefail
          umask 077
` + keyFile + `          args=(--policy . --push --writer ` + writer + ` --wait "bash $RUNNER_TEMP/bunkhouse-sync-wait")
          if [ -n "$CONFIRM" ]; then
            args+=(--confirm-removals "$CONFIRM")
          fi
          bunkhouse sync "${args[@]}"
`)
}

// syncVerifyStep is the build workflow's step, with an identity provider,
// that checks what the sync job changed (C1, check 13) where every other
// push is checked: on a push, each commit since the one before that the
// sync job made, and every commit when its app pushed them; on a dispatch
// from the sync job, each commit since the base it gives.
func syncVerifyStep() string {
	return `      - name: Check what the sync job changed
        env:
          EVENT: ${{ github.event_name }}
          BEFORE: ${{ github.event.before }}
          ACTOR: ${{ github.actor }}
          SYNC_BOT: ${{ vars.` + SyncAppBotVariable + ` }}
          SYNC_BASE: ${{ github.event_name == 'workflow_dispatch' && inputs.sync_base || '' }}
        run: |
          set -euo pipefail
          case "$EVENT" in
            push)
              args=(--policy . --verify "$BEFORE")
              if [ -n "$SYNC_BOT" ] && [ "$ACTOR" = "$SYNC_BOT" ]; then
                args+=(--all)
              fi
              bunkhouse sync "${args[@]}"
              ;;
            workflow_dispatch)
              if [ -n "$SYNC_BASE" ]; then
                bunkhouse sync --policy . --verify "$SYNC_BASE"
              fi
              ;;
          esac

`
}
