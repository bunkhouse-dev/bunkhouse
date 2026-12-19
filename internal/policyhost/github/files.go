package github

import (
	"fmt"
	"strings"

	"bunkhouse.io/internal/githubkeys"
)

// The paths of the files init adds to the policy repository.
const (
	CheckWorkflow = ".github/workflows/bunkhouse-check.yml"
	BuildWorkflow = ".github/workflows/bunkhouse-build.yml"
	CodeOwners    = ".github/CODEOWNERS"
)

// CheckName is the name of the check that the ruleset requires: the name of
// the job in CheckWorkflow.
const CheckName = "bunkhouse check"

// ModulePath is Bunkhouse's Go module, which the jobs install. Go learns
// where its source is from the go-import tag that bunkhouse.io serves:
// ModuleRepo on GitHub.
const ModulePath = "bunkhouse.io"

// ModuleRepo is the repository of Bunkhouse's source, OWNER/REPO.
const ModuleRepo = "bunkhouse-dev/bunkhouse"

// signedPaths are the files and directories whose changes an admin
// reviews: every source of a signed object and every signed object (C1,
// "What needs an admin signature"), and .github, which holds the jobs and
// this list.
var signedPaths = []string{
	"/admins.yaml",
	"/admins.chain.json",
	"/privileged.sig.json",
	"/machines/",
	"/people/admin-keys/",
	"/people/admin-dotfiles/",
	"/secrets/access.yaml",
	"/approvals/",
	"/.github/",
}

// requestPaths are reviewed by an admin as the signed paths are, and are
// not signed: requests/, where a person asks for an approval ticket (C1,
// "requests/"). The review is how GitHub tells the admins that a request
// waits; the request itself grants nothing.
var requestPaths = []string{
	"/requests/",
}

// codeOwners writes CODEOWNERS for the admins' GitHub accounts.
func codeOwners(owners []string) []byte {
	var b strings.Builder
	b.WriteString("# Written by bunkhouse init. A change to these paths needs a review by an\n")
	b.WriteString("# admin: they are what admins sign, and the jobs that build and check.\n")
	var at []string
	for _, o := range owners {
		at = append(at, "@"+o)
	}
	list := strings.Join(at, " ")
	for _, p := range signedPaths {
		fmt.Fprintf(&b, "%s %s\n", p, list)
	}
	b.WriteString("# Requests for admin access: unsigned, and an admin approves each one.\n")
	for _, p := range requestPaths {
		fmt.Fprintf(&b, "%s %s\n", p, list)
	}
	return []byte(b.String())
}

// install is the steps both jobs share: it installs the bunkhouse release
// the team chose. With devSource, OWNER/REPO, it installs a development
// build from that private source instead, over SSH with the deploy key in
// the repository secret DevSourceKeySecret, and GitHub's host keys pinned
// (internal/githubkeys).
func install(version, devSource string) string {
	return checkoutAction + `
        with:
          # The whole history: the accepted states back to the published one.
          fetch-depth: 0
          persist-credentials: false

` + setupGo(version, devSource)
}

// checkoutAction is the step that checks the policy out, without its
// inputs.
const checkoutAction = `      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`

// setupGo is the steps that install Go and then bunkhouse.
func setupGo(version, devSource string) string {
	return `      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: "1.27.5"
          cache: false

` + installStep(version, devSource)
}

// installStep is the step that runs go install.
func installStep(version, devSource string) string {
	if devSource == "" {
		return `      - name: Install bunkhouse
        env:
          BUNKHOUSE_VERSION: ` + version + `
        run: go install "` + ModulePath + `/cmd/bunkhouse@${BUNKHOUSE_VERSION}"
`
	}
	var hosts strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(string(githubkeys.KnownHosts())), "\n") {
		hosts.WriteString("            '" + line + "' \\\n")
	}
	return `      - name: Install bunkhouse, a development build, from its private source
        env:
          BUNKHOUSE_VERSION: ` + version + `
          # Go fetches the module with git, not from the proxy: bunkhouse.io
          # names its source, and git fetches it from ` + devSource + `
          # over SSH, with the jobs' read-only deploy key there, a
          # repository secret.
          GOPRIVATE: ` + ModulePath + `
          BUNKHOUSE_DEV_SOURCE_KEY: ${{ secrets.` + DevSourceKeySecret + ` }}
        run: |
          set -euo pipefail
          umask 077
          ssh_dir="$(mktemp -d -p "$RUNNER_TEMP")"
          trap 'rm -rf "$ssh_dir"' EXIT
          printf '%s\n' "$BUNKHOUSE_DEV_SOURCE_KEY" > "$ssh_dir/key"
          # GitHub's SSH host keys, pinned: no other server is accepted.
          printf '%s\n' \
` + hosts.String() + `            > "$ssh_dir/known_hosts"
          export GIT_SSH_COMMAND="ssh -i $ssh_dir/key -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$ssh_dir/known_hosts"
          export GIT_CONFIG_COUNT=1
          export GIT_CONFIG_KEY_0="url.ssh://git@github.com/` + devSource + `.insteadOf"
          export GIT_CONFIG_VALUE_0="https://github.com/` + ModuleRepo + `"
          go install "` + ModulePath + `/cmd/bunkhouse@${BUNKHOUSE_VERSION}"
`
}

// checkWorkflow runs bunkhouse check on every pull request. It runs code
// from the pull request, so it gets no secret of the build job: only the
// anchor, which is not one, and for a development build, devSource, the
// deploy key that reads the Bunkhouse source.
func checkWorkflow(branch, version, devSource string) []byte {
	holds := `It runs what a pull request proposes, so it holds no secret: the anchor,
# which is public, and a read-only token.`
	if devSource != "" {
		holds = `It runs what a pull request proposes, so it holds none of the build job's
# secrets: the anchor, which is public, a read-only token, and the key that
# reads the Bunkhouse source to install this development build.`
	}
	return []byte(`# bunkhouse check on every pull request. Written by bunkhouse init.
#
# ` + holds + ` The ruleset on ` + branch + ` requires it.

name: bunkhouse check

on:
  pull_request:
    branches: [` + branch + `]

permissions:
  contents: read

jobs:
  check:
    # The ruleset requires a check of this name.
    name: ` + CheckName + `
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
` + install(version, devSource) + `
      - name: Check the proposed change
        env:
          BUNKHOUSE_ANCHOR: ${{ vars.BUNKHOUSE_ANCHOR }}
        # The base is the accepted policy, the branch the change goes into.
        run: bunkhouse check --base-ref origin/` + branch + `
`)
}

// buildWorkflow is packaging/github-actions/bunkhouse-build.yml, filled in:
// the build job in the publish environment, on every push to the default
// branch, on a schedule and by hand, one at a time. It pushes bundle.json
// with its deploy key (internal/build/location/githubssh). In a setup
// without an environment, the job reads the repository's secrets.
//
// With an identity provider (directory), it also checks what the sync job
// changed, before it builds (syncVerifyStep), and takes the base to check
// from when the sync job starts it (sync_base).
//
// A second job, tailscale, syncs the tailnet policy file's SSH rules after
// each publish (tailscaleJob).
func buildWorkflow(branch, environment, version, devSource, directory string) []byte {
	syncInput, verify := "", ""
	if directory != "" {
		syncInput = `      sync_base:
        description: "set by the sync job: the commit before its own, which the build checks it against"
        type: string
        default: ""
`
		verify = syncVerifyStep()
	}
	keyHolder := `it holds the bundle key, and the ` + environment + `
# environment that holds it takes only the branch ` + branch + `.`
	envLine := "    environment: " + environment + "\n"
	if environment == "" {
		keyHolder = `it holds the bundle key. NO ENVIRONMENT: the key is a
# repository secret, because GitHub refused an environment for this private
# repository, so a workflow on any branch could read it. bunkhouse init
# --repair moves it to an environment once GitHub allows one.`
		envLine = ""
	}
	return []byte(`# bunkhouse build: builds, signs and publishes bundle.json. Written by
# bunkhouse init.
#
# It runs on every push to ` + branch + `, every four hours so that machines keep
# getting a fresh bundle, and by hand. One build runs at a time. It never
# runs for a pull request: ` + keyHolder + `
#
# After each publish, the tailscale job puts the Tailscale SSH rules into
# Bunkhouse's block of the tailnet policy file, when the build job's
# secrets hold a Tailscale OAuth client. From 14 days before the bundle key
# expires, the expiry job opens one issue in this repository.

name: bunkhouse build

on:
  push:
    branches: [` + branch + `]
  schedule:
    # Every four hours: well inside ttl.privileged (24h by default). A host
    # that gets no new bundle for that long stops new sudo.
    - cron: "17 */4 * * *"
  workflow_dispatch:
    inputs:
      mode:
        description: "normal; first-publish for the very first bundle; recover after a lost or broken bundle"
        type: choice
        options: [normal, first-publish, recover]
        default: normal
      recover_above:
        description: "recover only: the highest serial that bunkhouse status shows on any host"
        type: string
        default: ""
` + syncInput + `
# One build at a time. A run that starts while another is in progress waits;
# it is never cancelled half way through a publish.
concurrency:
  group: bunkhouse-build
  cancel-in-progress: false

permissions:
  contents: read

jobs:
  build:
    # Only the accepted policy is built, whatever started the run.
    if: github.ref == 'refs/heads/` + branch + `'
    runs-on: ubuntu-24.04
` + envLine + `    timeout-minutes: 15
    outputs:
      expiry_warning: ${{ steps.build.outputs.expiry_warning }}
    steps:
` + install(version, devSource) + `
` + verify + `      - id: build
        name: Build and publish bundle.json
        env:
          BUNKHOUSE_ANCHOR: ${{ vars.BUNKHOUSE_ANCHOR }}
          BUNKHOUSE_PUBLISH: ${{ vars.BUNKHOUSE_PUBLISH }}
          BUNKHOUSE_BUNDLE_KEY: ${{ secrets.BUNKHOUSE_BUNDLE_KEY }}
          # The build job's deploy key, which alone may push to the
          # publishing repository.
          BUNKHOUSE_PUBLISH_KEY: ${{ secrets.BUNKHOUSE_PUBLISH_KEY }}
          # Empty on push and schedule, so those runs are always normal.
          MODE: ${{ github.event_name == 'workflow_dispatch' && inputs.mode || 'normal' }}
          RECOVER_ABOVE: ${{ github.event_name == 'workflow_dispatch' && inputs.recover_above || '' }}
        run: |
          set -euo pipefail
          args=(--policy . --history git --rev "$GITHUB_SHA" --publish "$BUNKHOUSE_PUBLISH")
          case "$MODE" in
            normal) ;;
            first-publish) args+=(--first-publish) ;;
            recover) args+=(--recover-above "$RECOVER_ABOVE") ;;
            *) echo "unknown mode: $MODE" >&2; exit 2 ;;
          esac
          errfile=$(mktemp)
          trap 'rm -f "$errfile"' EXIT
          rc=0
          bunkhouse build "${args[@]}" 2>"$errfile" || rc=$?
          cat "$errfile" >&2
          if [ "$rc" -ne 0 ]; then exit "$rc"; fi
          if warn=$(grep -m 1 '^warning: the bundle key ' "$errfile"); then
            echo "::warning title=Bundle key expiring::$warn"
            printf 'expiry_warning=%s\n' "$warn" >> "$GITHUB_OUTPUT"
          fi
` + tailscaleJob(envLine, version, devSource) + expiryJob())
}

// The build job's secrets that hold the Tailscale OAuth client, which
// bunkhouse init --tailscale stores, and the variable that names the
// tailnet when it is not the client's own. bunkhouse tailscale sync reads
// them under the same names.
const (
	TailscaleClientIDSecret     = "BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID"
	TailscaleClientSecretSecret = "BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET"
	TailscaleTailnetVariable    = "BUNKHOUSE_TAILSCALE_TAILNET"
)

// tailscaleJob is the build workflow's second job: once the build job has
// published, it puts the Tailscale SSH rules of the commit it built into
// Bunkhouse's block of the tailnet policy file, with the OAuth client in
// the build job's secrets. Without the client it says so in one line and
// installs nothing. It is a job of its own so that its failure shows on the
// run without being the build job's: the bundle stays published, and the
// sync job's wait looks at the build job alone.
func tailscaleJob(envLine, version, devSource string) string {
	const present = "steps.credential.outputs.present == 'true'"
	return `
  tailscale:
    # Keeps Bunkhouse's block of Tailscale SSH rules in the tailnet policy
    # file in step with what the build job just published. A failure here
    # marks the run, and leaves the published bundle as it is.
    needs: build
    runs-on: ubuntu-24.04
` + envLine + `    timeout-minutes: 10
    steps:
      - name: Look for the Tailscale credential
        id: credential
        env:
          CLIENT_ID: ${{ secrets.` + TailscaleClientIDSecret + ` }}
        run: |
          if [ -n "$CLIENT_ID" ]; then
            echo "present=true" >> "$GITHUB_OUTPUT"
          else
            echo "No Tailscale OAuth client in the build job's secrets: the tailnet policy file is left alone (bunkhouse init --tailscale sets one up)."
          fi

` + onlyIf(install(version, devSource), present) + `
      - if: ` + present + `
        name: Sync Tailscale SSH rules
        env:
          BUNKHOUSE_ANCHOR: ${{ vars.BUNKHOUSE_ANCHOR }}
          ` + TailscaleClientIDSecret + `: ${{ secrets.` + TailscaleClientIDSecret + ` }}
          ` + TailscaleClientSecretSecret + `: ${{ secrets.` + TailscaleClientSecretSecret + ` }}
          # Empty for the OAuth client's own tailnet.
          ` + TailscaleTailnetVariable + `: ${{ vars.` + TailscaleTailnetVariable + ` }}
        run: |
          set -uo pipefail
          if ! bunkhouse tailscale sync --policy . --history git --rev "$GITHUB_SHA"; then
            echo "::error title=Tailscale SSH rules::bunkhouse tailscale sync failed or warned; bundle.json is published all the same. The log above says what to fix."
            exit 1
          fi
`
}

// expiryJob is the build workflow's third job: when the build job warns that
// the bundle key is within 14 days of expiring, it opens one issue in the
// policy repository so admins see it before builds stop. It runs only when
// build warned and holds none of the publish environment's secrets.
func expiryJob() string {
	return `
  expiry:
    # Opens one issue when the bundle key is within 14 days of expiring, so
    # admins see it before builds stop. Runs only when build warned, with
    # none of the publish environment's secrets.
    needs: build
    if: needs.build.outputs.expiry_warning != ''
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      issues: write
    steps:
      - name: Open an issue before the bundle key expires
        env:
          GH_TOKEN: ${{ github.token }}
          WARN: ${{ needs.build.outputs.expiry_warning }}
        run: |
          set -euo pipefail
          key=$(printf '%s\n' "$WARN" | sed -n 's/^warning: the bundle key \([^ ]*\) expires at \([^,]*\),.*/\1/p')
          at=$(printf '%s\n' "$WARN" | sed -n 's/^warning: the bundle key \([^ ]*\) expires at \([^,]*\),.*/\2/p')
          day=${at%%T*}
          title="Bundle key ${key:-active} expires on ${day:-soon}"
          titles=$(gh issue list --repo "$GITHUB_REPOSITORY" --state open --limit 100 --json title --jq '.[].title')
          if printf '%s\n' "$titles" | grep -qxF "$title"; then
            echo "An open issue already tracks this: $title"
            exit 0
          fi
          body=$(printf '%s\n\nReplace the bundle key before it expires:\n\n    bunkhouse bundle-key replace\n    bunkhouse sign\n    bunkhouse bundle-key install\n\nRun bunkhouse bundle-key install once the signed change is merged.\n' "$WARN")
          gh issue create --repo "$GITHUB_REPOSITORY" --title "$title" --body "$body"
`
}

// onlyIf gives each step of steps, a job's steps as install writes them,
// the condition cond.
func onlyIf(steps, cond string) string {
	return strings.TrimPrefix(strings.ReplaceAll("\n"+steps, "\n      - ", "\n      - if: "+cond+"\n        "), "\n")
}
