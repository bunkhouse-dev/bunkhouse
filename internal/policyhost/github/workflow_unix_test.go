//go:build !windows

// These run the workflows' shell steps under sh and bash, as GitHub
// Actions runs them on Linux.

package github

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/githubkeys"
	"go.yaml.in/yaml/v4"
)

// standIns writes stand-in commands into a new directory, for PATH.
func standIns(t *testing.T, cmds map[string]string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, script := range cmds {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// The sync step runs bunkhouse sync with the writer, the wait, pushing,
// and with --confirm-removals only when given; a Google key file is
// written for the run alone, readable by the job alone, and the key is not
// left in the environment.
func TestSyncStep(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	wf := parseSync(t, syncWorkflow("main", SyncEnvironment, "v1.2.3", "", "google", SyncWriterApp))
	_, run := wf.step("sync", "Sync people and groups")
	for _, c := range []struct {
		name, key, confirm string
		want               []string
	}{
		{"scheduled with a key file", `{"type": "service_account"}`, "", []string{"args: sync --policy . --push --writer github-app --wait bash RT/bunkhouse-sync-wait\n", "file: RT/google-key.json\n", `key: {"type": "service_account"}`, "mode: 600\n", "env key: \n"}},
		{"by hand with workload identity", "", "sarah,sam", []string{"args: sync --policy . --push --writer github-app --wait bash RT/bunkhouse-sync-wait --confirm-removals sarah,sam\n", "file: \n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "out")
			bin := standIns(t, map[string]string{"bunkhouse": `{ echo "args: $*"; echo "file: $BUNKHOUSE_GOOGLE_KEY_FILE"; echo "env key: $` + GoogleKeySecret + `"
  if [ -n "$BUNKHOUSE_GOOGLE_KEY_FILE" ]; then echo "key: $(cat "$BUNKHOUSE_GOOGLE_KEY_FILE")"; stat -c 'mode: %a' "$BUNKHOUSE_GOOGLE_KEY_FILE"; fi; } > ` + out + "\n"})
			cmd := exec.Command("bash", "-c", run)
			cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "RUNNER_TEMP=" + dir, GoogleKeySecret + "=" + c.key, "CONFIRM=" + c.confirm}
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("the step: %v\n%s", err, b)
			}
			got, _ := os.ReadFile(out)
			text := strings.ReplaceAll(string(got), dir, "RT")
			for _, want := range c.want {
				if !strings.Contains(text, want) {
					t.Errorf("bunkhouse was given, lacking %q:\n%s", want, text)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "google-key.json")); err == nil {
				t.Error("the key file is left behind")
			}
		})
	}
}

// The wait succeeds once a build of the phase-one commit, or of a commit
// after it, has succeeded, as GitHub's compare says, and keeps waiting
// while the builds that succeeded are older.
func TestSyncWait(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	wf := parseSync(t, syncWorkflow("main", SyncEnvironment, "v1.2.3", "", "microsoft", SyncWriterApp))
	_, write := wf.step("sync", "Write the wait for publication")
	temp := t.TempDir()
	cmd := exec.Command("bash", "-c", write)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "RUNNER_TEMP=" + temp}
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("writing the wait: %v\n%s", err, b)
	}
	// The commits in order: before, phase one, after. compare says
	// identical or ahead for phase one and after, behind for before.
	status := map[string]string{"before": "behind", "phase1": "identical", "after": "ahead"}
	// Each run is ID:CONCLUSION:SHA, as the wait asks gh to list them; a
	// failed run's build job succeeded when its ID starts with "tail" (its
	// tailscale job failed after the publish).
	for _, c := range []struct {
		name  string
		built []string
		ok    bool
	}{
		{"the commit", []string{"1:success:before", "2:success:phase1"}, true},
		{"a later commit", []string{"3:success:after"}, true},
		{"only older commits", []string{"1:success:before"}, false},
		{"none", nil, false},
		{"published, then the tailscale job failed", []string{"tail4:failure:phase1"}, true},
		{"the build job failed", []string{"5:failure:after"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := filepath.Join(t.TempDir(), "calls")
			var cases strings.Builder
			for sha, st := range status {
				fmt.Fprintf(&cases, "    *...%s) echo %s ;;\n", sha, st)
			}
			bin := standIns(t, map[string]string{
				"gh": `echo "$*" >> ` + calls + `
case "$1 $2" in
  "run list") printf '%s\n' ` + strings.Join(c.built, " ") + ` ;;
  "run view") case "$3" in tail*) echo success ;; *) echo failure ;; esac ;;
  api*) case "$2" in
` + cases.String() + `  esac ;;
esac
`,
				"sleep": `n=$(grep -c '^run list' < ` + calls + `); [ "$n" -lt 3 ]` + "\n",
			})
			cmd := exec.Command("bash", filepath.Join(temp, "bunkhouse-sync-wait"))
			cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "BUNKHOUSE_SYNC_COMMIT=phase1", "GH_REPO=tim/policy", "HOME=" + t.TempDir()}
			b, err := cmd.CombinedOutput()
			if (err == nil) != c.ok {
				t.Fatalf("the wait: %v\n%s", err, b)
			}
			got, _ := os.ReadFile(calls)
			if !strings.Contains(string(got), "run list --workflow bunkhouse-build.yml --branch main") {
				t.Errorf("gh was run with: %s", got)
			}
			if len(c.built) > 0 && !strings.Contains(string(got), "api repos/tim/policy/compare/phase1...") {
				t.Errorf("gh compared nothing: %s", got)
			}
			if !c.ok && strings.Count(string(got), "run list") != 3 {
				t.Errorf("gh listed runs %d times; want 3 before the stand-in sleep stopped it", strings.Count(string(got), "run list"))
			}
		})
	}
}

// The build workflow, with an identity provider, checks what the sync job
// changed before it builds: after a push, the sync job's commits since the
// one before, and every one when its app pushed; after the sync job's
// dispatch, its commits since the base it gives.
func TestBuildVerifiesSync(t *testing.T) {
	plain := string(buildWorkflow("main", Environment, "v1.2.3", "", ""))
	if strings.Contains(plain, "sync_base") || strings.Contains(plain, "bunkhouse sync") {
		t.Errorf("without a directory:\n%s", plain)
	}
	text := buildWorkflow("main", Environment, "v1.2.3", "", "google")
	wf := parseWorkflow(t, text, "build")
	if wf.On.WorkflowDispatch.Inputs["sync_base"] == nil {
		t.Errorf("inputs: %v", wf.On.WorkflowDispatch.Inputs)
	}
	steps := wf.Jobs["build"].Steps
	verify, build := -1, -1
	for i, st := range steps {
		switch st.Name {
		case "Check what the sync job changed":
			verify = i
		case "Build and publish bundle.json":
			build = i
		}
	}
	if verify < 0 || build < 0 || verify > build {
		t.Fatalf("the steps: verify %d, build %d", verify, build)
	}
	env, run := steps[verify].Env, steps[verify].Run
	if env["SYNC_BOT"] != "${{ vars."+SyncAppBotVariable+" }}" || env["BEFORE"] != "${{ github.event.before }}" || strings.Contains(run, "${{") {
		t.Errorf("the step: %v\n%s", env, run)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	for _, c := range []struct {
		name, event, actor, bot, base, want string
	}{
		{"the app's push", "push", "bunkhouse-sync-tim[bot]", "bunkhouse-sync-tim[bot]", "", "sync --policy . --verify b4 --all"},
		{"another push", "push", "tim", "bunkhouse-sync-tim[bot]", "", "sync --policy . --verify b4"},
		{"a push without an app", "push", "github-actions[bot]", "", "", "sync --policy . --verify b4"},
		{"the sync job's dispatch", "workflow_dispatch", "github-actions[bot]", "", "base1", "sync --policy . --verify base1"},
		{"a dispatch by hand", "workflow_dispatch", "tim", "", "", ""},
		{"the schedule", "schedule", "tim", "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			bin := standIns(t, map[string]string{"bunkhouse": `echo "$*" >> ` + out + "\n"})
			cmd := exec.Command("bash", "-c", run)
			cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "EVENT=" + c.event, "BEFORE=b4", "ACTOR=" + c.actor, "SYNC_BOT=" + c.bot, "SYNC_BASE=" + c.base}
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("the step: %v\n%s", err, b)
			}
			got, _ := os.ReadFile(out)
			if strings.TrimSpace(string(got)) != c.want {
				t.Errorf("bunkhouse was run with %q; want %q", got, c.want)
			}
		})
	}
}

// A development build installs from its private source: both jobs fetch
// it over SSH with the deploy key there, a repository secret, accepting
// GitHub's pinned host keys only; the check job gets none of the build
// job's secrets. Each job's step runs here with a stand-in for go, which
// shows what git would be given.
func TestDevSourceInstall(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	check := checkWorkflow("main", "main", "acme/bunkhouse-fork")
	for _, secret := range []string{BundleKeySecret, PublishKeySecret} {
		if strings.Contains(string(check), secret) {
			t.Errorf("the check job reads %s", secret)
		}
	}
	for job, text := range map[string][]byte{
		"build": buildWorkflow("main", Environment, "main", "acme/bunkhouse-fork", ""),
		"check": check,
	} {
		t.Run(job, func(t *testing.T) { devInstallRuns(t, job, text) })
	}
}

// devInstallRuns runs the install step of a job of workflow, with a
// stand-in for go.
func devInstallRuns(t *testing.T, job string, workflow []byte) {
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string            `yaml:"name"`
				Env  map[string]string `yaml:"env"`
				Run  string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(workflow, &wf); err != nil {
		t.Fatal(err)
	}
	var env map[string]string
	var script string
	for _, st := range wf.Jobs[job].Steps {
		if strings.HasPrefix(st.Name, "Install bunkhouse") {
			env, script = st.Env, st.Run
		}
	}
	if env["GOPRIVATE"] != ModulePath || env["BUNKHOUSE_DEV_SOURCE_KEY"] != "${{ secrets.BUNKHOUSE_DEV_SOURCE_KEY }}" || env["BUNKHOUSE_VERSION"] != "main" {
		t.Fatalf("the install step's environment: %v", env)
	}
	if strings.Contains(script, "set -x") || strings.Contains(script, "echo \"$BUNKHOUSE_DEV_SOURCE_KEY") {
		t.Error("the step could print the key")
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	os.MkdirAll(bin, 0o755)
	out := filepath.Join(dir, "out")
	fakeGo := "#!/bin/sh\n" +
		"{ echo \"args: $*\"; echo \"ssh: $GIT_SSH_COMMAND\"; echo \"config: $GIT_CONFIG_COUNT $GIT_CONFIG_KEY_0=$GIT_CONFIG_VALUE_0\"\n" +
		"  dir=${GIT_SSH_COMMAND#ssh -i }; dir=${dir%%/key *}; echo \"key: $(cat \"$dir/key\")\"; stat -c 'mode: %a' \"$dir/key\"; cat \"$dir/known_hosts\"; } > " + out + "\n"
	os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGo), 0o755)
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "RUNNER_TEMP=" + dir, "BUNKHOUSE_VERSION=main", "BUNKHOUSE_DEV_SOURCE_KEY=the key"}
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the step: %v\n%s", err, b)
	}
	got, _ := os.ReadFile(out)
	text := string(got)
	for _, want := range []string{
		"args: install " + ModulePath + "/cmd/bunkhouse@main\n",
		"-o IdentitiesOnly=yes", "-o StrictHostKeyChecking=yes", "-o UserKnownHostsFile=",
		"config: 1 url.ssh://git@github.com/acme/bunkhouse-fork.insteadOf=https://github.com/" + ModuleRepo + "\n",
		"key: the key\n", "mode: 600\n",
		string(githubkeys.KnownHosts()),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("what go was given lacks %q:\n%s", want, text)
		}
	}
	// The key is gone once the step ends.
	if left, _ := filepath.Glob(filepath.Join(dir, "tmp.*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}
