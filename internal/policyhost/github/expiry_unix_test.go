//go:build !windows

// This checks the build workflow's bundle-key expiry job and runs its
// shell steps under bash, as GitHub Actions runs them on Linux.

package github

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

type expiryWorkflow struct {
	Jobs map[string]struct {
		Needs       string            `yaml:"needs"`
		If          string            `yaml:"if"`
		Environment string            `yaml:"environment"`
		Outputs     map[string]string `yaml:"outputs"`
		Permissions map[string]string `yaml:"permissions"`
		Steps       []struct {
			ID   string            `yaml:"id"`
			Name string            `yaml:"name"`
			Env  map[string]string `yaml:"env"`
			Run  string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func TestExpiryJob(t *testing.T) {
	template, err := os.ReadFile("../../../packaging/github-actions/bunkhouse-build.yml")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string][]byte{
		"generated": buildWorkflow("main", Environment, "v1.2.3", "", ""),
		"template":  template,
	} {
		var wf expiryWorkflow
		if err := yaml.Unmarshal(text, &wf); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		build := wf.Jobs["build"]
		if build.Outputs["expiry_warning"] != "${{ steps.build.outputs.expiry_warning }}" {
			t.Errorf("%s: build outputs: %v", name, build.Outputs)
		}
		last := build.Steps[len(build.Steps)-1]
		if last.ID != "build" || strings.Contains(last.Run, "${{") {
			t.Errorf("%s: build step: %+v", name, last)
		}
		job, ok := wf.Jobs["expiry"]
		if !ok || job.Needs != "build" || job.If != "needs.build.outputs.expiry_warning != ''" ||
			job.Environment != "" || job.Permissions["issues"] != "write" || len(job.Permissions) != 1 || len(job.Steps) != 1 {
			t.Fatalf("%s: expiry job: %+v", name, job)
		}
		st := job.Steps[0]
		if st.Env["GH_TOKEN"] != "${{ github.token }}" || st.Env["WARN"] != "${{ needs.build.outputs.expiry_warning }}" || strings.Contains(st.Run, "${{") {
			t.Errorf("%s: expiry step: %+v", name, st)
		}
		for _, v := range st.Env {
			if strings.Contains(v, "secrets.") {
				t.Errorf("%s: expiry job reads a secret: %s", name, v)
			}
		}
	}
}

func TestExpirySteps(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	var wf expiryWorkflow
	if err := yaml.Unmarshal(buildWorkflow("main", Environment, "v1.2.3", "", ""), &wf); err != nil {
		t.Fatal(err)
	}
	buildRun := wf.Jobs["build"].Steps[len(wf.Jobs["build"].Steps)-1].Run
	expiryRun := wf.Jobs["expiry"].Steps[0].Run
	const warning = "warning: the bundle key build-2026-12 expires at 2027-03-17T10:00:00Z, in 12 days. After that no bundle is published: admins add a new key to admins.yaml and sign, then the build job gets the new key."

	for _, c := range []struct {
		name   string
		script string
		wantOK bool
		wantW  bool
	}{
		{"quiet", "echo published\n", true, false},
		{"expiring", "echo '" + warning + "' >&2\necho published\n", true, true},
		{"failed", "echo 'boom' >&2\nexit 1\n", false, false},
	} {
		t.Run("build/"+c.name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "output")
			bin := standIns(t, map[string]string{"bunkhouse": c.script})
			cmd := exec.Command("bash", "-c", buildRun)
			cmd.Env = []string{
				"PATH=" + bin + ":/usr/bin:/bin",
				"GITHUB_SHA=abc123",
				"BUNKHOUSE_PUBLISH=dir:/tmp/out",
				"MODE=normal",
				"RECOVER_ABOVE=",
				"GITHUB_OUTPUT=" + output,
			}
			b, err := cmd.CombinedOutput()
			if (err == nil) != c.wantOK {
				t.Fatalf("%v\n%s", err, b)
			}
			got, _ := os.ReadFile(output)
			if c.wantW {
				if string(got) != "expiry_warning="+warning+"\n" {
					t.Errorf("GITHUB_OUTPUT = %q", got)
				}
				if !strings.Contains(string(b), "::warning title=Bundle key expiring::"+warning) {
					t.Errorf("no warning annotation:\n%s", b)
				}
			} else if len(got) != 0 {
				t.Errorf("unexpected GITHUB_OUTPUT = %q", got)
			}
		})
	}

	const wantTitle = "Bundle key build-2026-12 expires on 2027-03-17"
	for _, c := range []struct {
		name       string
		openTitles string
		wantCreate bool
	}{
		{"opens issue", "", true},
		{"other open issue", "Something else\n", true},
		{"already open", "Something else\n" + wantTitle + "\n", false},
	} {
		t.Run("expiry/"+c.name, func(t *testing.T) {
			dir := t.TempDir()
			created := filepath.Join(dir, "created")
			ghScript := `
if [ "$1" = "issue" ] && [ "$2" = "list" ]; then
  printf '%s' "$OPEN_TITLES"
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "create" ]; then
  printf '%s\n' "$@" > ` + created + `
  exit 0
fi
exit 99
`
			bin := standIns(t, map[string]string{"gh": ghScript})
			cmd := exec.Command("bash", "-c", expiryRun)
			cmd.Env = []string{
				"PATH=" + bin + ":/usr/bin:/bin",
				"GITHUB_REPOSITORY=acme/policy",
				"WARN=" + warning,
				"OPEN_TITLES=" + c.openTitles,
			}
			b, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, b)
			}
			argsBytes, err := os.ReadFile(created)
			if !c.wantCreate {
				if err == nil {
					t.Errorf("opened a duplicate issue:\n%s", argsBytes)
				}
				return
			}
			if err != nil {
				t.Fatalf("did not create an issue: %v\n%s", err, b)
			}
			got := string(argsBytes)
			for _, want := range []string{"acme/policy", wantTitle, warning, "bunkhouse bundle-key replace", "bunkhouse sign", "bunkhouse bundle-key install"} {
				if !strings.Contains(got, want) {
					t.Errorf("gh issue create missing %q:\n%s", want, got)
				}
			}
		})
	}
}
