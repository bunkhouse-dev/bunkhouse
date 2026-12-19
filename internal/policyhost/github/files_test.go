package github

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// The workflows are YAML that says what the build and check need: the
// build in the publish environment, on the default branch only, one at a
// time; the check named as the ruleset requires, with no secret.
func TestWorkflows(t *testing.T) {
	var build struct {
		On struct {
			Push struct {
				Branches []string `yaml:"branches"`
			} `yaml:"push"`
			Schedule         []map[string]string `yaml:"schedule"`
			WorkflowDispatch any                 `yaml:"workflow_dispatch"`
			PullRequest      any                 `yaml:"pull_request"`
		} `yaml:"on"`
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress bool   `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			If          string `yaml:"if"`
			Environment string `yaml:"environment"`
			Steps       []struct {
				Env map[string]string `yaml:"env"`
				Run string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(buildWorkflow("trunk", Environment, "v1.2.3", "", ""), &build); err != nil {
		t.Fatal(err)
	}
	job := build.Jobs["build"]
	if len(build.On.Push.Branches) != 1 || build.On.Push.Branches[0] != "trunk" || len(build.On.Schedule) != 1 || build.On.WorkflowDispatch == nil || build.On.PullRequest != nil {
		t.Errorf("triggers: %+v", build.On)
	}
	if build.Concurrency.Group == "" || build.Concurrency.CancelInProgress || build.Permissions["contents"] != "read" || len(build.Permissions) != 1 {
		t.Errorf("concurrency %+v, permissions %v", build.Concurrency, build.Permissions)
	}
	if job.Environment != Environment || job.If != "github.ref == 'refs/heads/trunk'" {
		t.Errorf("job: %+v", job)
	}
	last := job.Steps[len(job.Steps)-1]
	if last.Env["BUNKHOUSE_BUNDLE_KEY"] != "${{ secrets.BUNKHOUSE_BUNDLE_KEY }}" || last.Env["BUNKHOUSE_PUBLISH_KEY"] != "${{ secrets.BUNKHOUSE_PUBLISH_KEY }}" || len(last.Env) != 6 ||
		last.Env["BUNKHOUSE_ANCHOR"] != "${{ vars.BUNKHOUSE_ANCHOR }}" || !strings.Contains(last.Run, "bunkhouse build") {
		t.Errorf("the build step: %+v", last)
	}
	if !strings.Contains(string(buildWorkflow("main", Environment, "v1.2.3", "", "")), "BUNKHOUSE_VERSION: v1.2.3") {
		t.Error("the version is not pinned")
	}

	var check struct {
		On struct {
			PullRequest struct {
				Branches []string `yaml:"branches"`
			} `yaml:"pull_request"`
		} `yaml:"on"`
		Jobs map[string]struct {
			Name        string `yaml:"name"`
			Environment string `yaml:"environment"`
			Steps       []struct {
				Run string            `yaml:"run"`
				Env map[string]string `yaml:"env"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	text := checkWorkflow("trunk", "v1.2.3", "")
	if err := yaml.Unmarshal(text, &check); err != nil {
		t.Fatal(err)
	}
	if check.Jobs["check"].Name != CheckName || check.Jobs["check"].Environment != "" || check.On.PullRequest.Branches[0] != "trunk" {
		t.Errorf("check: %+v", check)
	}
	// The base is the accepted policy: the branch the pull request goes
	// into, named, for a repository init made has no origin/HEAD.
	steps := check.Jobs["check"].Steps
	step := steps[len(steps)-1]
	if step.Run != "bunkhouse check --base-ref origin/trunk" || step.Env["BUNKHOUSE_ANCHOR"] != "${{ vars.BUNKHOUSE_ANCHOR }}" {
		t.Errorf("the check step: %+v", step)
	}
	if strings.Contains(string(text), "secrets.") {
		t.Error("the check job reads a secret")
	}
	for _, text := range [][]byte{text, buildWorkflow("main", Environment, "v1.2.3", "", "")} {
		if strings.Contains(string(text), "GOPRIVATE") || strings.Contains(string(text), DevSourceKeySecret) {
			t.Errorf("a release installs from the source:\n%s", text)
		}
	}
}

// Every action the workflows use is pinned to a full commit SHA, in the
// files init writes and in the packaging template.
func TestActionsPinned(t *testing.T) {
	template, err := os.ReadFile("../../../packaging/github-actions/bunkhouse-build.yml")
	if err != nil {
		t.Fatal(err)
	}
	uses := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`)
	pinned := regexp.MustCompile(`^[\w.-]+/[\w.-]+@[0-9a-f]{40}$`)
	for name, text := range map[string][]byte{
		"build":    buildWorkflow("main", Environment, "v1.2.3", "", ""),
		"check":    checkWorkflow("main", "v1.2.3", ""),
		"sync":     syncWorkflow("main", SyncEnvironment, "v1.2.3", "", "google", SyncWriterApp),
		"template": template,
	} {
		found := uses.FindAllSubmatch(text, -1)
		if len(found) < 2 {
			t.Errorf("%s: %d actions", name, len(found))
		}
		for _, m := range found {
			if !pinned.Match(m[1]) {
				t.Errorf("%s: %s is not pinned to a commit", name, m[1])
			}
		}
	}
}
