package github

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// tailscaleWorkflow is the part of the build workflow the Tailscale tests
// read.
type tailscaleWorkflow struct {
	Jobs map[string]struct {
		Needs       string `yaml:"needs"`
		If          string `yaml:"if"`
		Environment string `yaml:"environment"`
		Steps       []struct {
			ID   string            `yaml:"id"`
			If   string            `yaml:"if"`
			Name string            `yaml:"name"`
			Uses string            `yaml:"uses"`
			Env  map[string]string `yaml:"env"`
			Run  string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// The tailscale job runs after the build job, in its environment, and
// reads the OAuth client and not the bundle key or the deploy key; the
// build job reads no Tailscale secret. Without the client every step but
// the first is skipped.
func TestTailscaleJob(t *testing.T) {
	for _, env := range []string{Environment, ""} {
		var wf tailscaleWorkflow
		text := buildWorkflow("main", env, "v1.2.3", "", "google")
		if err := yaml.Unmarshal(text, &wf); err != nil {
			t.Fatal(err)
		}
		job, ok := wf.Jobs["tailscale"]
		if !ok || job.Needs != "build" || job.Environment != env || len(job.Steps) != 5 {
			t.Fatalf("environment %q: the job: %+v", env, job)
		}
		if job.Steps[0].ID != "credential" || job.Steps[0].If != "" || job.Steps[0].Env["CLIENT_ID"] != "${{ secrets."+TailscaleClientIDSecret+" }}" {
			t.Errorf("the first step: %+v", job.Steps[0])
		}
		for _, st := range job.Steps[1:] {
			if st.If != "steps.credential.outputs.present == 'true'" {
				t.Errorf("a step that runs without the credential: %+v", st)
			}
		}
		last := job.Steps[4]
		if last.Name != "Sync Tailscale SSH rules" || last.Env[TailscaleClientSecretSecret] != "${{ secrets."+TailscaleClientSecretSecret+" }}" ||
			last.Env[TailscaleTailnetVariable] != "${{ vars."+TailscaleTailnetVariable+" }}" || len(last.Env) != 4 {
			t.Errorf("the sync step: %+v", last)
		}
		for _, st := range job.Steps {
			for _, v := range st.Env {
				if strings.Contains(v, BundleKeySecret) || strings.Contains(v, PublishKeySecret) {
					t.Errorf("the tailscale job reads %s", v)
				}
			}
		}
		for _, st := range wf.Jobs["build"].Steps {
			for _, v := range st.Env {
				if strings.Contains(v, "TAILSCALE") {
					t.Errorf("the build job reads %s", v)
				}
			}
		}
	}
}
