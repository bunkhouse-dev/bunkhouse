//go:build !windows

// This runs the tailscale job's shell steps under bash, as GitHub Actions
// runs them on Linux.

package github

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// The steps' scripts: one line and no output without the client; the sync
// with the commit built, and a failure that fails the job with an error
// annotation.
func TestTailscaleSteps(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	var wf tailscaleWorkflow
	if err := yaml.Unmarshal(buildWorkflow("main", Environment, "v1.2.3", "", ""), &wf); err != nil {
		t.Fatal(err)
	}
	steps := wf.Jobs["tailscale"].Steps

	for _, id := range []string{"", "k123CNTRL"} {
		dir := t.TempDir()
		output := filepath.Join(dir, "output")
		cmd := exec.Command("bash", "-c", steps[0].Run)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "CLIENT_ID=" + id, "GITHUB_OUTPUT=" + output}
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		got, _ := os.ReadFile(output)
		if id == "" && (string(got) != "" || strings.Count(string(b), "\n") != 1 || !strings.Contains(string(b), "bunkhouse init --tailscale")) {
			t.Errorf("without the client: output %q, log %q", got, b)
		}
		if id != "" && string(got) != "present=true\n" {
			t.Errorf("with the client: output %q", got)
		}
	}

	for _, c := range []struct {
		name string
		exit string
		ok   bool
	}{{"in step", "0", true}, {"failed", "1", false}} {
		t.Run(c.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "args")
			bin := standIns(t, map[string]string{"bunkhouse": `echo "$*" > ` + out + "\nexit " + c.exit + "\n"})
			cmd := exec.Command("bash", "-c", steps[4].Run)
			cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "GITHUB_SHA=abc123"}
			b, err := cmd.CombinedOutput()
			if (err == nil) != c.ok {
				t.Fatalf("%v\n%s", err, b)
			}
			args, _ := os.ReadFile(out)
			if string(args) != "tailscale sync --policy . --history git --rev abc123\n" {
				t.Errorf("bunkhouse was given %q", args)
			}
			if !c.ok && !strings.HasPrefix(string(b), "::error title=Tailscale SSH rules::") {
				t.Errorf("no error annotation: %s", b)
			}
		})
	}
}
