package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/signing/sshsig"
)

// A setup made by an init from before development builds had a source: its
// settings name none, its workflows install bunkhouse from main through the
// module proxy, and the private source holds no deploy key for the jobs.
// This development build's --check reports the workflows and the key;
// --repair makes the key, brings the workflows up to date with a pull
// request where a ruleset reviews changes, or a commit to main where none
// does, and starts the first build again once main has them.
func TestOutdatedSetup(t *testing.T) {
	for _, ruleset := range []bool{true, false} {
		name := "ruleset"
		if !ruleset {
			name = "no ruleset"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
			dir := filepath.Join(w.root, "policy")
			args := []string{"--yes", "--admin", "tim=" + pub, "--dir", dir}
			if !ruleset {
				w.gh.Plans["tim"] = "free"
				args = append(args, "--allow-unprotected")
			}
			r := w.must(w.run(false, "", args...))
			rp := w.gh.Repo("tim", "bunkhouse-policy")
			bare := w.gh.GitDirs["tim/bunkhouse-policy"]
			if len(rp.Dispatches) != 1 {
				t.Fatalf("init started %d builds", len(rp.Dispatches))
			}

			// The older init's settings, workflows and keys.
			path := filepath.Join(w.config(), "bunkhouse", "setup", anchorRE.FindString(r.stdout)[5:19]+".json")
			var raw map[string]any
			if err := json.Unmarshal(mustRead(t, path), &raw); err != nil {
				t.Fatal(err)
			}
			delete(raw["github"].(map[string]any), "dev_source")
			data, _ := json.MarshalIndent(raw, "", "  ")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			old, err := github.New(github.Config{Token: "old", Owner: "tim", Repo: "bunkhouse-policy", PublishRepo: "bunkhouse-bundles", NoRuleset: !ruleset,
				Settings: policyhost.Settings{Branch: "main", BunkhouseVersion: "main"}})
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{github.BuildWorkflow, github.CheckWorkflow} {
				if strings.Contains(string(old.Files()[p]), "GOPRIVATE") {
					t.Fatalf("the old %s installs from the source", p)
				}
				if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(p)), old.Files()[p], 0o644); err != nil {
					t.Fatal(err)
				}
			}
			w.git(dir, "commit", "--quiet", "--all", "--message", "The workflows of an older init")
			w.git(dir, "push", "--quiet", "origin", "main")
			w.gh.Lock()
			w.gh.Repos["bunkhouse-dev/bunkhouse"].DeployKeys = nil
			delete(rp.Secrets.Secrets, github.DevSourceKeySecret)
			w.gh.Unlock()

			// --check reports each, and writes nothing.
			r = w.run(false, "", "--check")
			for _, want := range []string{
				"its source bunkhouse-dev/bunkhouse is private",
				"the build workflow (" + github.BuildWorkflow + ") on main is out of date",
				"the check workflow (" + github.CheckWorkflow + ") on main is out of date",
				"no deploy key on bunkhouse-dev/bunkhouse",
			} {
				if r.code != 1 || !strings.Contains(r.stdout, want) {
					t.Errorf("check lacks %q: %s", want, r)
				}
			}
			if strings.Contains(r.stdout, "CODEOWNERS") || strings.Contains(string(mustRead(t, path)), "dev_source") {
				t.Errorf("check reported CODEOWNERS or wrote the settings: %s", r)
			}

			// --repair: the key on the source, and the settings name it.
			r = w.run(false, "", "--repair", "--yes")
			if keys := w.gh.DeployKeysOf("bunkhouse-dev", "bunkhouse"); len(keys) != 1 || !keys[0].ReadOnly {
				t.Errorf("the source's deploy keys: %+v", keys)
			}
			if _, ok := w.gh.Open("tim", "bunkhouse-policy", "", github.DevSourceKeySecret); !ok {
				t.Error("no " + github.DevSourceKeySecret)
			}
			if !strings.Contains(string(mustRead(t, path)), `"dev_source": "bunkhouse-dev/bunkhouse"`) {
				t.Errorf("the settings:\n%s", mustRead(t, path))
			}
			if got := w.git(dir, "branch", "--show-current"); got != "main" {
				t.Errorf("the working copy is on %q", got)
			}
			onMain := func() string { return w.git(bare, "show", "main:"+github.BuildWorkflow) }

			if ruleset {
				// A pull request; the first build waits for its merge.
				if r.code != 1 || len(rp.Pulls) != 1 || rp.Pulls[0].Head != "bunkhouse/"+repairSlug || rp.Pulls[0].Base != "main" ||
					!strings.Contains(r.stdout, "Pushed bunkhouse/"+repairSlug+" and proposed it: http") ||
					!strings.Contains(r.stdout, "once main holds this bunkhouse's, as the pull request brings them, run bunkhouse init --repair again") || len(rp.Dispatches) != 1 || strings.Contains(onMain(), "GOPRIVATE") {
					t.Fatalf("repair with a ruleset: %d pulls, %d dispatches: %s", len(rp.Pulls), len(rp.Dispatches), r)
				}
				if got := w.git(bare, "show", "bunkhouse/"+repairSlug+":"+github.BuildWorkflow); !strings.Contains(got, "GOPRIVATE") {
					t.Errorf("the pull request's build workflow:\n%s", got)
				}
				// Again before the merge: the same pull request.
				r = w.run(false, "", "--repair", "--yes")
				if len(rp.Pulls) != 1 || !strings.Contains(r.stdout, "up to date is open: http") || len(rp.Dispatches) != 1 {
					t.Errorf("repair again: %d pulls: %s", len(rp.Pulls), r)
				}
				// Merged: --repair starts the first build.
				w.git(bare, "update-ref", "refs/heads/main", "refs/heads/bunkhouse/"+repairSlug)
				r = w.must(w.run(false, "", "--repair", "--yes"))
			} else if !strings.Contains(r.stdout, "main has no ruleset, so --repair commits the build workflow and the check workflow, as this bunkhouse writes them, to it directly") ||
				!strings.Contains(r.stdout, "Committed and pushed to main.") || len(rp.Pulls) != 0 {
				t.Errorf("repair without a ruleset: %s", r)
			}
			_, end, _ := strings.Cut(r.stdout, "After repair:")
			if r.code != 0 || !strings.Contains(r.stdout, "Started the first build") || len(rp.Dispatches) != 2 || end == "" || strings.Contains(end, "- Drift") || !strings.Contains(onMain(), "GOPRIVATE") {
				t.Errorf("the end of repair: %d dispatches: %s", len(rp.Dispatches), r)
			}
			if r := w.must(w.run(false, "", "--check")); strings.Contains(r.stdout, "- Drift") || strings.Contains(r.stdout, "private, or not one") {
				t.Errorf("check after repair: %s", r)
			}
		})
	}
}
