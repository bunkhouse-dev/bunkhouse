package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/usernames"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/signing/sshsig"
)

// With an identity provider, init writes sync.yaml and the starter
// usernames.go, and adds nobody by hand: the sync job adds people.
func TestDirectory(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"google", []string{"--directory", "google", "--domain", "example.com"}, "provider: google\ndomain: example.com\n"},
		{"microsoft", []string{"--directory", "microsoft", "--tenant", "0F3E5C1A-1234-4ABC-9DEF-0123456789AB"}, "provider: microsoft\ntenant: \"0f3e5c1a-1234-4abc-9def-0123456789ab\"\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
			dir := filepath.Join(w.root, "policy")
			r := w.must(w.run(false, "", append([]string{"--yes", "--host", "dir", "--admin", "tim=" + pub, "--dir", dir}, c.args...)...))
			if !strings.Contains(r.stdout, "The sync job adds you as a person") {
				t.Errorf("output:\n%s", r.stdout)
			}
			syncYAML, _ := os.ReadFile(filepath.Join(dir, "sync.yaml"))
			if !strings.Contains(string(syncYAML), c.want) || !strings.Contains(string(syncYAML), "\"bh-*\"") {
				t.Errorf("sync.yaml:\n%s", syncYAML)
			}
			if err := names.Group("bh-dev"); err != nil {
				t.Errorf("starter include pattern must allow valid group names: %v", err)
			}
			if got, _ := os.ReadFile(filepath.Join(dir, "usernames.go")); string(got) != string(usernames.Starter) {
				t.Error("usernames.go is not the starter rule")
			}
			src, err := dirsource.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			p, findings := load.Load(src)
			findings = append(findings, check.All(p, time.Now())...)
			if load.Blocked(findings) || p.Sync == nil || len(p.People) != 0 {
				t.Errorf("the tree: sync %v, %d people, %v", p.Sync, len(p.People), findings)
			}
		})
	}
}

func TestDirectoryRefusals(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--directory", "google"}, "needs --domain"},
		{[]string{"--directory", "microsoft"}, "--tenant"},
		{[]string{"--directory", "microsoft", "--tenant", "example.com"}, "not a tenant ID"},
		{[]string{"--directory", "okta"}, "none, google or microsoft"},
		{[]string{"--tenant", "0f3e5c1a-1234-4abc-9def-0123456789ab"}, "--tenant is for --directory microsoft"},
	} {
		w := newWorld(t)
		pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
		r := w.run(false, "", append([]string{"--yes", "--host", "dir", "--admin", "tim=" + pub, "--dir", filepath.Join(w.root, "policy")}, c.args...)...)
		if r.code == 0 || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: %s", c.args, r)
		}
	}
}

// On GitHub with a ruleset, a directory gets the sync workflow, its
// environment, and a GitHub App of its own made in the browser: installed
// on the policy repository alone, the one actor the ruleset lets bypass it,
// beside a ruleset that keeps main. No deploy key writes to the policy.
func TestDirectoryGitHub(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	r := w.must(w.run(false, "", "--yes", "--admin", "tim="+pub, "--dir", dir, "--directory", "microsoft", "--tenant", "0f3e5c1a-1234-4abc-9def-0123456789ab"))
	if !strings.Contains(r.stdout+r.stderr, "Two steps in your browser") || !strings.Contains(r.stdout+r.stderr, "Made the sync job's GitHub App") {
		t.Errorf("output:\n%s", r)
	}
	workflow := string(mustRead(t, filepath.Join(dir, github.SyncWorkflow)))
	if !strings.Contains(workflow, "BUNKHOUSE_MICROSOFT_CLIENT_ID") || !strings.Contains(workflow, "environment: "+github.SyncEnvironment) || !strings.Contains(workflow, "--writer "+github.SyncWriterApp) {
		t.Errorf("the workflow:\n%s", workflow)
	}
	if build := string(mustRead(t, filepath.Join(dir, github.BuildWorkflow))); !strings.Contains(build, "Check what the sync job changed") {
		t.Errorf("the build workflow does not check the sync job:\n%s", build)
	}
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	for _, k := range rp.DeployKeys {
		if !k.ReadOnly {
			t.Errorf("a write key %q on the policy repository", k.Title)
		}
	}
	if rp.Variables[github.SyncAppIDVariable] == "" || rp.Variables[github.SyncAppBotVariable] == "" {
		t.Errorf("variables: %v", rp.Variables)
	}
	if _, ok := w.gh.Open("tim", "bunkhouse-policy", github.SyncEnvironment, github.SyncAppKeySecret); !ok {
		t.Error("no app key in the sync environment")
	}
	// Nothing is published in the fake; nothing about the sync job drifts.
	if r := w.run(false, "", "--check"); strings.Contains(r.stdout, "sync") || strings.Contains(r.stdout, "bypass") || strings.Contains(r.stdout, github.KeepRulesetName) {
		t.Errorf("check:\n%s", r.stdout)
	}
}

// On GitHub Free, without a ruleset, the sync job pushes with its own
// token: no app, nothing stored to write with.
func TestDirectoryGitHubFree(t *testing.T) {
	w := newWorld(t)
	w.gh.Plans["tim"] = "free"
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--allow-unprotected", "--admin", "tim="+pub, "--dir", dir, "--directory", "google", "--domain", "example.com"))
	workflow := string(mustRead(t, filepath.Join(dir, github.SyncWorkflow)))
	if !strings.Contains(workflow, "--writer "+github.SyncWriterToken) || !strings.Contains(workflow, "contents: write") {
		t.Errorf("the workflow:\n%s", workflow)
	}
	if len(w.gh.Apps) != 0 || w.gh.Repo("tim", "bunkhouse-policy").Variables[github.SyncAppIDVariable] != "" {
		t.Error("an app was made")
	}
}
