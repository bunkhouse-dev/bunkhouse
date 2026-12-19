package setup

import (
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/tailscale"
	"bunkhouse.io/internal/tailscale/tailnet/tsapi/faketailscale"
)

// The workflow passes the secrets to bunkhouse tailscale sync under the
// names it reads.
func TestTailscaleNames(t *testing.T) {
	if github.TailscaleClientIDSecret != tailscale.EnvOAuthClientID || github.TailscaleClientSecretSecret != tailscale.EnvOAuthClientSecret || github.TailscaleTailnetVariable != tailscale.EnvTailnet {
		t.Error("the build workflow and bunkhouse tailscale sync name the credential differently")
	}
}

// init --tailscale checks the OAuth client against the tailnet and stores
// it as the build job's secrets.
func TestInitTailscale(t *testing.T) {
	w := newWorld(t)
	ts := faketailscale.New(t, "{\"ssh\": []}")
	w.tailscaleAPI = ts.URL
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	w.must(w.run(false, "", "--yes", "--admin", "tim="+pub, "--dir", filepath.Join(w.root, "tim", "policy")))

	if r := w.run(false, "", "--tailscale", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "set BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID and BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET") {
		t.Errorf("no client: %s", r)
	}
	if r := w.run(false, "", "--tailscale", "--check"); r.code == 0 || !strings.Contains(r.stderr, "four modes") {
		t.Errorf("two modes: %s", r)
	}

	w.env[tailscale.EnvOAuthClientID] = faketailscale.ClientID
	w.env[tailscale.EnvOAuthClientSecret] = "wrong"
	if r := w.run(false, "", "--tailscale", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "does not read the tailnet policy file, so nothing was stored") {
		t.Errorf("a wrong secret: %s", r)
	}
	if _, ok := w.gh.Open("tim", "bunkhouse-policy", github.Environment, github.TailscaleClientIDSecret); ok {
		t.Fatal("stored a client that does not work")
	}

	w.env[tailscale.EnvOAuthClientSecret] = faketailscale.ClientSecret
	if r := w.run(false, "", "--tailscale"); r.code == 0 || !strings.Contains(r.stderr, "give --yes") {
		t.Errorf("not asked: %s", r)
	}
	if r := w.run(true, "n\n", "--tailscale"); r.code == 0 || !strings.Contains(r.stderr, "nothing stored") {
		t.Errorf("declined: %s", r)
	}
	r := w.must(w.run(true, "y\n", "--tailscale"))
	for name, want := range map[string]string{github.TailscaleClientIDSecret: faketailscale.ClientID, github.TailscaleClientSecretSecret: faketailscale.ClientSecret} {
		if got, ok := w.gh.Open("tim", "bunkhouse-policy", github.Environment, name); !ok || string(got) != want {
			t.Errorf("%s: %q %v", name, got, ok)
		}
	}
	for _, want := range []string{
		"The OAuth client reads the policy file of its own tailnet.",
		"change every rule of the tailnet",
		"has no Bunkhouse block yet, and the build job does not add one: run bunkhouse tailscale sync once by hand",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, r)
		}
	}
	if strings.Contains(r.stdout, "--repair") {
		t.Errorf("the workflow init wrote is called out of date:\n%s", r)
	}
	if strings.Contains(r.stdout+r.stderr, faketailscale.ClientSecret) {
		t.Errorf("the secret is printed:\n%s", r)
	}
}
