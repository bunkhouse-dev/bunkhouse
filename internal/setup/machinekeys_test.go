package setup

import (
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"bunkhouse.io/internal/policyhost/github/fakegithub"
)

// Any admin accepts or removes a machine whole, from a clone where init's
// settings are not: here tim on a second laptop. The machine's deploy key
// goes on, or comes off, the repository that the build job of the clone's
// origin publishes to, with the person's own token. A key that cannot be
// found stops the command before anything is signed; one that cannot be
// taken off after the removal is written exits 1 and says what to run.
func TestMachineKeysWithoutSettings(t *testing.T) {
	w := newWorld(t)
	const gpu1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-1"
	const gpu2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNy7/mbQV0xwToBMyXR4qhK1BHwlappNDmGLf6Kssr2 bunkhouse gpu-2"
	dir := enrolledOnGitHub(w, gpu1)
	// The anchor tim configured on his first laptop, given on the second.
	org, err := orgOf(dir)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := configuredAnchor(w.deps(false), org)
	if err != nil || anchor == "" {
		t.Fatalf("tim's anchor %q: %v", anchor, err)
	}
	t.Setenv("BUNKHOUSE_ANCHOR", anchor)
	//lint:ignore SA1019 C1: a machine's age recipient is classic X25519
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	entry := strings.Replace(machineEntry("gpu-2", "gpu-2", gpu2), ageRecipient, id.Recipient().String(), 1)
	timPub := filepath.Join(w.root, "tim", "home", ".ssh", "id_ed25519.pub")
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]

	w.person = "laptop-2"
	clone := filepath.Join(w.root, "laptop-2", "policy")
	w.git(w.root, "clone", "--quiet", bare, clone)
	const origin = "git@github.com:tim/bunkhouse-policy.git"
	w.git(clone, "remote", "set-url", "origin", origin)
	w.git(clone, "config", "url."+bare+".insteadOf", origin)

	// No token: nothing is signed or pushed.
	w.env["GITHUB_TOKEN"] = ""
	if r := w.command(clone, entry, "machine", "accept", "--key", timPub, "--yes"); r.code == 0 ||
		!strings.Contains(r.stderr, "letting gpu-2's key read the bundle") || strings.Contains(r.stdout, "is signed") {
		t.Errorf("accept without a token: %s", r)
	}
	if branches := w.git(bare, "branch", "--list", "bunkhouse/enroll-gpu-2"); branches != "" {
		t.Errorf("pushed without a token: %s", branches)
	}
	w.env["GITHUB_TOKEN"] = adminToken

	r := w.must(w.command(clone, entry, "machine", "accept", "--key", timPub, "--yes"))
	for _, want := range []string{
		"No settings of init's here: machines' deploy keys are on tim/bunkhouse-bundles, where the build job of tim/bunkhouse-policy publishes, managed with the GitHub token from GITHUB_TOKEN.",
		"gpu-2's key reads the bundle on tim/bunkhouse-bundles, as a read-only deploy key.",
		"gpu-2 is signed",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("accept does not say %q:\n%s", want, r)
		}
	}
	if k := machineKey(w, "gpu-2"); k == nil || !k.ReadOnly || k.Key+" bunkhouse gpu-2" != gpu2 {
		t.Errorf("gpu-2's deploy key: %+v", k)
	}

	r = w.must(w.command(clone, "", "machine", "remove", "gpu-1", "--key", timPub, "--yes"))
	if !strings.Contains(r.stdout, "gpu-1 can no longer read the bundle") {
		t.Errorf("remove:\n%s", r)
	}
	if k := machineKey(w, "gpu-1"); k != nil {
		t.Errorf("gpu-1's deploy key is still there: %+v", k)
	}

	// gpu-2's entry is merged. A token that may not delete deploy keys
	// leaves the key: the command fails and says how to take it off.
	w.git(bare, "update-ref", "refs/heads/main", "refs/heads/bunkhouse/enroll-gpu-2")
	w.gh.Lock()
	w.gh.Tokens["gho_writer"] = &fakegithub.Token{Login: "omar", Scopes: []string{"repo"}}
	for _, repo := range []string{"tim/bunkhouse-policy", "tim/bunkhouse-bundles"} {
		w.gh.Repos[repo].Collaborators["omar"] = "write"
	}
	w.gh.Unlock()
	w.env["GITHUB_TOKEN"] = "gho_writer"
	r = w.command(clone, "", "machine", "remove", "gpu-2", "--key", timPub, "--yes")
	if r.code != 1 || strings.Contains(r.stdout+r.stderr, "can no longer read") || strings.Contains(r.stderr, "the change is made") {
		t.Errorf("remove with a token that may not delete keys: %s", r)
	}
	for _, want := range []string{
		"the removal of gpu-2 is written, but gpu-2 can still read the bundle: taking its deploy key off tim/bunkhouse-bundles failed",
		`gh repo deploy-key list -R tim/bunkhouse-bundles shows its ID, by the title "bunkhouse gpu-2"`,
		"gh repo deploy-key delete ID -R tim/bunkhouse-bundles deletes it",
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("remove does not say %q:\n%s", want, r)
		}
	}
	if k := machineKey(w, "gpu-2"); k == nil {
		t.Error("gpu-2's deploy key went")
	}
}
