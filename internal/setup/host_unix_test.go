//go:build !windows

// These run a command on an enrolled host, which runs Linux, reading the
// views the agent writes there.

package setup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/dotfiles"
	"bunkhouse.io/internal/signing"
)

// On a host: what the agent put in the home, the hook's record, pull,
// and the admin account's kept edits.
func TestDotfilesOnHost(t *testing.T) {
	w := newWorld(t)
	views := filepath.Join(w.root, "views")
	os.MkdirAll(views, 0o755)
	d := w.dotDeps(views, nil)
	hash := func(s string) string { return signing.HashOf([]byte(s)).String() }
	host := filepath.Join(w.root, "host")
	put := func(path, content string) {
		os.MkdirAll(filepath.Dir(filepath.Join(host, path)), 0o755)
		os.WriteFile(filepath.Join(host, path), []byte(content), 0o644)
	}
	put("team/.bashrc", "team bash\n")
	put("team/.inputrc", "team input\n")
	put("team/.gitconfig", "team git v2\n")
	put("team/.tmux.conf", "team tmux v2\n")
	put("accounts/sarah/.vimrc", "her vim\n")
	view := func(v accountview.View) {
		data, err := accountview.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(views, v.Account+".json"), data, 0o640)
	}
	view(accountview.View{
		Account: "sarah", PolicySerial: 42,
		Team: []accountview.ViewFile{
			{Path: ".bashrc", Mode: 420, Hash: hash("team bash\n")},
			{Path: ".gitconfig", Mode: 420, Hash: hash("team git v2\n")},
			{Path: ".inputrc", Mode: 420, Hash: hash("team input\n")},
			{Path: ".tmux.conf", Mode: 420, Hash: hash("team tmux v2\n")},
		},
		Own:      []accountview.ViewFile{{Path: ".vimrc", Mode: 420, Hash: hash("her vim\n")}},
		Personal: &accountview.ViewRepo{Repo: "https://example.invalid/sarah/dotfiles", Method: "chezmoi"},
		Notes:    []string{"bunkhouse: .tmux.conf differs from the team's version (bunkhouse dotfiles diff .tmux.conf)"},
	})
	w.person = "sarah"
	w.env["USER"] = "sarah"
	w.homeFile(".bashrc", "team bash\n", 0o644)
	w.homeFile(".vimrc", "her vim, edited\n", 0o644)
	w.homeFile(".gitconfig", "team git v1\n", 0o644)
	w.homeFile(".tmux.conf", "my tmux\n", 0o644)
	team := func(s string) accountview.HomeFile {
		return accountview.HomeFile{Hash: hash(s), Source: accountview.SourceTeam}
	}
	if err := dotfiles.Recorded(w.home(), map[string]accountview.HomeFile{
		".bashrc": team("team bash\n"), ".vimrc": {Hash: hash("her vim\n"), Source: accountview.SourceOwn},
		".gitconfig": team("team git v1\n"), ".tmux.conf": team("team tmux v1\n"),
	}); err != nil {
		t.Fatal(err)
	}

	r := w.must(w.dot(d, "status"))
	has(t, r, "Dotfiles of sarah on this machine, from policy serial 42:",
		".bashrc     the team's; your home has the policy's version",
		".gitconfig  the team's; an older version of the policy's: it is updated at your next login",
		".inputrc    the team's; not here yet: it arrives at your next login",
		".tmux.conf  the team's; you changed it, and the policy's version has changed since (bunkhouse dotfiles diff .tmux.conf)",
		".vimrc      yours; you changed it, so Bunkhouse leaves it",
		"Personal dotfiles: https://example.invalid/sarah/dotfiles with chezmoi, run once on each machine at your first login there. Not run here yet.",
		"bunkhouse: .tmux.conf differs from the team's version",
		"To keep yours: from your laptop, bunkhouse dotfiles push --from gpu-1.")
	w.homeFile(".local/state/bunkhouse/personal-dotfiles.json", `{"repo": "x", "method": "chezmoi", "started": 1797501600, "error": "chezmoi is not installed"}`, 0o600)
	has(t, w.must(w.dot(d, "status")), "The last run here, at 2026-12-17 10:00 UTC, failed: chezmoi is not installed (~/.local/state/bunkhouse/personal-dotfiles.log).")
	r = w.must(w.dot(d, "diff", ".vimrc"))
	has(t, r, "--- policy (yours) .vimrc\n+++ ~/.vimrc\n@@ -1 +1 @@\n-her vim\n+her vim, edited\n")

	// pull keeps hers and records the policy's, so the hook takes it on.
	r = w.must(w.dot(d, "pull", ".vimrc"))
	has(t, r, "Put the policy's .vimrc in your home; yours is kept in ~/.local/state/bunkhouse/backup/2026-12-17T10-00-00Z/.vimrc.")
	if rec, _ := dotfiles.ReadRecord(w.home()); rec.Files[".vimrc"] != (accountview.HomeFile{Hash: hash("her vim\n"), Source: accountview.SourceOwn}) || w.readHome(".vimrc") != "her vim\n" {
		t.Errorf("record %v, home %q", rec, w.readHome(".vimrc"))
	}

	// Nothing is pushed or removed from a host.
	has(t, w.dot(d, "push", ".vimrc"), "this machine holds no policy credentials, by design. From your laptop, run: bunkhouse dotfiles push --from gpu-1 .vimrc")
	has(t, w.dot(d, "rm", ".vimrc"), "From your laptop, run: bunkhouse dotfiles rm .vimrc")
	has(t, w.dot(d, "status", "--admin"), "log in as sarah-admin and run bunkhouse dotfiles there")

	// An admin account: its signed files, an edit kept aside, a file the
	// bundle lacked.
	put("admin-dotfiles/tim-admin/.bashrc", "# tim-admin\n")
	view(accountview.View{
		Account: "tim-admin", PolicySerial: 42,
		Admin: []accountview.ViewFile{
			{Path: ".bashrc", Mode: 420, Hash: hash("# tim-admin\n"), State: "installed"},
		},
		Replaced: []accountview.ViewReplaced{{Path: ".bashrc", Kept: "/var/lib/bunkhouse/admin-dotfiles-replaced/tim-admin/41/.bashrc"}},
	})
	w.person = "tim-admin"
	w.env["USER"] = "tim-admin"
	w.homeFile(".bashrc", "# tim-admin\n", 0o644)
	r = w.must(w.dot(d, "status"))
	has(t, r, "Dotfiles of tim-admin on this machine", ".bashrc  your admin account's, signed; your home has the policy's version",
		"Kept aside: your edit of .bashrc was replaced by a new signed version. Your edit is in /var/lib/bunkhouse/admin-dotfiles-replaced/tim-admin/41/.bashrc (read it with sudo).")
	view(accountview.View{
		Account: "tim-admin", PolicySerial: 43,
		Admin: []accountview.ViewFile{
			{Path: ".bashrc", Mode: 420, Hash: hash("# tim-admin\n"), State: "missing"},
			{Path: ".vimrc", Mode: 420, Hash: hash("x"), State: "missing"},
		},
	})
	r = w.must(w.dot(d, "status"))
	has(t, r, ".vimrc   your admin account's, signed; not written: this machine's bundle lacks its content (signed hash sha256:",
		"None of tim-admin's files were written: this machine's bundle lacks the content of one of them, and they are written only as a set. Nothing was written; an admin should run bunkhouse build again.")

	// No view for this account.
	w.env["USER"] = "bob"
	has(t, w.dot(d, "status"), "this machine has no view of bob")
}

// On an enrolled machine, list reads the account's view.
func TestSecretListOnAMachine(t *testing.T) {
	w := newWorld(t)
	sd := secretDeps{viewDir: filepath.Join(w.root, "views"), viewOwner: uint32(os.Getuid())}
	os.MkdirAll(sd.viewDir, 0o755)
	view := `{"format":1,"account":"sarah","policy_serial":7,"secrets":[` +
		`{"name":"hf-token","path":"/run/bunkhouse/secrets/hf-token","readable":true,"env_var":"HF_TOKEN"},` +
		`{"name":"aws-research","path":"/run/bunkhouse/secrets/aws-research","readable":false,"why_not":"you are not in ml-readers","home_link":".aws/credentials"}]}`
	os.WriteFile(filepath.Join(sd.viewDir, "sarah.json"), []byte(view), 0o644)
	w.env["USER"] = "sarah"
	w.t.Chdir(w.root)
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	d := w.deps(false)
	code := (&cli.Program{Name: "bunkhouse", Commands: []cli.Command{secretCommand(d, sd)}}).Run(context.Background(), env, []string{"secret", "list"})
	r := result{code, stdout.String(), stderr.String()}
	w.must(r)
	contains(t, r, "Secrets for sarah on this machine (policy snapshot 7):",
		"hf-token:\n  Path: /run/bunkhouse/secrets/hf-token\n  You can read it.\n  Variable: HF_TOKEN, in login shells",
		"aws-research:\n  Path: /run/bunkhouse/secrets/aws-research\n  You cannot read it: you are not in ml-readers\n  Link: ~/.aws/credentials")
}
