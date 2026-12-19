package setup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
	"bunkhouse.io/internal/policy/checkcmd"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// The question init asks when the admin key is a hardware key, and each
// answer, word for word on a terminal.
func TestLoginKeyQuestion(t *testing.T) {
	const question = `
Your admin key is a hardware key, so each login with it needs a touch. Use a normal SSH key for everyday logins?
  The hardware key stays your admin key and signs. Answer no to log in with it too.
> [Y/n] `
	// The picker shows the key's path as the system writes it: with
	// backslashes on Windows.
	picker := `
Your login key [1]
  It goes in people/keys/tim.pub. Machines take it for your own account, never for an admin account.
  1. ssh-ed25519 PLAIN tim@laptop (a key that signs without asking; ` + filepath.Join("ROOT", "tim", "home", ".ssh", "id_ed25519.pub") + `)
  2. another key: a .pub file
> `
	sshDir := "~/.ssh"
	if runtime.GOOS == "windows" {
		sshDir = `%USERPROFILE%\.ssh`
	}
	for _, tc := range []struct {
		name string
		// plain is whether ~/.ssh holds a normal key besides the
		// hardware one.
		plain bool
		input string
		// want is the questions; login is the login key chosen: plain,
		// other or none.
		want, wantOut, login string
	}{
		{name: "yes, a key found", plain: true, input: "\n\n", want: question + picker, login: "plain"},
		{name: "yes, a path", plain: true, input: "y\n2\nOTHER\n", want: question + picker + `
The key's .pub file
> `, login: "other"},
		{name: "yes, no normal key here", input: "y\n", want: question,
			wantOut: "  No normal SSH key is in ssh-agent or " + sshDir + ". Make one with ssh-keygen -t ed25519, then add its .pub line to people/keys/tim.pub in a pull request. Until then you log in with your hardware key.\n",
			login:   "none"},
		{name: "no", plain: true, input: "n\n", want: question, login: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			_, sk := w.key("tim", "id_ed25519_sk", sshsig.KeyTypeEd25519SK)
			var plain *sshsigtest.SoftKey
			if tc.plain {
				_, plain = w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
			}
			// Another normal key, kept outside ~/.ssh.
			_, other := w.key("elsewhere", "laptop", sshsig.KeyTypeEd25519)
			otherPath := filepath.Join(w.root, "elsewhere", "home", ".ssh", "laptop.pub")

			p := &plan{admins: []admin{{name: "tim", keys: []string{keyLine(sk, "tim@laptop")}}}, signKeyLine: keyLine(sk, "tim@laptop")}
			ui, errOut := newTestPrompter(strings.ReplaceAll(tc.input, "OTHER", otherPath))
			if err := gatherLoginKey(context.Background(), w.deps(true), &options{}, ui, true, p); err != nil {
				t.Fatal(err)
			}
			got := strings.ReplaceAll(errOut.String(), w.root, "ROOT")
			if plain != nil {
				got = strings.ReplaceAll(got, plain.Public().Fingerprint(), "PLAIN")
			}
			if got != tc.want {
				t.Errorf("the questions:\n%s\nwant:\n%s", got, tc.want)
			}
			if out := ui.out.(*bytes.Buffer).String(); out != tc.wantOut {
				t.Errorf("said:\n%q\nwant:\n%q", out, tc.wantOut)
			}
			want := map[string]string{"none": ""}
			if plain != nil {
				want["plain"] = keyLine(plain, "tim@laptop")
			}
			want["other"] = keyLine(other, "elsewhere@laptop")
			if p.loginKey != want[tc.login] {
				t.Errorf("the login key %q, want %s: %q", p.loginKey, tc.login, want[tc.login])
			}
			// The admin key stays the admin key.
			if len(p.admins[0].keys) != 1 || p.admins[0].keys[0] != keyLine(sk, "tim@laptop") {
				t.Errorf("the admin's keys: %q", p.admins[0].keys)
			}
		})
	}
}

// A normal admin key asks nothing, and so does a hardware one off a
// terminal: with no input left, any question would fail.
func TestLoginKeyAsksNothing(t *testing.T) {
	w := newWorld(t)
	_, plain := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, sk := w.key("tim", "id_ed25519_sk", sshsig.KeyTypeEd25519SK)
	for _, tc := range []struct {
		name string
		key  *sshsigtest.SoftKey
		ask  bool
	}{
		{"a normal admin key on a terminal", plain, true},
		{"a hardware admin key off a terminal", sk, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := keyLine(tc.key, "tim@laptop")
			p := &plan{admins: []admin{{name: "tim", keys: []string{line}}}, signKeyLine: line}
			ui, errOut := newTestPrompter("")
			if err := gatherLoginKey(context.Background(), w.deps(tc.ask), &options{}, ui, tc.ask, p); err != nil || errOut.Len() != 0 || p.loginKey != "" {
				t.Errorf("err %v, login key %q, asked:\n%s", err, p.loginKey, errOut)
			}
		})
	}
}

// init on a terminal with a hardware admin key, answering yes with the
// normal key it found: the normal key is the login key, the hardware key
// the admin key, and the policy passes check.
func TestLoginKeyInitOnATerminal(t *testing.T) {
	w := newWorld(t)
	skPath, sk := w.key("tim", "id_ed25519_sk", sshsig.KeyTypeEd25519SK)
	_, plain := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	r := w.must(w.run(true, lines(
		"",  // a normal key for logins: yes
		"",  // the one found
		"y", // create
	), "--host", "git", "--team", "Acme", "--domain", "example.com", "--directory", "none", "--dir", dir, "--branch", "main",
		"--admin", "tim="+skPath, "--require-security-keys=false", "--ttl-login", "7d", "--ttl-privileged", "24h", "--no-starter-tag"))
	if !strings.Contains(r.stderr, "Use a normal SSH key for everyday logins?") {
		t.Errorf("no question:\n%s", r.stderr)
	}
	for _, want := range []string{
		"you log in to machines with ssh-ed25519 " + plain.Public().Fingerprint() + ", in people/keys/tim.pub",
		"Added you as the person tim, with your login key: people/people.yaml, people/keys/tim.pub",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the output lacks %q:\n%s", want, r.stdout)
		}
	}
	checkKeys(t, dir, keyLine(plain, "tim@laptop"), keyLine(sk, "tim@laptop"))
	if got := clitest.Run(t, []cli.Command{checkcmd.Command()}, "check", "--dir", dir, "--base-ref", "main"); got.Code != cli.ExitOK {
		t.Errorf("bunkhouse check: %+v", got)
	}
}

// --login-key, for scripts: the files it writes, and what it refuses.
func TestLoginKeyOption(t *testing.T) {
	w := newWorld(t)
	skPath, sk := w.key("tim", "id_ed25519_sk", sshsig.KeyTypeEd25519SK)
	plainPath, plain := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, otherSK := w.key("tim", "id_ecdsa_sk", sshsig.KeyTypeECDSASK)
	otherPath, other := w.key("elsewhere", "laptop", sshsig.KeyTypeEd25519)
	rsa := w.writeFile("id_rsa.pub", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 tim@laptop\n")
	run := func(dir string, more ...string) result {
		return w.run(false, "", slices.Concat([]string{"--yes", "--host", "git", "--no-starter-tag", "--dir", filepath.Join(w.root, dir)}, more)...)
	}

	// Off a terminal, with no --login-key, nothing changes: the hardware
	// key is the login key too, and nothing is asked.
	r := w.must(run("today", "--admin", "tim="+skPath))
	if strings.Contains(r.stderr, "everyday logins") {
		t.Errorf("asked off a terminal:\n%s", r.stderr)
	}
	today := checkKeys(t, filepath.Join(w.root, "today"), keyLine(sk, "tim@laptop"), keyLine(sk, "tim@laptop"))

	// --login-key with a hardware admin key: the login key in
	// people/keys/, the admin key in admins.yaml, and no other file.
	w.person = "tim2" // a fresh configuration: one organisation a configuration
	r = w.must(run("hw", "--admin", "tim="+skPath, "--login-key", plainPath))
	if !strings.Contains(r.stdout, "with your login key:") {
		t.Errorf("output:\n%s", r.stdout)
	}
	if files := checkKeys(t, filepath.Join(w.root, "hw"), keyLine(plain, "tim@laptop"), keyLine(sk, "tim@laptop")); !slices.Equal(files, today) {
		t.Errorf("files %v, without --login-key %v", files, today)
	}

	// With a normal admin key it just sets the login key.
	w.person = "tim3"
	w.must(run("plain", "--admin", "tim="+plainPath, "--login-key", otherPath))
	checkKeys(t, filepath.Join(w.root, "plain"), keyLine(other, "elsewhere@laptop"), keyLine(plain, "tim@laptop"))

	// Refusals, before anything is made, each in a configuration of its
	// own, so that no refusal depends on another.
	for _, tc := range []struct {
		name, key, want string
		more            []string
	}{
		{"a hardware key", filepath.Join(w.root, "tim", "home", ".ssh", "id_ecdsa_sk.pub"), "sk-ecdsa-sha2-nistp256@openssh.com " + otherSK.Public().Fingerprint() + " is a hardware key", nil},
		{"a file that is not there", filepath.Join(w.root, "nowhere.pub"), "--login-key " + filepath.Join(w.root, "nowhere.pub") + ": open ", nil},
		{"an RSA key", rsa, "A login key here is ssh-ed25519 or ecdsa-sha2-nistp256", nil},
		{"an identity provider", plainPath, "with an identity provider the sync job adds you as a person", []string{"--directory", "google", "--domain", "example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := "refused-" + strings.ReplaceAll(tc.name, " ", "-")
			w.person = dir
			r := run(dir, slices.Concat([]string{"--admin", "tim=" + skPath, "--login-key", tc.key}, tc.more)...)
			if r.code != cli.ExitFailure || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("%s\nwant %q", r, tc.want)
			}
			if _, err := os.Stat(filepath.Join(w.root, dir)); err == nil {
				t.Errorf("init made %s", dir)
			}
		})
	}
}

// checkKeys checks that init wrote login as tim's only login key and admin
// as his only admin key, and no admin account, and returns the files of
// the policy.
func checkKeys(t *testing.T, dir, login, admin string) []string {
	t.Helper()
	if got := string(mustRead(t, filepath.Join(dir, "people/keys/tim.pub"))); got != login+"\n" {
		t.Errorf("people/keys/tim.pub:\n%s\nwant:\n%s", got, login)
	}
	admins := string(mustRead(t, filepath.Join(dir, "admins.yaml")))
	if strings.Count(admins, "- \"") != 1 || !strings.Contains(admins, "- \""+admin+"\"\n") {
		t.Errorf("admins.yaml:\n%s\nwant the one key %s", admins, admin)
	}
	if _, err := os.Stat(filepath.Join(dir, "people/admin-keys")); err == nil {
		t.Error("init wrote people/admin-keys/")
	}
	var files []string
	filepath.WalkDir(dir, func(path string, e os.DirEntry, err error) error {
		if e.IsDir() && e.Name() == ".git" {
			return filepath.SkipDir
		}
		if !e.IsDir() {
			rel, _ := filepath.Rel(dir, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	return files
}

// The directory of SSH keys is named as each system names it.
func TestSSHDirName(t *testing.T) {
	for goos, want := range map[string]string{"linux": "~/.ssh", "darwin": "~/.ssh", "windows": `%USERPROFILE%\.ssh`} {
		if got := sshDirName(goos); got != want {
			t.Errorf("%s: %q, want %q", goos, got, want)
		}
	}
}
