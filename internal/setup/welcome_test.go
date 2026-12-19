package setup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/cli"
)

// personRun runs bunkhouse person with args on the ssh-config policy's
// clock, with standard input a terminal or not.
func personRun(t *testing.T, terminal bool, args ...string) result {
	t.Helper()
	config := t.TempDir()
	d := deps{
		now:       func() time.Time { return sshNow },
		getenv:    func(string) string { return "" },
		configDir: func() (string, error) { return config, nil },
		home:      func() (string, error) { return config, nil },
		lookPath:  func(string) (string, error) { return "", errors.New("not here") },
		run: func(context.Context, string, ...string) (string, error) {
			return "", errors.New("not here")
		},
		terminal: func(*cli.Env) bool { return terminal },
		gitEnv:   identity,
	}
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{personCommand(d)}}
	code := p.Run(context.Background(), env, append([]string{"person"}, args...))
	return result{code, stdout.String(), stderr.String()}
}

// The note for ana, who logs in to tag:dev's machines.
const anaNote = `Hello Ana,

You have an account on our machines. Your username is ana, and you can
log in to build, dev-01, dev-02 and dev-03:

    ssh ana@build

Add this to ~/.ssh/config on your computer ($HOME\.ssh\config on
Windows), and ssh build is enough:

# ana logs in to build, dev-01, dev-02 and dev-03.
Host build dev-*
    User ana
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes

Setting up SSH on your computer, on macOS, Linux or Windows:
https://bunkhouse.io/docs/ssh-setup/
`

func TestPersonWelcome(t *testing.T) {
	dir := sshPolicy(t)
	tests := []struct {
		username, want string
	}{
		{"ana", anaNote},
		{"omar", `Hello Omar,

You have an account on our machines. Your username is omar, and you can
log in to gpu-1 and gpu-2:

    ssh omar@gpu-1

Add this to ~/.ssh/config on your computer ($HOME\.ssh\config on
Windows), and ssh gpu-1 is enough:

# Your admin account, omar-admin, has root on gpu-1, gpu-2 and gpu-9. Log in
# to it with ssh omar-admin@gpu-1.
Match user omar-admin
    IdentityFile ~/.ssh/id_ed25519_sk_admin
    IdentitiesOnly yes

# omar logs in to gpu-1 and gpu-2.
Host gpu-1 gpu-2
    User omar
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes

Setting up SSH on your computer, on macOS, Linux or Windows:
https://bunkhouse.io/docs/ssh-setup/
`},
		{"lena", `Hello Lena,

You have an admin account on our machines, lena-admin, with root on
gpu-2:

    ssh lena-admin@gpu-2

Add this to ~/.ssh/config on your computer ($HOME\.ssh\config on
Windows), so that your admin key logs in to it:

# Your admin account, lena-admin, has root on gpu-2. Log in to it with ssh
# lena-admin@gpu-2.
Match user lena-admin
    IdentityFile ~/.ssh/id_ed25519_sk_admin
    IdentitiesOnly yes

# lena may log in to no machine.

Setting up SSH on your computer, on macOS, Linux or Windows:
https://bunkhouse.io/docs/ssh-setup/
`},
		{"zoe", `zoe may log in to no machine yet, so there is no note to send. A tag's
login says who logs in to its machines:
  tag:dev       group:engineering
  tag:gpu       group:ml-research

Add zoe to one of those groups (bunkhouse group set GROUP --add-member
user:zoe) or to a tag's login (bunkhouse tag set TAG --add-login
user:zoe). Once that is accepted, bunkhouse person welcome zoe prints
the note.
`},
	}
	for _, tt := range tests {
		t.Run(tt.username, func(t *testing.T) {
			r := personRun(t, false, "welcome", tt.username, "--dir", dir)
			if r.code != 0 || r.stdout != tt.want {
				t.Errorf("%s\nwant:\n%s", r, tt.want)
			}
			if n := strings.Count(r.stdout, "\n"); n > 25 {
				t.Errorf("%d lines, want at most 25", n)
			}
			if strings.ContainsRune(r.stdout, '\x1b') {
				t.Errorf("a colour code in the note")
			}
		})
	}
	for _, tt := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"welcome", "nobody", "--dir", dir}, 1, "nobody is not a person"},
		{[]string{"welcome", "--dir", dir}, 2, "give one username"},
	} {
		if r := personRun(t, false, tt.args...); r.code != tt.code || !strings.Contains(r.stderr, tt.want) {
			t.Errorf("person %q: %s\nwant exit %d and %q", tt.args, r, tt.code, tt.want)
		}
	}
}

// person add prints the note on a terminal, for the policy as its change
// leaves it, and elsewhere says how to print it.
func TestPersonAddWelcome(t *testing.T) {
	key := filepath.Join(t.TempDir(), "mia.pub")
	if err := os.WriteFile(key, []byte(sshKeyLine("mia", "mia@laptop")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	note := strings.NewReplacer("Ana", "Mia", "ana", "mia").Replace(anaNote)

	dir := sshPolicy(t)
	r := personRun(t, true, "add", "mia", "Mia", "--key", key, "--group", "engineering", "--dir", dir)
	want := "\nSend mia this note once the change is accepted; bunkhouse person welcome\nmia prints it again.\n\n" + note
	if r.code != 0 || !strings.HasSuffix(r.stdout, noSignature+"\n"+want) {
		t.Errorf("on a terminal: %s\nwant it to end:\n%s", r, want)
	}

	dir = sshPolicy(t)
	r = personRun(t, false, "add", "mia", "Mia", "--key", key, "--group", "engineering", "--dir", dir)
	want = noSignature + "\nbunkhouse person welcome mia prints a note to send mia, once the change is accepted.\n"
	if r.code != 0 || !strings.HasSuffix(r.stdout, want) {
		t.Errorf("not on a terminal: %s\nwant it to end:\n%s", r, want)
	}

	dir = sshPolicy(t)
	r = personRun(t, true, "add", "mia", "Mia", "--key", key, "--dir", dir)
	if want := noSignature + "\n\nmia may log in to no machine yet"; r.code != 0 || !strings.Contains(r.stdout, want) || strings.Contains(r.stdout, "Send mia") {
		t.Errorf("in no group: %s\nwant %q", r, want)
	}
}
