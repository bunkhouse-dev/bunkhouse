package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
)

// sshNow is the clock of the ssh-config tests.
var sshNow = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

// The people of the ssh-config policy, each for what they test:
//
//   - ana is in engineering only: she logs in to the delegated tag:dev,
//     whose machines dev-01, dev-02, dev-03 and build make a pattern and a
//     name.
//   - omar is in ml-research, which logs in to the protected tag:gpu, and
//     is its standing admin: omar-admin has root on gpu-1, gpu-2 and on
//     gpu-9, which tag:infra makes admin-only, so no normal account logs in
//     there and gpu-* is not exact.
//   - wren is in both groups and the standing admin of the admin-only
//     tag:infra: a pattern and names, and an admin account on machines
//     wren cannot log in to as wren.
//   - lena is in no group, and her admin account has an approval for gpu-2
//     alone.
//   - zoe is in no group and has no admin account: nobody's machines.
var sshPeople = []string{"wren", "ana", "omar", "lena", "zoe"}

// sshTicket is lena-admin's approval for gpu-2.
const sshTicket = "apr-01jf3k9t7q2m8x4v6b0n5c1d2h"

// sshKeyLine is a public key line made from seed, the same each run.
func sshKeyLine(seed, comment string) string {
	secret := sha256.Sum256([]byte("bunkhouse ssh-config test key, not a secret: " + seed))
	pub := ed25519.NewKeyFromSeed(secret[:]).Public().(ed25519.PublicKey)
	var blob []byte
	for _, part := range [][]byte{[]byte("ssh-ed25519"), pub} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(part)))
		blob = append(blob, part...)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " " + comment
}

// sshPolicy writes the ssh-config policy into a new directory, with a
// chain of one record whose admin is wren, and lena-admin's approval.
func sshPolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("admins.yaml", `schema: 1
org_id: org-7f3k2m9xq4
epoch: 1
quorum:
  admins: 1
  privileged: 1
  approval: 1
ttl:
  login: 7d
  privileged: 24h
admins:
  wren:
    keys:
      - "`+sshKeyLine("wren signing", "wren laptop")+`"
bundle_keys:
  build-2026-12:
    ed25519: "4P/tE8TtaP4AUq8eeLPg6Hcw5+im8Bb1hDqXDHIOYZk="
    not_after: 2027-03-01T00:00:00Z
`)
	retired := ""
	people := "schema: 1\npeople:\n"
	for i, u := range sshPeople {
		uid, subid := 10000+i, 1879048192+65536*i
		people += fmt.Sprintf("  %s:\n    uid: %d\n    subid_start: %d\n    name: %q\n    status: \"active\"\n", u, uid, subid, strings.ToUpper(u[:1])+u[1:])
		retired += fmt.Sprintf("uid %d %s 2026-12-17\nsubid %d %s 2026-12-17\n", uid, u, subid, u)
		write("people/keys/"+u+".pub", sshKeyLine(u, u+"@laptop")+"\n")
	}
	write("people/people.yaml", people)
	for _, u := range []string{"wren", "omar", "lena"} {
		write("people/admin-keys/"+u+".pub", sshKeyLine(u+" admin", u+" security key")+"\n")
	}
	write("groups.yaml", `schema: 1
groups:
  engineering:
    gid: 40100
    members: [user:ana, user:wren]
  ml-research:
    gid: 40101
    members: [user:omar, user:wren]
`)
	retired += "gid 40100 engineering 2026-12-17\ngid 40101 ml-research 2026-12-17\n"
	write("machines/dev.yaml", "schema: 1\nkind: delegated\nlogin: [group:engineering]\nsudo: [group:engineering]\n")
	write("machines/gpu.yaml", "schema: 1\nkind: protected\nlogin: [group:ml-research]\nstanding_admins: [user:omar]\n")
	write("machines/infra.yaml", "schema: 1\nkind: protected\nadmin_only: true\nstanding_admins: [user:wren]\n")
	retired += "tag dev delegated 2026-12-17\ntag gpu protected 2026-12-17\ntag infra protected 2026-12-17\n"
	enrolled := "schema: 1\nhosts:\n"
	for _, h := range []struct{ name, tags string }{
		{"build", "tag:dev"}, {"dev-01", "tag:dev"}, {"dev-02", "tag:dev"}, {"dev-03", "tag:dev"},
		{"gpu-1", "tag:gpu"}, {"gpu-2", "tag:gpu"}, {"gpu-9", "tag:gpu, tag:infra"}, {"infra-1", "tag:infra"},
	} {
		key := "ed25519:" + base64.StdEncoding.EncodeToString(signingtest.HostKey(h.name))
		age := signingtest.AgeRecipient(h.name)
		enrolled += fmt.Sprintf("  %s:\n    host_key: %q\n    age_recipient: %s\n    tags: [%s]\n    enrolled_at: 2026-12-17T09:30:00Z\n", h.name, key, age, h.tags)
		retired += fmt.Sprintf("host_key %s %s 2026-12-17\nage_recipient %s %s 2026-12-17\n", key, h.name, age, h.name)
	}
	write("machines/enrolled.yaml", enrolled)
	write("retired-ids", retired)
	write("privileged.sig.json", "{}\n")

	wren := signingtest.NewAdmin(t, "wren", sshsig.KeyTypeEd25519)
	createdAt := sshNow.Add(-24 * time.Hour).Unix()
	record := &signing.AdminsRecord{
		OrgID: "org-7f3k2m9xq4", Version: 1, Epoch: 1, CreatedAt: createdAt,
		Quorum: signing.Quorum{Admins: 1, Privileged: 1, Approval: 1},
		TTL:    signing.TTL{Login: 604800, Privileged: 86400},
		Admins: []signing.Admin{wren.Entry()},
		BundleKeys: []signing.BundleKey{{
			ID: "build-2026-12", Key: signingtest.HostKey("bundle key"), NotAfter: createdAt + signing.MaxBundleKeyLife,
		}},
	}
	payload, err := record.Payload()
	if err != nil {
		t.Fatal(err)
	}
	head, err := signing.ParseAdminsRecord(payload)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := signed.WriteChain([]signing.Envelope{{Payload: payload, Signatures: signingtest.SignedBy(t, payload, signing.AdminsDomain, wren)}})
	if err != nil {
		t.Fatal(err)
	}
	write(signed.ChainFile, string(chain))
	tk := &signing.Ticket{
		OrgID: record.OrgID, Epoch: 1, AdminsHead: head.Hash, ApprovalID: sshTicket,
		Account: "lena-admin", UID: 10003 + 15000, MinPolicySerial: 1,
		IssuedAt: sshNow.Add(-time.Hour).Unix(), ExpiresAt: sshNow.Add(3 * time.Hour).Unix(), Reason: "replace a disk",
	}
	tk.Target.HostKey = signingtest.HostKey("gpu-2")
	data, err := signed.WriteTicket(signingtest.SignTicket(t, tk, wren))
	if err != nil {
		t.Fatal(err)
	}
	write(signed.TicketDir+sshTicket+".json", string(data))
	return dir
}

// sshConfigRun runs bunkhouse ssh-config with args, with home as the home
// directory.
func sshConfigRun(t *testing.T, home string, args ...string) result {
	t.Helper()
	config := t.TempDir()
	d := deps{
		now:       func() time.Time { return sshNow },
		getenv:    func(string) string { return "" },
		configDir: func() (string, error) { return config, nil },
		home:      func() (string, error) { return home, nil },
		lookPath:  func(string) (string, error) { return "", errors.New("not here") },
		run: func(context.Context, string, ...string) (string, error) {
			return "", errors.New("not here")
		},
		gitEnv: identity,
	}
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{sshConfigCommand(d)}}
	code := p.Run(context.Background(), env, append([]string{"ssh-config"}, args...))
	return result{code, stdout.String(), stderr.String()}
}

// sshHeader is the head of every block the tests print.
func sshHeader(username string) string {
	return "# BEGIN bunkhouse\n" +
		"# Written by bunkhouse ssh-config for " + username + " on 2026-12-17.\n" +
		"# Safe to write again: bunkhouse ssh-config --write replaces these lines, from\n" +
		"# BEGIN to END, and leaves the rest of the file alone.\n"
}

func TestSSHConfigOutput(t *testing.T) {
	dir := sshPolicy(t)
	tests := []struct {
		username string
		args     []string
		want     string
	}{
		{"ana", nil, `
# ana logs in to build, dev-01, dev-02 and dev-03.
Host build dev-*
    User ana
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
# END bunkhouse
`},
		{"omar", nil, `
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
# END bunkhouse
`},
		{"wren", []string{"--key", "~/.ssh/team key", "--admin-key", "~/.ssh/yubikey"}, `
# Your admin account, wren-admin, has root on gpu-9 and infra-1. Log in to it
# with ssh wren-admin@gpu-9.
Match user wren-admin
    IdentityFile ~/.ssh/yubikey
    IdentitiesOnly yes

# wren logs in to build, dev-01, dev-02, dev-03, gpu-1 and gpu-2.
Host build dev-* gpu-1 gpu-2
    User wren
    IdentityFile "~/.ssh/team key"
    IdentitiesOnly yes
# END bunkhouse
`},
		{"lena", nil, `
# Your admin account, lena-admin, has root on gpu-2. Log in to it with ssh
# lena-admin@gpu-2.
Match user lena-admin
    IdentityFile ~/.ssh/id_ed25519_sk_admin
    IdentitiesOnly yes

# lena may log in to no machine.
# END bunkhouse
`},
		{"zoe", nil, `
# zoe may log in to no machine.
# END bunkhouse
`},
	}
	for _, tt := range tests {
		t.Run(tt.username, func(t *testing.T) {
			r := sshConfigRun(t, t.TempDir(), append([]string{tt.username, "--dir", dir}, tt.args...)...)
			if r.code != 0 {
				t.Fatalf("%s", r)
			}
			if want := sshHeader(tt.username) + tt.want; r.stdout != want {
				t.Errorf("got:\n%s\nwant:\n%s", r.stdout, want)
			}
		})
	}
}

// Without a username, ssh-config is for the person whose key this
// computer has.
func TestSSHConfigYou(t *testing.T) {
	dir := sshPolicy(t)
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519.pub"), []byte(sshKeyLine("ana", "ana@laptop")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := sshConfigRun(t, home, "--dir", dir)
	if r.code != 0 || !strings.Contains(r.stdout, "\n    User ana\n") {
		t.Errorf("no username, with ana's key here: %s", r)
	}
	r = sshConfigRun(t, t.TempDir(), "--dir", dir)
	if r.code != 1 || !strings.Contains(r.stderr, "cannot tell which person you are: give your username") {
		t.Errorf("no username and no key here: %s", r)
	}
}

func TestSSHConfigRefuses(t *testing.T) {
	dir := sshPolicy(t)
	for _, tt := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"nobody", "--dir", dir}, 1, "nobody is not a person"},
		{[]string{"ana", "omar", "--dir", dir}, 2, "give one username at most"},
		{[]string{"ana", "--file", "x", "--dir", dir}, 2, "--file goes with --write"},
		{[]string{"ana", "--key", `a"b`, "--dir", dir}, 2, "double quote"},
		{[]string{"ana", "--admin-key", "", "--dir", dir}, 2, "give the path of a private key"},
	} {
		r := sshConfigRun(t, t.TempDir(), tt.args...)
		if r.code != tt.code || !strings.Contains(r.stderr, tt.want) {
			t.Errorf("ssh-config %q: %s\nwant exit %d and %q", tt.args, r, tt.code, tt.want)
		}
	}
}

func TestSSHConfigWrite(t *testing.T) {
	dir := sshPolicy(t)
	block := func(username string) string {
		t.Helper()
		r := sshConfigRun(t, t.TempDir(), username, "--dir", dir)
		if r.code != 0 {
			t.Fatalf("%s", r)
		}
		return r.stdout
	}
	ana, omar := block("ana"), block("omar")
	write := func(home, username string, extra ...string) result {
		t.Helper()
		r := sshConfigRun(t, home, append([]string{username, "--dir", dir, "--write"}, extra...)...)
		if r.code != 0 {
			t.Fatalf("%s", r)
		}
		return r
	}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// mine is a file of someone's own: options for every host at the top,
	// then a Host * block that sets User, with its comment above it.
	const top = "# my settings\nInclude ~/.ssh/extra\nServerAliveInterval 30\n\n"
	const rest = "# every host\nHost *\n    User someoneelse\n\nhost=home-box\n    User me"
	const mine = top + rest
	// global is a file with no Host or Match line.
	const global = "Include ~/.ssh/extra\nServerAliveInterval 30"

	t.Run("a new file", func(t *testing.T) {
		home := t.TempDir()
		r := write(home, "ana")
		path := filepath.Join(home, ".ssh", "config")
		if got := read(path); got != ana {
			t.Errorf("the new file:\n%s\nwant:\n%s", got, ana)
		}
		if !strings.Contains(r.stdout, "readable by you alone") {
			t.Errorf("it says: %s", r.stdout)
		}
		// On Windows by its access control list.
		if err := private(path); err != nil {
			t.Errorf("the new file: %v", err)
		}
		if runtime.GOOS != "windows" {
			for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
				if info, err := os.Stat(p); err != nil || info.Mode().Perm() != want {
					t.Errorf("%s: mode %v, %v; want %v", p, info.Mode().Perm(), err, want)
				}
			}
		}
		if _, err := os.Stat(path + ".bunkhouse-backup"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a backup of a file that was not there: %v", err)
		}
	})

	t.Run("added above the first Host line, the rest byte for byte", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".ssh", "config")
		os.MkdirAll(filepath.Dir(path), 0o700)
		os.WriteFile(path, []byte(mine), 0o640)
		r := write(home, "ana")
		if got, want := read(path), top+ana+"\n"+rest; got != want {
			t.Errorf("got:\n%q\nwant:\n%q", got, want)
		}
		if got := read(path + ".bunkhouse-backup"); got != mine {
			t.Errorf("the backup: %q, want %q", got, mine)
		}
		if !strings.Contains(r.stdout, "above its first Host or Match line, and kept the file as it was in "+path+".bunkhouse-backup") {
			t.Errorf("it says: %s", r.stdout)
		}
		if r.stderr != "" {
			t.Errorf("a warning, with the entries above Host *: %s", r.stderr)
		}
		if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
			t.Errorf("the file's mode is now %v, want it kept at 0640", info.Mode().Perm())
		}
	})

	t.Run("the first Host or Match line found as ssh reads it", func(t *testing.T) {
		for _, tt := range []struct{ before, after string }{
			// Any case, after spaces, with an equals sign; a line that is not
			// blank above it gets a blank line between.
			{"User me\n", "  host=a\n    Port 2222\n"},
			{"", "MATCH exec \"true\"\n    User me\n"},
			{"# a comment that is not the Host line's\n\n", "# its comment\n# and more\n\tHost\tb\n"},
			{"Hostname x\nMatchy y\n", "Match all\n"},
		} {
			home := t.TempDir()
			path := filepath.Join(home, "config")
			os.WriteFile(path, []byte(tt.before+tt.after), 0o600)
			write(home, "ana", "--file", path)
			sep := ""
			if tt.before != "" && !strings.HasSuffix(tt.before, "\n\n") {
				sep = "\n"
			}
			if got, want := read(path), tt.before+sep+ana+"\n"+tt.after; got != want {
				t.Errorf("got:\n%q\nwant:\n%q", got, want)
			}
		}
	})

	t.Run("added at the end of a file with no Host line, the rest byte for byte", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, "config")
		os.WriteFile(path, []byte(global), 0o600)
		r := write(home, "ana", "--file", path)
		if got, want := read(path), global+"\n\n"+ana; got != want {
			t.Errorf("got:\n%q\nwant:\n%q", got, want)
		}
		if !strings.Contains(r.stdout, "at the end of "+path) {
			t.Errorf("it says: %s", r.stdout)
		}
	})

	t.Run("a warning for what holds for every host above the entries", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, "config")
		before := "User top\nHost *\n    IdentityFile ~/.ssh/other\nHost x\n    User y\nMatch all\n    User z\n\n"
		os.WriteFile(path, []byte(before+ana), 0o600)
		r := write(home, "omar", "--file", path)
		want := "bunkhouse ssh-config: warning: " + path + `, line 1, "User top", at the top of the file, comes before the Bunkhouse entries: ssh takes the first User it reads, so this one wins over the entries'` + "\n" +
			"bunkhouse ssh-config: warning: " + path + `, line 3, "IdentityFile ~/.ssh/other", under Host *, comes before the Bunkhouse entries: ssh offers this key before the entries' key` + "\n" +
			"bunkhouse ssh-config: warning: " + path + `, line 7, "User z", under Match all, comes before the Bunkhouse entries: ssh takes the first User it reads, so this one wins over the entries'` + "\n"
		if r.stderr != want {
			t.Errorf("got:\n%s\nwant:\n%s", r.stderr, want)
		}
		if got := read(path); got != before+omar {
			t.Errorf("replaced:\n%s", got)
		}
	})

	t.Run("the block replaced, the rest byte for byte, the backup made once", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".ssh", "config")
		os.MkdirAll(filepath.Dir(path), 0o700)
		before, after := global+"\n\nHost home-box\n    User me\n\n", "\nHost later\n    User me\n"
		os.WriteFile(path, []byte(before+ana+after), 0o600)
		write(home, "omar")
		if got, want := read(path), before+omar+after; got != want {
			t.Errorf("got:\n%s\nwant:\n%s", got, want)
		}
		r := write(home, "omar")
		if !strings.Contains(r.stdout, "already holds these entries") {
			t.Errorf("the same entries again: %s", r.stdout)
		}
		write(home, "ana")
		if got, want := read(path), before+ana+after; got != want {
			t.Errorf("got:\n%s\nwant:\n%s", got, want)
		}
		if got, want := read(path+".bunkhouse-backup"), before+ana+after; got != want {
			t.Errorf("the backup is not the file as it was the first time:\n%s", got)
		}
	})

	t.Run("CRLF kept", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, "config")
		crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
		os.WriteFile(path, []byte(crlf(mine+"\n")), 0o600)
		write(home, "ana", "--file", path)
		if got, want := read(path), crlf(top+ana+"\n"+rest+"\n"); got != want {
			t.Errorf("got:\n%q\nwant:\n%q", got, want)
		}
		write(home, "omar", "--file", path)
		if got, want := read(path), crlf(top+omar+"\n"+rest+"\n"); got != want {
			t.Errorf("replaced:\n%q\nwant:\n%q", got, want)
		}
		os.WriteFile(path, []byte(crlf(global)), 0o600)
		write(home, "ana", "--file", path)
		if got, want := read(path), crlf(global+"\n\n"+ana); got != want {
			t.Errorf("at the end:\n%q\nwant:\n%q", got, want)
		}
	})

	t.Run("a link followed", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symbolic links need a privilege on Windows")
		}
		home := t.TempDir()
		real := filepath.Join(home, "dotfiles", "ssh_config")
		os.MkdirAll(filepath.Dir(real), 0o700)
		os.WriteFile(real, []byte(mine), 0o600)
		os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
		link := filepath.Join(home, ".ssh", "config")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		r := write(home, "ana")
		if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the link is gone: %v %v", info, err)
		}
		if got := read(real); got != top+ana+"\n"+rest {
			t.Errorf("the file it names:\n%s", got)
		}
		if !strings.Contains(r.stdout, "Added the Bunkhouse entries to "+real+",") {
			t.Errorf("it does not name the file it changed: %s", r.stdout)
		}
	})

	t.Run("a path that is no link named as given", func(t *testing.T) {
		// A directory on the way that is a link stands in for any other
		// spelling of the path, such as a short name on Windows: what the
		// command says names the file as the person gave it.
		if runtime.GOOS == "windows" {
			t.Skip("symbolic links need a privilege on Windows; the other subtests' short temporary names show it there")
		}
		home := t.TempDir()
		os.MkdirAll(filepath.Join(home, "real"), 0o700)
		if err := os.Symlink(filepath.Join(home, "real"), filepath.Join(home, "via")); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(home, "via", "config")
		os.WriteFile(path, []byte(global), 0o600)
		r := write(home, "ana", "--file", path)
		if !strings.Contains(r.stdout, "at the end of "+path+", and kept the file as it was in "+path+".bunkhouse-backup.") {
			t.Errorf("it says: %s", r.stdout)
		}
	})

	t.Run("broken markers refused, the file left alone", func(t *testing.T) {
		for name, content := range map[string]string{
			"BEGIN without END": mine + "\n# BEGIN bunkhouse\nHost x\n",
			"END without BEGIN": mine + "\n# END bunkhouse\n",
			"two BEGIN lines":   ana + ana,
		} {
			home := t.TempDir()
			path := filepath.Join(home, "config")
			os.WriteFile(path, []byte(content), 0o600)
			r := sshConfigRun(t, home, "ana", "--dir", dir, "--write", "--file", path)
			if r.code != 1 || !strings.Contains(r.stderr, "by hand") {
				t.Errorf("%s: %s", name, r)
			}
			if read(path) != content {
				t.Errorf("%s: the file changed", name)
			}
			if _, err := os.Stat(path + ".bunkhouse-backup"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: a backup: %v", name, err)
			}
		}
	})
}

// hostMatches reports whether a Host line's names match host, as ssh
// matches them: a name, or a stem and *.
func hostMatches(names []string, host string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		if stem, ok := strings.CutSuffix(n, "*"); ok {
			return strings.HasPrefix(host, stem)
		}
		return n == host
	})
}

// ssh-config and bunkhouse access say the same: the machines the Host line
// matches are those where the person may log in, and the admin account's
// comment names those where it has root, as access --json shows them for
// each machine, from the part of a machine with several tags and from its
// tag's part otherwise.
func TestSSHConfigAgreesWithAccess(t *testing.T) {
	dir := sshPolicy(t)
	r := access(t, "--dir", dir, "--json")
	var report accessReport
	if err := json.Unmarshal([]byte(r.stdout), &report); r.code != 0 || err != nil {
		t.Fatalf("%v\n%s", err, r)
	}
	grants := map[string]accessGrants{} // by machine
	for _, tag := range report.Tags {
		for _, m := range tag.Machines {
			grants[m] = tag.accessGrants
		}
	}
	for _, m := range report.Machines {
		grants[m.Name] = m.accessGrants
	}
	if len(grants) != 8 {
		t.Fatalf("access lists %d machines, want the fixture's 8", len(grants))
	}
	for _, u := range sshPeople {
		t.Run(u, func(t *testing.T) {
			var login, admin []string
			for _, m := range sortedKeys(grants) {
				g := grants[m]
				if slices.Contains(g.Login, u) {
					login = append(login, m)
				}
				if slices.ContainsFunc(g.Admins, func(a accessAdmin) bool {
					return a.Owner == u && a.Active && (a.Standing || slices.ContainsFunc(a.Tickets, func(t accessTicket) bool { return t.Host == "" || t.Host == m }))
				}) {
					admin = append(admin, m)
				}
			}
			c := sshConfigRun(t, t.TempDir(), u, "--dir", dir)
			if c.code != 0 {
				t.Fatalf("%s", c)
			}
			var hostLine []string
			comments := ""
			for line := range strings.SplitSeq(c.stdout, "\n") {
				if rest, ok := strings.CutPrefix(line, "Host "); ok {
					hostLine = strings.Fields(rest)
				}
				if rest, ok := strings.CutPrefix(line, "# "); ok {
					comments += rest + " "
				}
			}
			var matched []string
			for _, m := range sortedKeys(grants) {
				if hostMatches(hostLine, m) {
					matched = append(matched, m)
				}
			}
			if !slices.Equal(matched, login) {
				t.Errorf("the Host line %q matches %q; access says %s logs in to %q", hostLine, matched, u, login)
			}
			_, rest, _ := strings.Cut(comments, "has root on ")
			said, _, _ := strings.Cut(rest, ".")
			var root []string
			if said != "" {
				root = strings.Split(strings.ReplaceAll(said, " and ", ", "), ", ")
			}
			if !slices.Equal(root, admin) && !(len(admin) == 0 && strings.Contains(comments, "has root on no machine")) {
				t.Errorf("the comment says %s-admin has root on %q; access says %q", u, root, admin)
			}
		})
	}
}

// OpenSSH reads the entries as they are meant: ssh -G, which prints the
// settings it would use for a host and connects to nothing, gives the
// person's username and key for a machine of theirs, the admin key first
// for the admin account, and nothing of theirs for any other host.
func TestSSHConfigOpenSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ssh -G prints Windows paths differently; the entries are the same")
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}
	dir := sshPolicy(t)
	home := t.TempDir()
	path := filepath.Join(home, "config")
	// A Host * block that sets User, as many files have at the top.
	os.WriteFile(path, []byte("Host *\n    User someoneelse\n"), 0o600)
	for _, u := range []string{"omar", "ana"} {
		if r := sshConfigRun(t, home, u, "--dir", dir, "--write", "--file", path); r.code != 0 {
			t.Fatalf("%s", r)
		}
	}
	// ana's block is the file's now; omar's was replaced.
	settings := func(args ...string) map[string][]string {
		t.Helper()
		cmd := exec.Command(ssh, append([]string{"-G", "-F", path}, args...)...)
		cmd.Env = append(os.Environ(), "HOME="+home)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh -G %q: %v\n%s", args, err, out)
		}
		got := map[string][]string{}
		for line := range strings.SplitSeq(string(out), "\n") {
			if k, v, ok := strings.Cut(line, " "); ok {
				got[k] = append(got[k], v)
			}
		}
		return got
	}
	// ssh -G prints a key's path as the file gives it.
	key := func(name string) string { return "~/.ssh/" + name }

	g := settings("dev-02")
	if !slices.Equal(g["user"], []string{"ana"}) || !slices.Equal(g["identityfile"], []string{key("id_ed25519")}) || !slices.Equal(g["identitiesonly"], []string{"yes"}) || !slices.Equal(g["hostname"], []string{"dev-02"}) {
		t.Errorf("ssh -G dev-02: user %q, identityfile %q, identitiesonly %q, hostname %q", g["user"], g["identityfile"], g["identitiesonly"], g["hostname"])
	}
	g = settings("gpu-1")
	if !slices.Equal(g["user"], []string{"someoneelse"}) || !slices.Equal(g["identitiesonly"], []string{"no"}) {
		t.Errorf("ssh -G gpu-1, not ana's: user %q, identitiesonly %q", g["user"], g["identitiesonly"])
	}

	// omar's block, with its admin account.
	if r := sshConfigRun(t, home, "omar", "--dir", dir, "--write", "--file", path); r.code != 0 {
		t.Fatalf("%s", r)
	}
	g = settings("gpu-2")
	if !slices.Equal(g["user"], []string{"omar"}) || g["identityfile"][0] != key("id_ed25519") {
		t.Errorf("ssh -G gpu-2: user %q, identityfile %q", g["user"], g["identityfile"])
	}
	for _, host := range []string{"omar-admin@gpu-2", "omar-admin@gpu-9"} {
		g = settings(host)
		if !slices.Equal(g["user"], []string{"omar-admin"}) || g["identityfile"][0] != key("id_ed25519_sk_admin") || !slices.Equal(g["identitiesonly"], []string{"yes"}) {
			t.Errorf("ssh -G %s: user %q, identityfile %q, identitiesonly %q", host, g["user"], g["identityfile"], g["identitiesonly"])
		}
	}
	if g = settings("-l", "omar-admin", "gpu-1"); g["identityfile"][0] != key("id_ed25519_sk_admin") {
		t.Errorf("ssh -G -l omar-admin gpu-1: identityfile %q", g["identityfile"])
	}
}
