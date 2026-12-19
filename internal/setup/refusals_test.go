package setup

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing/sshsig"
)

// The day-to-day commands refuse what they cannot do, with the exit code
// and the reason, and leave the working copy as it was.
func TestDayToDayRefusals(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir))
	head := w.git(dir, "rev-parse", "HEAD")
	noKeys := w.writeFile("none.pub", "# no key here\n\n")
	entry := "  dev-2:\n    host_key: \"" + verifytest.HostKey("dev-2") + "\"\n    age_recipient: " + ageRecipient + "\n    tags: [tag:dev]\n    enrolled_at: 2026-12-17T09:30:00Z\n"
	delete(w.env, "GITHUB_TOKEN")

	for _, tc := range []struct {
		name  string
		stdin string
		args  []string
		code  int
		want  string
	}{
		{"machine add: a name that is not a host name", "", []string{"machine", "add", "--tags", "tag:dev", "--name", "Dev_2"}, cli.ExitUsage, `--name "Dev_2" is not a host name`},
		{"machine add: an argument", "", []string{"machine", "add", "--tags", "tag:dev", "dev-2"}, cli.ExitUsage, `unexpected argument "dev-2"`},
		{"machine add: nowhere to fetch from", "", []string{"machine", "add", "--tags", "tag:dev"}, cli.ExitFailure, "give --bundle"},
		{"machine accept: an argument", entry, []string{"machine", "accept", "dev-2"}, cli.ExitUsage, `unexpected argument "dev-2"`},
		{"machine accept: no such file", "", []string{"machine", "accept", "--from", "/nonexistent/entry"}, cli.ExitFailure, "/nonexistent/entry"},
		{"machine accept: not an entry", "  dev-2:\n    colour: blue\n", []string{"machine", "accept"}, cli.ExitFailure, `the entry has a line that is not one of its keys: "colour: blue"`},
		{"machine accept: two sets of tags", entry, []string{"machine", "accept", "--tags", "tag:ops"}, cli.ExitFailure, "the entry has the tags tag:dev and --tags gives tag:ops: give one"},
		{"machine remove: no name", "", []string{"machine", "remove"}, cli.ExitUsage, "give the machine's name, once"},
		{"machine remove: not a machine's name", "", []string{"machine", "remove", "Dev_2"}, cli.ExitUsage, `"Dev_2" is not a machine's name`},
		{"machine remove: not listed", "", []string{"machine", "remove", "dev-9", "--yes"}, cli.ExitFailure, "dev-9"},
		{"person add: no such key file", "", []string{"person", "add", "sarah", "Sarah Chen", "--key", "/nonexistent/sarah.pub"}, cli.ExitFailure, "/nonexistent/sarah.pub"},
		{"person add: a key file with no key", "", []string{"person", "add", "sarah", "Sarah Chen", "--key", noKeys}, cli.ExitFailure, "holds no key"},
		{"person add: GitHub keys with no token", "", []string{"person", "add", "sarah", "Sarah Chen", "--github", "sarah"}, cli.ExitFailure, "--github sarah needs a GitHub token"},
		{"person add: an unknown option", "", []string{"person", "add", "--nope"}, cli.ExitUsage, "-nope"},
		{"person remove: not listed", "", []string{"person", "remove", "nobody"}, cli.ExitFailure, "nobody"},
		{"person restore: two names", "", []string{"person", "restore", "a", "b"}, cli.ExitUsage, "give one username"},
		{"person remove: not a policy directory", "", []string{"person", "remove", "sarah", "--dir", w.root}, cli.ExitFailure, "is not a policy directory"},
		{"person remove: an org_id that is not one", "", []string{"person", "remove", "sarah", "--org", "acme"}, cli.ExitFailure, `"acme" is not an org_id`},
		{"person remove: an org not set up here", "", []string{"person", "remove", "sarah", "--org", "org-zzzzzzzzzz"}, cli.ExitFailure, "init has not set up org-zzzzzzzzzz on this machine"},
		{"bundle-key replace: an unknown option", "", []string{"bundle-key", "replace", "--nope"}, cli.ExitUsage, "-nope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := w.command(w.root, tc.stdin, tc.args...)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("exit %d, stderr:\n%s\nwant exit %d and %q", r.code, r.stderr, tc.code, tc.want)
			}
			if st := w.git(dir, "status", "--porcelain"); st != "" || w.git(dir, "rev-parse", "HEAD") != head {
				t.Errorf("left behind:\n%s", st)
			}
		})
	}
}

// Where the settings init kept cannot say which organisation, or cannot be
// read, the commands say so and point to the option that does.
func TestSettingsRefusals(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir))

	// Someone with no settings, outside a policy directory.
	w.person = "sam"
	if r := w.command(w.root, "", "person", "remove", "tim"); r.code == 0 || !strings.Contains(r.stderr, "init has set nothing up on this machine") || !strings.Contains(r.stderr, "give the policy directory with --dir") {
		t.Errorf("no settings: %s", r)
	}

	// Two organisations set up here, and no anchor configured to say
	// which: that is for --org.
	for _, id := range []string{"org-aaaaaaaaaa", "org-bbbbbbbbbb"} {
		if err := saveSettings(w.deps(false), &settings{OrgID: id, Host: "dir", Dir: dir}); err != nil {
			t.Fatal(err)
		}
	}
	if r := w.command(w.root, "", "person", "remove", "tim"); r.code == 0 || !strings.Contains(r.stderr, "init set up org-aaaaaaaaaa, org-bbbbbbbbbb on this machine: say which with --org") {
		t.Errorf("two organisations: %s", r)
	}
	// Settings that are not JSON are named.
	settingsFile := filepath.Join(w.config(), "bunkhouse", "setup", "org-bbbbbbbbbb.json")
	os.WriteFile(settingsFile, []byte("{"), 0o600)
	if r := w.command(w.root, "", "person", "remove", "tim", "--org", "org-bbbbbbbbbb"); r.code == 0 || !strings.Contains(r.stderr, settingsFile) {
		t.Errorf("broken settings: %s", r)
	}
	w.person = "tim"
	if st := w.git(dir, "status", "--porcelain"); st != "" || !strings.Contains(people(t, dir), "tim:") || strings.Contains(people(t, dir), "removed") {
		t.Errorf("a refusal changed the policy: %q", st)
	}

	// Settings are kept only for an org_id.
	if err := saveSettings(w.deps(false), &settings{OrgID: "acme"}); err == nil || !strings.Contains(err.Error(), `"acme" is not an org_id`) {
		t.Errorf("saving settings for acme: %v", err)
	}

	// admins.yaml that names no org_id is not a policy directory.
	odd := filepath.Join(w.root, "odd")
	os.MkdirAll(odd, 0o755)
	os.WriteFile(filepath.Join(odd, "admins.yaml"), []byte("schema: 1\n"), 0o644)
	if r := w.command(w.root, "", "person", "remove", "tim", "--dir", odd); r.code == 0 || !strings.Contains(r.stderr, "admins.yaml names no org_id") {
		t.Errorf("no org_id: %s", r)
	}
}

// On a terminal, machine accept reads the pasted entry up to the first
// blank line after it, so the person need not send the end of input.
func TestReadEntryOnATerminal(t *testing.T) {
	w := newWorld(t)
	d := w.deps(true)
	pasted := "This host's entry for machines/enrolled.yaml, under hosts:\n\n  dev-2:\n    host_key: \"ed25519:AAAA\"\n    tags: [tag:dev]\n\nWaiting for an admin.\n"
	var out bytes.Buffer
	got, err := readEntry(&cli.Env{Stdin: strings.NewReader(pasted), Stdout: &out}, d, "")
	if err != nil || got != "This host's entry for machines/enrolled.yaml, under hosts:\n\n  dev-2:\n    host_key: \"ed25519:AAAA\"\n    tags: [tag:dev]\n\n" {
		t.Errorf("readEntry = %q, %v", got, err)
	}
	if !strings.Contains(out.String(), "Paste the entry the machine printed, then an empty line:") {
		t.Errorf("prompt: %q", out.String())
	}
	// The end of input ends it too.
	got, err = readEntry(&cli.Env{Stdin: strings.NewReader("  dev-2:\n    host_key: x"), Stdout: &out}, d, "")
	if err != nil || got != "  dev-2:\n    host_key: x" {
		t.Errorf("readEntry to the end = %q, %v", got, err)
	}
}

// Each option of init that cannot be carried out is refused, naming the
// option, before anything is asked, created or written.
func TestInitOptionRefusals(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	w.version = "1.0.0"
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"a team name that is not one", []string{"--host", "git", "--team", "?!"}, `--team: "?!": a team name is letters`},
		{"a domain that is not one", []string{"--host", "git", "--domain", "example"}, `--domain: "example" is not a domain`},
		{"a branch that is not one", []string{"--host", "git", "--branch", "a..b"}, "--branch:"},
		{"--dev-source with a release", []string{"--host", "git", "--dev-source", "bunkhouse-dev/bunkhouse"}, "--dev-source is for a development build of bunkhouse with --host github; this is bunkhouse 1.0.0"},
		{"a quorum that is not three numbers", []string{"--host", "git", "--quorum", "2,1"}, `--quorum: "2,1" is not three numbers`},
		{"--bundle-key with GitHub", []string{"--bundle-key", "build-1=AAAA"}, "--bundle-key is for --host git or dir"},
		{"a bundle key with no name", []string{"--host", "git", "--bundle-key", "AAAA"}, "--bundle-key is NAME=KEY"},
		{"an expiry outside UTC", []string{"--host", "git", "--bundle-key-expires", "2027-03-17T09:30:00+01:00"}, "--bundle-key-expires is a time such as 2027-03-17T09:30:00Z, in UTC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(w.root, "p-"+strings.ReplaceAll(tc.name, " ", "-"))
			r := w.run(false, "", append([]string{"--yes", "--admin", "tim=" + pub, "--dir", dir}, tc.args...)...)
			if r.code != cli.ExitFailure || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("exit %d, stderr:\n%s\nwant %q", r.code, r.stderr, tc.want)
			}
			if _, err := os.Stat(dir); err == nil {
				t.Errorf("init made %s", dir)
			}
		})
	}
	// With a development build, --dev-source must name a repository.
	w.version = "0.1.0-dev"
	if r := w.run(false, "", "--yes", "--admin", "tim="+pub, "--dir", filepath.Join(w.root, "dev"), "--dev-source", "not a repo"); r.code != cli.ExitFailure || !strings.Contains(r.stderr, "--dev-source:") {
		t.Errorf("a --dev-source that is not OWNER/REPO: %s", r)
	}
}

// The answers init checks on a terminal: each refusal says why.
func TestAnswerChecks(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "admins.yaml"), []byte("schema: 1\n"), 0o644)
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"an admin name taken", checkAdminName([]string{"tim"})("tim"), "tim is an admin already"},
		{"an admin name that is not one", checkAdminName(nil)("Tim"), ""},
		{"an empty answer", nonEmpty("  "), "an answer is needed"},
		{"a team name too long", checkTeam(strings.Repeat("a", 65)), "at most 64"},
		{"no directory", checkNewDir(""), "an answer is needed"},
		{"a directory with a policy", checkNewDir(dir), "has admins.yaml already"},
	} {
		if tc.err == nil || !strings.Contains(tc.err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error with %q", tc.name, tc.err, tc.want)
		}
	}
	for name, err := range map[string]error{
		"a free admin name": checkAdminName([]string{"tim"})("priya"),
		"an answer":         nonEmpty("x"),
		"a new directory":   checkNewDir(filepath.Join(dir, "new")),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The team's default is the current directory's name, when it is one.
	t.Chdir(dir)
	if got := defaultTeam(); got != filepath.Base(dir) {
		t.Errorf("defaultTeam in %s = %q", dir, got)
	}
	odd := filepath.Join(dir, "#odd")
	os.Mkdir(odd, 0o755)
	t.Chdir(odd)
	if got := defaultTeam(); got != "Our team" {
		t.Errorf("defaultTeam in %s = %q", odd, got)
	}
}

// saveBundleKey says where it could not keep the key, and writes nothing
// when the configuration directory is unknown or in the way.
func TestSaveBundleKeyRefusals(t *testing.T) {
	w := newWorld(t)
	_, key, _ := ed25519.GenerateKey(nil)
	d := w.deps(false)
	d.configDir = func() (string, error) { return "", errors.New("$HOME is not defined") }
	if _, err := saveBundleKey(d, "org-aaaaaaaaaa", "build-1", key); err == nil || err.Error() != "the user's configuration directory: $HOME is not defined" {
		t.Errorf("no configuration directory: %v", err)
	}
	d = w.deps(false)
	os.MkdirAll(filepath.Join(w.config(), "bunkhouse"), 0o700)
	os.WriteFile(filepath.Join(w.config(), "bunkhouse", "bundle-keys"), nil, 0o600)
	if _, err := saveBundleKey(d, "org-aaaaaaaaaa", "build-1", key); err == nil || !strings.Contains(err.Error(), "bundle-keys") {
		t.Errorf("a file in the way: %v", err)
	}
}

// The exported commands are the ones the tests run, with the machine's
// own dependencies: each prints its usage for -h.
func TestExportedCommands(t *testing.T) {
	for _, c := range []cli.Command{Init(), Sign(), Machine(), Person(), BundleKey()} {
		var out bytes.Buffer
		p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{c}}
		code := p.Run(t.Context(), &cli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out}, []string{c.Name, "-h"})
		if code != cli.ExitOK || !strings.Contains(out.String(), "bunkhouse "+c.Name) {
			t.Errorf("%s -h: exit %d\n%s", c.Name, code, out.String())
		}
	}
}

// person add --github refuses a handle GitHub does not know, and one whose
// keys are all of types not allowed for logins, and adds nothing.
func TestPersonGitHubRefusals(t *testing.T) {
	w := newWorld(t)
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	w.gh.Keys["sarah"] = []string{"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7"}
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--admin", "tim="+tomPub, "--dir", dir))
	pulls := len(w.gh.Repo("tim", "bunkhouse-policy").Pulls)

	if r := w.command(dir, "", "person", "add", "sarah", "Sarah Chen", "--github", "sarah"); r.code != cli.ExitFailure ||
		!strings.Contains(r.stderr, "GitHub lists no key of an allowed type for sarah") || !strings.Contains(r.stdout, "Left out 1 of sarah's GitHub keys") {
		t.Errorf("only RSA keys: %s", r)
	}
	if r := w.command(dir, "", "person", "add", "nobody", "No Body", "--github", "nobody"); r.code != cli.ExitFailure || !strings.Contains(r.stderr, "GitHub has no account nobody") {
		t.Errorf("an unknown handle: %s", r)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" || len(w.gh.Repo("tim", "bunkhouse-policy").Pulls) != pulls || strings.Contains(people(t, dir), "sarah") {
		t.Errorf("a refusal changed something: %q", st)
	}
}

// init refuses before asking questions or creating GitHub repositories when
// git has no author identity set, while --host dir needs no git identity.
func TestInitWithoutGitIdentity(t *testing.T) {
	w := newWorld(t)
	timPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	noIdentCfg := filepath.Join(w.root, "no-ident.gitconfig")
	os.WriteFile(noIdentCfg, []byte("[user]\n\tuseConfigOnly = true\n"), 0o644)
	w.gitEnv = []string{
		"GIT_AUTHOR_NAME=", "GIT_AUTHOR_EMAIL=",
		"GIT_COMMITTER_NAME=", "GIT_COMMITTER_EMAIL=",
		"EMAIL=",
		"GIT_CONFIG_GLOBAL=" + noIdentCfg, "GIT_CONFIG_NOSYSTEM=1",
	}

	dir := filepath.Join(w.root, "tim", "policy")
	r := w.run(false, "", "--yes", "--admin", "tim="+timPub, "--dir", dir)
	if r.code != cli.ExitFailure || !strings.Contains(r.stderr, "git config --global user.name") {
		t.Fatalf("without git identity: %s", r)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("created %s despite missing git identity", dir)
	}
	if w.gh.Repo("tim", "bunkhouse-policy") != nil || w.gh.Repo("tim", "bunkhouse-bundles") != nil {
		t.Error("created GitHub repositories despite missing git identity")
	}

	// --host dir makes no Git commit, so it succeeds without a git identity.
	plainDir := filepath.Join(w.root, "tim", "plain")
	w.must(w.run(false, "", "--yes", "--host", "dir", "--admin", "tim="+timPub, "--dir", plainDir))
}
