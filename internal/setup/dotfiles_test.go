package setup

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/dotfiles"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing/sshsig"
)

// dotDeps are the world's deps for bunkhouse dotfiles: no host here
// unless viewDir names one, and ssh as remote says.
func (w *world) dotDeps(viewDir string, remote dotfiles.SSH) dotDeps {
	if viewDir == "" {
		viewDir = filepath.Join(w.root, "no-host")
	}
	return dotDeps{
		deps:      w.deps(false),
		viewDir:   viewDir,
		viewOwner: uint32(os.Getuid()),
		dirs: func(account string) dotfiles.Dirs {
			return dotfiles.Dirs{
				Team:  filepath.Join(w.root, "host", "team"),
				Own:   filepath.Join(w.root, "host", "accounts", account),
				Admin: filepath.Join(w.root, "host", "admin-dotfiles", account),
			}
		},
		ssh:      remote,
		hostname: func() (string, error) { return "gpu-1", nil },
	}
}

// dot runs "bunkhouse dotfiles ARGS" as w.person.
func (w *world) dot(d dotDeps, args ...string) result {
	w.t.Helper()
	return w.dotIn(d, "", args...)
}

// dotIn runs it with stdin.
func (w *world) dotIn(d dotDeps, stdin string, args ...string) result {
	w.t.Helper()
	w.t.Setenv("XDG_CONFIG_HOME", w.config())
	w.t.Setenv("APPDATA", w.config())
	w.t.Setenv("HOME", w.home())
	w.t.Setenv("USERPROFILE", w.home())
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{dotfilesCommand(d)}}
	code := p.Run(context.Background(), env, append([]string{"dotfiles"}, args...))
	return result{code, stdout.String(), stderr.String()}
}

// homeFile writes a file in w.person's home.
func (w *world) homeFile(path, content string, mode os.FileMode) {
	w.t.Helper()
	name := filepath.Join(w.home(), filepath.FromSlash(path))
	os.MkdirAll(filepath.Dir(name), 0o755)
	if err := os.WriteFile(name, []byte(content), mode); err != nil {
		w.t.Fatal(err)
	}
	os.Chmod(name, mode)
}

func (w *world) readHome(path string) string {
	data, _ := os.ReadFile(filepath.Join(w.home(), filepath.FromSlash(path)))
	return string(data)
}

func has(t *testing.T, r result, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(r.stdout+r.stderr, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
}

// teamOfTwo is an organisation in local Git: tim, its admin, and sarah.
func teamOfTwo(t *testing.T) (*world, string) {
	w := newWorld(t)
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+tomPub, "--dir", dir, "--name", "Ana Okafor"))
	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub))
	return w, dir
}

// A normal account's own files (owner decision 2), the team's, and every
// subcommand on a laptop.
func TestDotfilesLaptop(t *testing.T) {
	w, dir := teamOfTwo(t)
	d := w.dotDeps("", nil)

	// sarah has a working copy and no settings; her key says who she is.
	w.person = "sarah"
	w.homeFile(".vimrc", "set number\n", 0o644)
	r := w.dot(d, "push", ".vimrc", "--dir", dir)
	if r.code == 0 {
		t.Fatalf("a new file without --yes or a terminal: %s", r)
	}
	has(t, r, ".vimrc is not managed yet: give --yes to start managing it")
	r = w.must(w.dot(d, "push", "~/.vimrc", "--dir", dir, "--yes"))
	has(t, r, "Your own dotfiles (people/dotfiles/sarah/), from your home:", "  .vimrc: new: not managed until now",
		"+++ your home: .vimrc", "+set number", "Committed on main",
		"The next build publishes it, and you get it at your next login on each machine where you may log in, unless you changed your copy there.")
	if got := string(mustRead(t, filepath.Join(dir, "people/dotfiles/sarah/.vimrc"))); got != "set number\n" {
		t.Errorf("the file: %q", got)
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Change sarah's own dotfiles: .vimrc" {
		t.Errorf("commit %q", log)
	}

	// An executable file travels as one.
	w.homeFile(".local/bin/hello", "#!/bin/sh\necho hi\n", 0o755)
	r = w.must(w.dot(d, "push", ".local/bin/hello", "--dir", dir, "--yes"))
	want := "100755 "
	if runtime.GOOS == "windows" {
		// A Windows home cannot tell, and says so.
		want = "100644 "
		has(t, r, ".local/bin/hello: Windows cannot tell whether it is executable, so it is pushed as not executable (0644).")
	}
	if ls := w.git(dir, "ls-files", "-s", "people/dotfiles/sarah/.local/bin/hello"); !strings.HasPrefix(ls, want) {
		t.Errorf("mode: %s", ls)
	}

	// status, then a change: status, diff, and push with no names.
	r = w.must(w.dot(d, "status", "--dir", dir))
	has(t, r, "Dotfiles of sarah, from "+dir+", compared with your home:", ".vimrc            yours; same in your home")
	w.homeFile(".vimrc", "set nonumber\n", 0o644)
	r = w.must(w.dot(d, "status", "--dir", dir))
	has(t, r, ".vimrc            yours; changed in your home", "bunkhouse dotfiles diff shows how they differ. To keep yours: bunkhouse dotfiles push.")
	r = w.must(w.dot(d, "diff", "--dir", dir))
	has(t, r, "--- people/dotfiles/sarah/.vimrc\n+++ ~/.vimrc\n@@ -1 +1 @@\n-set number\n+set nonumber\n")
	r = w.must(w.dot(d, "push", "--dir", dir))
	has(t, r, "  .vimrc: changed")
	if strings.Contains(r.stdout, "hello") {
		t.Errorf("an unchanged file was pushed:\n%s", r)
	}
	has(t, w.must(w.dot(d, "push", "--dir", dir)), "Nothing to push: your home has the policy's version of every dotfile in people/dotfiles/sarah/.")

	// tim changes the team's dotfiles: he is told who they reach.
	w.person = "tim"
	w.homeFile(".bashrc", "# team\n", 0o644)
	r = w.must(w.dot(d, "push", "--team", ".bashrc", "--yes"))
	has(t, r, "The team's dotfiles (dotfiles/), from your home:",
		"The team's dotfiles reach every normal account on every machine where it may log in: 2 people (tim, sarah). Anyone who changed their copy keeps it.",
		"every normal account gets it at their next login")
	if got := string(mustRead(t, filepath.Join(dir, "dotfiles/.bashrc"))); got != "# team\n" {
		t.Errorf("team file %q", got)
	}

	// sarah gets it with pull, and pull keeps her edit.
	w.person = "sarah"
	r = w.must(w.dot(d, "status", "--dir", dir))
	has(t, r, ".bashrc           the team's; not in your home (bunkhouse dotfiles pull .bashrc)")
	r = w.must(w.dot(d, "pull", ".bashrc", "--dir", dir))
	has(t, r, "Put the policy's .bashrc in your home.")
	if w.readHome(".bashrc") != "# team\n" {
		t.Errorf("pulled %q", w.readHome(".bashrc"))
	}
	w.homeFile(".bashrc", "# mine\n", 0o644)
	r = w.must(w.dot(d, "pull", "--dir", dir))
	backup := ".local/state/bunkhouse/backup/2026-12-17T10-00-00Z"
	has(t, r, "Put the policy's .bashrc in your home; yours is kept in ~/"+backup+"/.bashrc.", "Your versions are in ~/"+backup+"/.")
	if w.readHome(backup+"/.bashrc") != "# mine\n" || w.readHome(".bashrc") != "# team\n" || w.readHome(".vimrc") != "set nonumber\n" {
		t.Errorf("after pull: %q %q", w.readHome(backup+"/.bashrc"), w.readHome(".bashrc"))
	}

	// Her changed team file becomes her own.
	w.homeFile(".bashrc", "# mine\n", 0o644)
	r = w.dot(d, "push", "--dir", dir)
	has(t, r, ".bashrc is the team's: give --yes to use yours in its place on every machine, or leave it out")
	r = w.must(w.dot(d, "push", ".bashrc", "--dir", dir, "--yes"))
	has(t, r, "  .bashrc: yours from now on, in place of the team's", "--- dotfiles/.bashrc\n+++ your home: .bashrc")
	r = w.must(w.dot(d, "status", "--dir", dir))
	has(t, r, ".bashrc           yours, in place of the team's; same in your home")

	// --team leaves out a file she has her own of, unless she names it.
	has(t, w.must(w.dot(d, "push", "--team", "--dir", dir, "--yes")), "Nothing to push")
	r = w.must(w.dot(d, "push", "--team", ".bashrc", "--dir", dir, "--yes"))
	has(t, r, "  .bashrc: changed", "--- dotfiles/.bashrc\n+++ your home: .bashrc", "These keep their own file in place of the team's: sarah (.bashrc).")

	// rm: hers goes, her copy stays; the team's is not hers to remove.
	r = w.must(w.dot(d, "rm", ".bashrc", "--dir", dir))
	has(t, r, "On your machines the team's .bashrc takes its place at your next login, unless you changed your copy there.",
		"The next build publishes it, and it takes effect at your next login on each machine, as said above.")
	if _, err := os.Stat(filepath.Join(dir, "people/dotfiles/sarah/.bashrc")); err == nil || w.readHome(".bashrc") != "# mine\n" {
		t.Errorf("rm: %v, home %q", err, w.readHome(".bashrc"))
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Stop managing .bashrc in sarah's own dotfiles" {
		t.Errorf("commit %q", log)
	}
	r = w.dot(d, "rm", ".bashrc", "--dir", dir)
	has(t, r, ".bashrc is the team's file, not yours: to stop managing it for everyone, bunkhouse dotfiles rm --team .bashrc")
	r = w.must(w.dot(d, "rm", ".local/bin/hello", "--dir", dir))
	if _, err := os.Stat(filepath.Join(dir, "people/dotfiles/sarah/.local")); err == nil {
		t.Error("rm left an empty directory")
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}
}

// On a terminal, push asks once about a new file, and about the team's.
func TestDotfilesAsks(t *testing.T) {
	w, dir := teamOfTwo(t)
	d := w.dotDeps("", nil)
	d.terminal = func(*cli.Env) bool { return true }
	w.homeFile(".bashrc", "# team\n", 0o644)
	r := w.dotIn(d, "n\n", "push", "--team", ".bashrc")
	has(t, r, "Manage .bashrc from now on? [Y/n]", "nothing was written")
	r = w.dotIn(d, "y\nn\n", "push", "--team", ".bashrc")
	has(t, r, "Change the team's dotfiles for everyone? [y/N]", "nothing was written")
	if _, err := os.Stat(filepath.Join(dir, "dotfiles/.bashrc")); err == nil {
		t.Error("written after no")
	}
	r = w.must(w.dotIn(d, "\ny\n", "push", "--team", ".bashrc"))
	has(t, r, "Committed on main")
}

// Every error of PLAN.md 1.2 names the file and the fix.
func TestDotfilesErrors(t *testing.T) {
	w, dir := teamOfTwo(t)
	d := w.dotDeps("", nil)
	w.person = "sarah"
	w.homeFile(".ssh/authorized_keys", "ssh-ed25519 AAAA\n", 0o600)
	w.homeFile(".big", strings.Repeat("x", 64<<10+1), 0o644)
	w.homeFile(".config/nvim/init.lua", "x\n", 0o644)
	os.Symlink(filepath.Join(w.home(), ".big"), filepath.Join(w.home(), ".profile"))
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"push", ".ssh/authorized_keys"}, ".ssh/authorized_keys is never installed: an account accepts only policy keys. Your keys go in people/keys/sarah.pub (or people/admin-keys/sarah.pub for your admin account)"},
		{[]string{"push", ".big"}, ".big is 65 KiB; one of your own dotfiles is at most 64 KiB (C1). Trim it, or keep it out of your dotfiles"},
		{[]string{"push", ".profile"}, ".profile is a symbolic link; Bunkhouse carries regular files. Push the file it points to by name"},
		{[]string{"push", ".config/nvim"}, ".config/nvim is a directory; Bunkhouse carries regular files, one by one. Name each file in it: bunkhouse dotfiles push .config/nvim/FILE"},
		{[]string{"push", "a b"}, `a b has the segment "a b", which Bunkhouse cannot carry`},
		{[]string{"push", "/etc/passwd"}, "/etc/passwd is outside your home"},
		{[]string{"push", ".nothing"}, ".nothing is not in your home"},
		{[]string{"push", "--admin", ".vimrc"}, "you have no admin account: people/admin-keys/sarah.pub does not exist. Ask an admin to add one"},
		{[]string{"push", "--team", "--admin", ".vimrc"}, "--team and --admin change two different sets of dotfiles: give one"},
		{[]string{"diff", ".zshrc"}, ".zshrc is not a dotfile Bunkhouse manages for sarah: bunkhouse dotfiles status lists them"},
		{[]string{"rm", ".zshrc"}, ".zshrc is not in people/dotfiles/sarah/: bunkhouse dotfiles status lists your dotfiles"},
	} {
		args := append(c.args, "--dir", dir)
		if c.args[0] != "diff" {
			args = append(args, "--yes")
		}
		r := w.dot(d, args...)
		if r.code == 0 || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%q: want %q\n%s", c.args, c.want, r)
		}
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}

	// Who she is: without her key, she says it once.
	os.RemoveAll(filepath.Join(w.home(), ".ssh"))
	has(t, w.dot(d, "status", "--dir", dir), "cannot tell which person you are in "+dir+": say it once with --as USERNAME")
	has(t, w.dot(d, "status", "--dir", dir, "--as", "bob"), "bob is not a person in people/people.yaml")
	w.must(w.dot(d, "status", "--dir", dir, "--as", "sarah"))
	has(t, w.must(w.dot(d, "status", "--dir", dir)), "Dotfiles of sarah")
}

// What next says, by who signed and the quorum (PLAN.md 1.1).
func TestDotfilesNextSteps(t *testing.T) {
	var out bytes.Buffer
	p := &load.Policy{Admins: &load.Admins{Admins: []load.Admin{{Name: "tim"}, {Name: "priya"}, {Name: "sam"}}}}
	p.Admins.Quorum.Privileged.V = 2
	x := &dotWhere{ui: &prompter{out: &out}, p: p, me: "tim", w: &workspace{branch: "main", target: "bunkhouse/admin-dotfiles-tim", proposal: "https://example.invalid/pull/7"}}
	x.next(dotfiles.Admin, true, "tim", false, false)
	want := "Signed by tim. It needs 1 more admin signature before a build accepts it: priya or sam runs bunkhouse sign --cosign on https://example.invalid/pull/7.\n" +
		"Someone with merge rights reviews it. After the merge the next build publishes it, and each machine where tim-admin is active installs it within minutes.\n"
	if out.String() != want {
		t.Errorf("got\n%s", out.String())
	}
	out.Reset()
	x.me = "sarah"
	x.w.proposal = ""
	x.next(dotfiles.Admin, false, "", false, false)
	want = "An admin signs it before it is merged: tim, priya or sam runs bunkhouse sign on bunkhouse/admin-dotfiles-tim.\n" +
		"Once bunkhouse/admin-dotfiles-tim is merged into main, the next build publishes it, and each machine where sarah-admin is active installs it within minutes.\n"
	if out.String() != want {
		t.Errorf("got\n%s", out.String())
	}
}

// push --from reads the files from a machine over ssh.
func TestDotfilesFrom(t *testing.T) {
	w, dir := teamOfTwo(t)
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	remote := t.TempDir()
	os.WriteFile(filepath.Join(remote, ".tmux.conf"), []byte("set -g mouse on\n"), 0o644)
	var targets []string
	d := w.dotDeps("", func(ctx context.Context, target, command string) ([]byte, error) {
		targets = append(targets, target)
		cmd := exec.CommandContext(ctx, "sh", "-c", command)
		cmd.Dir = remote
		return cmd.Output()
	})
	w.person = "sarah"
	r := w.must(w.dot(d, "push", "--from", "gpu-1", ".tmux.conf", "--dir", dir, "--yes"))
	has(t, r, "Reading 1 file from sarah@gpu-1 over ssh...", "Your own dotfiles (people/dotfiles/sarah/), from your home on gpu-1:", "+set -g mouse on")
	if got := string(mustRead(t, filepath.Join(dir, "people/dotfiles/sarah/.tmux.conf"))); got != "set -g mouse on\n" || !slices.Equal(targets, []string{"sarah@gpu-1"}) {
		t.Errorf("%q, %v", got, targets)
	}
	// With no names, every managed file is read there.
	os.WriteFile(filepath.Join(remote, ".tmux.conf"), []byte("set -g mouse off\n"), 0o644)
	r = w.must(w.dot(d, "push", "--from", "gpu-1", "--dir", dir))
	has(t, r, "  .tmux.conf: changed", "-set -g mouse on\n+set -g mouse off")

	if got, _ := sshTarget("gpu-1", "tim", true); got != "tim-admin@gpu-1" {
		t.Error(got)
	}
	if _, err := sshTarget("-oProxyCommand=x", "tim", false); err == nil {
		t.Error("an option as a machine")
	}
}

func TestDotfilesHelp(t *testing.T) {
	w := newWorld(t)
	r := w.dot(w.dotDeps("", nil), "--help")
	for _, sub := range []string{"status", "diff", "push", "pull", "rm"} {
		if !strings.Contains(r.stdout, "\n  "+sub+" ") {
			t.Errorf("--help lacks %s:\n%s", sub, r)
		}
	}
	r = w.dot(w.dotDeps("", nil), "push", "-h")
	has(t, r, "usage: bunkhouse dotfiles push [FILE...] [--admin | --team] [--from MACHINE] [options]", "-from")
}
