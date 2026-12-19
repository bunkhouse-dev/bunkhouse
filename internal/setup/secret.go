package setup

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/secrets"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// Secret is bunkhouse secret: team secrets in secrets/, under C1's
// secrets/access.yaml and SOPS profile. Each everyday task is one command
// that edits the files, checks them, signs when the change needs it,
// commits and proposes, and says what happens next (PLAN, section 1).
func Secret() cli.Command { return secretCommand(osDeps(), osSecretDeps()) }

// secretDeps are the parts of the world that only bunkhouse secret uses.
type secretDeps struct {
	// viewDir is where an enrolled machine keeps each account's view:
	// accountview.Dir.
	viewDir string

	// viewOwner is who must own a view: root, except in tests.
	viewOwner uint32

	// ssh runs a command on a machine as dest (user@host) and returns its
	// standard output: the reseal of a root-only secret.
	ssh func(ctx context.Context, dest string, args []string, stderr io.Writer) ([]byte, error)

	// privateDir reports whether the editor has a private directory for
	// the value, given $XDG_RUNTIME_DIR: secrets.HasPrivateDir. Where it
	// has none, as on macOS, a value is typed at a hidden prompt.
	privateDir func(runtimeDir string) bool
}

func osSecretDeps() secretDeps {
	return secretDeps{viewDir: accountview.Dir, ssh: runSSH, privateDir: secrets.HasPrivateDir}
}

// runSSH runs ssh dest args and returns at most a secret file's worth of
// its standard output.
func runSSH(ctx context.Context, dest string, args []string, stderr io.Writer) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "ssh", append([]string{"-o", "BatchMode=yes", "--", dest}, args...)...)
	var out bytes.Buffer
	cmd.Stdout = &limitWriter{w: &out, left: sopsfile.MaxFile + 1}
	cmd.Stderr = stderr
	err := cmd.Run()
	return out.Bytes(), err
}

type limitWriter struct {
	w    io.Writer
	left int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > l.left {
		p = p[:l.left]
	}
	l.left -= len(p)
	if _, err := l.w.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}

func secretCommand(d deps, sd secretDeps) cli.Command {
	sub := func(name, summary string, run func(r *secretRun, args []string) int) cli.Command {
		return cli.Command{Name: name, Summary: summary, Run: func(ctx context.Context, env *cli.Env, args []string) int {
			return run(&secretRun{ctx: ctx, env: env, d: d, sd: sd}, args)
		}}
	}
	return cli.Command{
		Name:    "secret",
		Summary: "Add, change, share and rotate team secrets.",
		Subcommands: []cli.Command{
			sub("add", "Add a secret: who reads it, the machines that get it, and its value.", (*secretRun).add),
			sub("set", "Replace a secret's value, from a file, standard input or an editor.", (*secretRun).set),
			sub("edit", "Change a secret's value in an editor, on a private temporary file.", (*secretRun).edit),
			sub("get", "Show a secret's value, on a laptop whose key can read it.", (*secretRun).get),
			sub("rotate", "Give a secret a new generation and a new value, after someone leaves.", (*secretRun).rotate),
			sub("grant", "Let a group read a secret, or send it to the machines of a tag.", (*secretRun).grant),
			sub("revoke", "Stop a group reading a secret, or stop sending it to a tag.", (*secretRun).revoke),
			sub("list", "List the secrets, who reads each one and the machines that get it.", (*secretRun).list),
			sub("sync", "Encrypt secrets again for machines and readers that changed.", (*secretRun).sync),
			sub("key", "Make this laptop's key for reading secrets, and propose it.", (*secretRun).key),
			sub("remove", "Remove a secret: mark it removed and delete its file.", (*secretRun).remove),
			sub("rotation-checklist", "List the secrets a person could read, with how to rotate each.", (*secretRun).checklist),
		},
	}
}

// secretRun is one run of a bunkhouse secret command.
type secretRun struct {
	ctx context.Context
	env *cli.Env
	d   deps
	sd  secretDeps
	ui  *prompter
	w   *workspace
	o   secretOptions
}

// secretOptions are the options the commands share.
type secretOptions struct {
	common
	key, base, user, fromFile string
	yes                       bool
}

func (o *secretOptions) define(fs *flag.FlagSet, value, signs bool) {
	o.common.define(fs)
	fs.StringVar(&o.base, "base", "", "the accepted policy as a directory, when the policy directory is not in Git")
	fs.StringVar(&o.user, "user", "", "your username, when it is not your login name")
	if value {
		fs.StringVar(&o.fromFile, "from-file", "", "read the value from this file (default: standard input when it is not a terminal, else your editor, or a hidden one-line prompt where the editor has no private directory in memory, as on macOS)")
	}
	if signs {
		fs.StringVar(&o.key, "key", "", "your signing key, as ssh-keygen -f takes it (default: the one init used)")
		fs.BoolVar(&o.yes, "yes", false, "sign without asking")
	}
}

// parse parses the command line into r.o and returns the arguments.
func (r *secretRun) parse(usage string, args []string, value, signs bool) ([]string, int) {
	fs := flag.NewFlagSet(r.env.Prog, flag.ContinueOnError)
	r.o.define(fs, value, signs)
	return parseMixed(r.env, fs, usage, args)
}

// open finds the policy directory.
func (r *secretRun) open() error {
	r.ui = newPrompter(r.env, r.d)
	w, err := openWorkspace(r.ctx, r.d, r.ui, r.o.dir, r.o.org, r.o.writeOnly)
	if err != nil {
		return err
	}
	r.w = w
	return nil
}

// verified is the accepted policy and the state in hand, verified.
type verified struct {
	acc    *author.Accepted
	inHand *author.InHand
	st     *secrets.State

	// ref is the Git ref the accepted policy was read from, "" when it
	// came from --base.
	ref string
}

// baseRef is the Git ref of the accepted policy, fetched; "" with --base.
func (r *secretRun) baseRef() (string, error) {
	if r.o.base != "" {
		return "", nil
	}
	if r.w.repo == nil {
		return "", fmt.Errorf("%s is not in Git, so the accepted policy cannot be read from it: give --base with a copy of the accepted policy", r.w.dir)
	}
	return r.w.accepted(r.ctx)
}

// verify verifies the accepted policy at ref, as bunkhouse sign does, and
// takes the working copy's snapshot if it is that one or signed on top of
// it. C1, "Expected recipients". A copy that is only behind the accepted
// policy is brought up to it first.
func (r *secretRun) verify(ref string) (*verified, error) {
	if ref == "" && r.o.base == "" {
		var err error
		if ref, err = r.baseRef(); err != nil {
			return nil, err
		}
		if err := r.w.catchUp(r.ctx, ref); err != nil {
			return nil, err
		}
	}
	acc, err := author.VerifyAccepted(r.ctx, r.w.dir, ref, r.o.base)
	if err != nil {
		return nil, err
	}
	ih, err := acc.InHand(r.w.dir)
	if err != nil {
		return nil, err
	}
	src, err := dirsource.Open(r.w.dir)
	if err != nil {
		return nil, err
	}
	p, _ := load.Load(src)
	src.Close()
	st := &secrets.State{OrgID: acc.Head().OrgID, Snapshot: ih.Snapshot, Base: acc.Snapshot(), Policy: p}
	return &verified{acc: acc, inHand: ih, st: st, ref: ref}, nil
}

// laptopKey is this laptop's identity for the organisation, or nil and
// why not.
func (r *secretRun) laptopKey(org string) (*agex25519.Identity, error) {
	dir, err := r.d.configDir()
	if err != nil {
		return nil, err
	}
	return secrets.LoadKey(secrets.KeyFile(dir, org))
}

// me is the person running the command: --user; else the person whose
// people/keys/<username>.age lists this laptop's key; else the login name,
// when it is a person.
func (r *secretRun) me(p *load.Policy, org string) string {
	if r.o.user != "" {
		return r.o.user
	}
	if id, err := r.laptopKey(org); err == nil {
		for _, f := range p.Recipients {
			for _, rc := range f.Recipients {
				if rc.V == id.Recipient() {
					return f.Username
				}
			}
		}
	}
	for _, v := range []string{"USER", "LOGNAME"} {
		u := r.d.getenv(v)
		if u != "" && slices.ContainsFunc(p.People, func(x load.Person) bool { return x.Username == u }) {
			return u
		}
	}
	return ""
}

// signer is the signing key here and the admin the accepted head lists it
// under, or "" when it lists it under nobody: the person cannot sign, and
// the commands take the path that proposes and waits for an admin.
func (r *secretRun) signer(acc *author.Accepted) (key, admin string, cleanup func(), err error) {
	cleanup = func() {}
	key = r.o.key
	if key == "" {
		if key, cleanup, err = r.w.signKey(); err != nil {
			return "", "", cleanup, err
		}
	}
	if key == "" {
		return "", "", cleanup, nil
	}
	line, _, err := readKeyArg(key)
	if err != nil {
		if r.o.key != "" {
			return "", "", cleanup, fmt.Errorf("--key %s: %v", r.o.key, err)
		}
		return "", "", cleanup, nil
	}
	return key, acc.AdminOf(line), cleanup, nil
}

// errValueStdin is a value on standard input where a question would be
// read from there too.
var errValueStdin = errors.New("the value comes on standard input, so the question before signing cannot: give --yes, or the value with --from-file")

// valueOnStdin reports whether readValue would read standard input.
func (r *secretRun) valueOnStdin() bool {
	return r.o.fromFile == "" && !r.d.terminal(r.env)
}

// readValue reads the value of the secret name: from --from-file, from
// standard input when it is not a terminal, else from the editor on a
// private file, or, where the editor has no private directory, at a prompt
// that does not show it. PLAN, section 1.3: "The value never comes from a
// command-line argument."
func (r *secretRun) readValue(name string) ([]byte, error) {
	var value []byte
	var err error
	switch {
	case r.o.fromFile != "":
		value, err = readLimited(r.o.fromFile)
	case !r.d.terminal(r.env):
		value, err = io.ReadAll(io.LimitReader(r.env.Stdin, sopsfile.MaxFile+1))
	case r.sd.privateDir(r.d.getenv("XDG_RUNTIME_DIR")):
		value, err = r.editValue(name, nil)
	default:
		value, err = r.promptValue(name)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case len(value) == 0:
		return nil, fmt.Errorf("the value of %s is empty: a secret's value is at least one byte", name)
	case len(value) > sopsfile.MaxFile:
		clear(value)
		return nil, fmt.Errorf("the value of %s is more than 1 MiB, and a secret file is at most 1 MiB", name)
	}
	return value, nil
}

// valuePrompt is the prompt for a value that is not shown.
const valuePrompt = "Value (not shown): "

// promptValue reads the value of the secret name from the terminal, which
// does not show it. Questions and prompts go to standard error.
func (r *secretRun) promptValue(name string) ([]byte, error) {
	fmt.Fprintf(r.env.Stderr, "Type or paste the value of %s on one line. A value of more than one line, such as a PEM key or a JSON credential, goes in a file: give it with --from-file.\n", name)
	return readHidden(r.ctx, r.env.Stdin, r.env.Stderr, valuePrompt, sopsfile.MaxFile)
}

// editValue runs the editor on a private file that holds initial.
func (r *secretRun) editValue(name string, initial []byte) ([]byte, error) {
	command := r.d.getenv("VISUAL")
	if command == "" {
		command = r.d.getenv("EDITOR")
	}
	r.ui.Say("Opening your editor on %s's value, %s that is wiped and removed when you close it.", name, secrets.PrivateFile)
	r.ui.Say("Your editor may keep swap or backup files elsewhere; the ones it keeps beside the file are wiped too.")
	return secrets.Edit(r.ctx, secrets.Editor{
		Command: command, RuntimeDir: r.d.getenv("XDG_RUNTIME_DIR"),
		Stdin: r.env.Stdin, Stdout: r.env.Stdout, Stderr: r.env.Stderr,
	}, initial)
}

// readLimited reads a file of at most a secret file's size.
func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, sopsfile.MaxFile+1))
}

// readSecretFile reads secrets/<name>.sops.yaml in the working copy; nil
// when there is none.
func (r *secretRun) readSecretFile(name string) ([]byte, error) {
	data, err := readLimited(filepath.Join(r.w.dir, filepath.FromSlash(edit.SecretFile(name))))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// seal writes the secret's file under the state in hand and returns its
// path.
func (r *secretRun) seal(st *secrets.State, name string, value []byte) ([]string, *secrets.Recipients, error) {
	data, rc, err := st.Seal(name, value, r.d.now())
	if err != nil {
		return nil, nil, err
	}
	path := edit.SecretFile(name)
	if err := writeIn(r.w.dir, path, data); err != nil {
		return nil, nil, err
	}
	return []string{path}, rc, nil
}

// say writes lines indented under a heading.
func (r *secretRun) say(heading string, lines []string) {
	if heading != "" {
		r.ui.Say("%s", heading)
	}
	for _, l := range lines {
		r.ui.Say("  %s", l)
	}
}

// whatNext says what happens to a committed change. PLAN, section 1.1:
// "Then what happens next, in words".
func (r *secretRun) whatNext(v *verified) {
	if r.o.writeOnly || r.w.repo == nil {
		return
	}
	if v != nil && v.inHand != nil && v.inHand.Waiting {
		r.ui.Say("The snapshot still needs a co-signer: another admin runs bunkhouse sign --cosign on the change's branch.")
	}
	if r.w.reviewed(r.ctx) {
		r.ui.Say("Someone with merge rights reviews it. After the merge the next build publishes it, and the machines pick it up within minutes.")
		return
	}
	r.ui.Say("The next build publishes it, and the machines pick it up within minutes.")
}

// valueChange makes a change that writes secret files and nothing signed:
// set, edit and sync. write runs on the branch the change is made on, with
// the state verified there.
func (r *secretRun) valueChange(command, slug, summary string, write func(v *verified) ([]string, error)) (*verified, error) {
	var got *verified
	err := r.w.change(r.ctx, r.env, changeSpec{
		command: command, slug: slug, writeOnly: r.o.writeOnly,
		make: func(*dirsource.Dir) (*edit.Change, error) {
			return &edit.Change{Files: map[string][]byte{}, Summary: summary}, nil
		},
		after: func(ctx context.Context, ref string) ([]string, error) {
			v, err := r.verify(ref)
			if err != nil {
				return nil, err
			}
			got = v
			return write(v)
		},
	})
	return got, err
}

// summaryOf describes the secret as the working copy src gives it, with
// the machines of snapshot s; nil when src has no such secret.
func summaryOf(st *secrets.State, p *load.Policy, s *signing.Snapshot, name string) *secrets.Summary {
	view := *st
	view.Policy = p
	sec, err := view.Proposed(name)
	if err != nil {
		return nil
	}
	return view.Describe(s, sec)
}

// loadWith loads the working copy with a change in place.
func (r *secretRun) loadWith(c *edit.Change) (*load.Policy, error) {
	src, err := dirsource.Open(r.w.dir)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	p, _ := load.Load(edit.With(src, c))
	return p, nil
}

// fail reports err and returns ExitFailure.
func (r *secretRun) fail(err error) int { return fail(r.env, err) }
