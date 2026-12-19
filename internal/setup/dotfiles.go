package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/dotfiles"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
)

// dotDeps are what bunkhouse dotfiles uses beyond deps, so that tests can
// stand in for a host and for ssh.
type dotDeps struct {
	deps

	// viewDir holds the account views a host's agent writes
	// (accountview.Dir), owned by viewOwner: root.
	viewDir   string
	viewOwner uint32

	// dirs are where a host keeps the content of an account's dotfiles.
	dirs func(account string) dotfiles.Dirs

	// ssh fetches files for push --from.
	ssh dotfiles.SSH

	// hostname names this machine in a message.
	hostname func() (string, error)
}

// Dotfiles is bunkhouse dotfiles: the team's dotfiles in dotfiles/, a
// person's own in people/dotfiles/<username>/ (owner decision 2), and an
// admin account's in people/admin-dotfiles/<username>/, seen and changed
// without knowing where they live in the policy directory (PLAN.md 1.2).
func Dotfiles() cli.Command {
	return dotfilesCommand(dotDeps{deps: osDeps(), viewDir: accountview.Dir, dirs: dotfiles.HostDirs, ssh: fetchSSH, hostname: os.Hostname})
}

func dotfilesCommand(d dotDeps) cli.Command {
	run := func(f func(context.Context, *cli.Env, dotDeps, []string) int) func(context.Context, *cli.Env, []string) int {
		return func(ctx context.Context, env *cli.Env, args []string) int { return f(ctx, env, d, args) }
	}
	return cli.Command{
		Name:    "dotfiles",
		Summary: "See, propose and restore the dotfiles Bunkhouse puts in your homes.",
		Subcommands: []cli.Command{
			{Name: "status", Summary: "List your managed dotfiles, where each comes from and whether yours differs.", Run: run(dotfilesStatus)},
			{Name: "diff", Summary: "Show how the dotfiles in your home differ from the policy's.", Run: run(dotfilesDiff)},
			{Name: "push", Summary: "Propose the dotfiles you changed in your home.", Run: run(dotfilesPush)},
			{Name: "pull", Summary: "Put the policy's dotfiles back in your home, keeping a copy of yours.", Run: run(dotfilesPull)},
			{Name: "rm", Summary: "Stop managing a dotfile; the copy in your home stays.", Run: run(dotfilesRm)},
		},
	}
}

// dotfilesWhere is the paragraph every usage text ends with.
const dotfilesWhere = `
On a machine Bunkhouse manages, the command reads what the machine put in
your home; push and rm work from your laptop, where the policy directory is.
On your laptop it compares your home with the policy directory. The first
time, say who you are there with --as USERNAME; it is kept for the next
time. --admin works on your admin account's files (USERNAME-admin); on a
machine, run the command as that account instead.

FILE is a path in your home: .bashrc, ~/.config/git/config.

Options:
`

const dotStatusUsage = `usage: bunkhouse dotfiles status [--admin] [options]

Lists the dotfiles Bunkhouse manages for you: where each comes from (the
team's, yours, or your admin account's), and whether your home has the
policy's version, one you changed, or none, and why.
` + dotfilesWhere

const dotDiffUsage = `usage: bunkhouse dotfiles diff [FILE...] [--admin] [options]

Shows how your home's dotfiles differ from the policy's, as a unified diff
from the policy's version to yours: the files named, or every managed file
that differs.
` + dotfilesWhere

const dotPushUsage = `usage: bunkhouse dotfiles push [FILE...] [--admin | --team] [--from MACHINE] [options]

Proposes the dotfiles you changed in your home: the files named, or every
managed file you changed. A file not managed yet is asked about once (--yes
says yes). It checks them first, shows the diff, writes them into the policy
directory, commits the change, and pushes it or opens a pull request.

Your files go in your own dotfiles, which you get on every machine where you
may log in, in place of the team's at the same path. --team changes the
team's dotfiles, which every normal account gets, and asks first. --admin
changes your admin account's dotfiles, which are signed: an admin signs in
the same step (with --key, or the key init set up), and anyone else's change
waits for an admin to run bunkhouse sign.

--from MACHINE reads the files from your home on that machine over ssh
(as USERNAME@MACHINE, or USERNAME-admin@MACHINE with --admin), so that you
can push from your laptop what you changed there.
` + dotfilesWhere

const dotPullUsage = `usage: bunkhouse dotfiles pull [FILE...] [--admin] [options]

Puts the policy's version of your dotfiles back in your home: the files
named, or every managed file that differs or is missing. Your version of
each is kept first under ~/.local/state/bunkhouse/backup/TIME/, and the
command says where.
` + dotfilesWhere

const dotRmUsage = `usage: bunkhouse dotfiles rm FILE... [--admin | --team] [options]

Stops managing dotfiles: takes them out of your own dotfiles (or the team's
with --team, or your admin account's with --admin, which is signed as push
is), commits the change, and pushes it or opens a pull request. The copy in
your home stays.
` + dotfilesWhere

// dotOptions are the command line of a dotfiles command.
type dotOptions struct {
	dir, org, as, from, key     string
	admin, team, yes, writeOnly bool
}

func (o *dotOptions) define(fs *flag.FlagSet, change, push bool) {
	fs.StringVar(&o.dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&o.org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.StringVar(&o.as, "as", "", "your username in the policy, kept for the next time (default: the one kept, or the person whose keys this machine has)")
	fs.BoolVar(&o.admin, "admin", false, "your admin account's dotfiles")
	if change {
		fs.BoolVar(&o.team, "team", false, "the team's dotfiles, which every normal account gets")
		fs.StringVar(&o.key, "key", "", "with --admin: your signing key, as ssh-keygen -f takes it (default: the one init used)")
		fs.BoolVar(&o.yes, "yes", false, "ask nothing: manage new files, change the team's, and sign")
		fs.BoolVar(&o.writeOnly, "write-only", false, "only write the files: commit nothing, push nothing")
	}
	if push {
		fs.StringVar(&o.from, "from", "", "read the files from your home on this machine, over ssh")
	}
}

// kind is the tree the options name.
func (o *dotOptions) kind(admin bool) dotfiles.Kind {
	switch {
	case o.team:
		return dotfiles.Team
	case admin:
		return dotfiles.Admin
	}
	return dotfiles.Own
}

// dotWhere is where a dotfiles command works, and for whom.
type dotWhere struct {
	d   dotDeps
	env *cli.Env
	ui  *prompter

	home string

	// On a laptop: the working copy and its policy.
	w *workspace
	p *load.Policy

	// On a host: the account's view.
	view *accountview.View

	me    string // the person, without -admin
	admin bool   // their admin account's files
}

func (x *dotWhere) onHost() bool { return x.view != nil }

// account is the account whose files these are.
func (x *dotWhere) account() string {
	if x.admin {
		return x.me + names.AdminSuffix
	}
	return x.me
}

// currentUser is the name of the account the command runs as.
func currentUser(d dotDeps) string {
	if u := d.getenv("USER"); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// hostHere reports whether the command runs on a host Bunkhouse manages,
// with no policy directory: no option names one, the current directory is
// not one, init set none up here, and the agent's views are here.
func hostHere(d dotDeps, o *dotOptions) bool {
	if o.dir != "" || o.org != "" || o.from != "" {
		return false
	}
	if _, err := os.Stat("admins.yaml"); err == nil {
		return false
	}
	if dir, err := setupDir(d.deps); err == nil {
		if files, _ := filepath.Glob(filepath.Join(dir, "org-*.json")); len(files) > 0 {
			return false
		}
	}
	info, err := os.Stat(d.viewDir)
	return err == nil && info.IsDir()
}

// errOnHost is push or rm run on a host.
func errOnHost(d dotDeps, command, file string) error {
	name, err := d.hostname()
	if err != nil || name == "" {
		name = "MACHINE"
	}
	if file == "" {
		file = "FILE"
	}
	run := "bunkhouse dotfiles push --from " + name + " " + file
	if command == "rm" {
		run = "bunkhouse dotfiles rm " + file
	}
	return fmt.Errorf("this machine holds no policy credentials, by design. From your laptop, run: %s", run)
}

// openDotfiles finds where the command works and for whom. change names
// a command that changes the policy, push or rm, which works on a laptop
// only; first is the first file it names, for the message on a host.
func openDotfiles(ctx context.Context, env *cli.Env, d dotDeps, o *dotOptions, change, first string) (*dotWhere, error) {
	ui := newPrompter(env, d.deps)
	home, err := d.home()
	if err != nil {
		return nil, fmt.Errorf("your home directory: %w", err)
	}
	x := &dotWhere{d: d, env: env, ui: ui, home: home}
	login := currentUser(d)
	me, isAdmin := strings.CutSuffix(login, names.AdminSuffix)
	if hostHere(d, o) {
		if change != "" {
			return nil, errOnHost(d, change, first)
		}
		if o.as != "" && o.as != me {
			return nil, fmt.Errorf("on a machine you are %s: --as is for your laptop", login)
		}
		if o.admin && !isAdmin {
			return nil, fmt.Errorf("your admin account's dotfiles are in its own home: log in as %s-admin and run bunkhouse dotfiles there", me)
		}
		v, err := accountview.ReadIn(d.viewDir, login, d.viewOwner)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("this machine has no view of %s (%s): the agent writes one at its next run for an account that may log in here. bunkhouse status --host says what it last applied", login, filepath.Join(d.viewDir, login+".json"))
		}
		if err != nil {
			return nil, fmt.Errorf("this machine's view of %s: %v", login, err)
		}
		x.view, x.me, x.admin = v, me, isAdmin
		return x, nil
	}
	w, err := openWorkspace(ctx, d.deps, ui, o.dir, o.org, change == "" || o.writeOnly)
	if err != nil {
		return nil, err
	}
	src, err := dirsource.Open(w.dir)
	if err != nil {
		return nil, err
	}
	p, _ := load.Load(src)
	src.Close()
	x.w, x.p = w, p
	if x.me, err = whoAmI(ctx, d.deps, w, p, o.as); err != nil {
		return nil, err
	}
	x.admin = o.admin
	return x, nil
}

// meFile is where the username given with --as is kept, per organisation.
func meFile(d deps, org string) (string, error) {
	dir, err := d.configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "bunkhouse", "dotfiles", org+".json"), nil
}

// whoAmI says which person the command is for on a laptop: the one --as
// names, which is kept; else the one kept; else the admin whose key init
// set up here; else the only person whose keys this machine has.
func whoAmI(ctx context.Context, d deps, w *workspace, p *load.Policy, as string) (string, error) {
	org, _ := orgOf(w.dir)
	isPerson := func(u string) bool {
		return slices.ContainsFunc(p.People, func(q load.Person) bool { return q.Username == u })
	}
	path, pathErr := meFile(d, org)
	if as != "" {
		if err := names.Username(as); err != nil {
			return "", fmt.Errorf("--as %q is not a username: %v", as, err)
		}
		if !isPerson(as) {
			return "", fmt.Errorf("%s is not a person in people/people.yaml of %s", as, w.dir)
		}
		if pathErr == nil && orgIDForm.MatchString(org) {
			data, _ := json.Marshal(map[string]string{"username": as})
			if os.MkdirAll(filepath.Dir(path), 0o700) == nil {
				writePrivate(path, append(data, '\n'))
			}
		}
		return as, nil
	}
	if pathErr == nil {
		var kept struct{ Username string }
		if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &kept) == nil && isPerson(kept.Username) {
			return kept.Username, nil
		}
	}
	if w.s != nil {
		line := w.s.SignKeyLine
		if line == "" && w.s.SignKey != "" {
			line, _, _ = readKeyArg(w.s.SignKey)
		}
		if name := adminOf(p, line); name != "" && isPerson(name) {
			return name, nil
		}
	}
	var found []string
	for _, lk := range findKeys(ctx, d) {
		for _, kf := range p.Keys {
			if slices.ContainsFunc(kf.Keys, func(k load.SSHKey) bool { return k.String() == lk.key.String() }) && !slices.Contains(found, kf.Username) {
				found = append(found, kf.Username)
			}
		}
	}
	if len(found) == 1 && isPerson(found[0]) {
		return found[0], nil
	}
	return "", fmt.Errorf("cannot tell which person you are in %s: say it once with --as USERNAME, your username in people/people.yaml. It is kept for the next time", w.dir)
}

// adminOf is the name of the admin of admins.yaml whose key line is, or "".
func adminOf(p *load.Policy, line string) string {
	key, _, err := signer.ParseKeyLine(line)
	if err != nil || p.Admins == nil {
		return ""
	}
	for _, a := range p.Admins.Admins {
		if slices.ContainsFunc(a.Keys, func(k load.SSHKey) bool { return k.String() == key.String() }) {
			return a.Name
		}
	}
	return ""
}

// managed are the files the policy manages for the person: on a host
// those of the view, with the content the host keeps.
func (x *dotWhere) managed() []dotfiles.File {
	if x.onHost() {
		return dotfiles.FromView(x.view, x.d.dirs(x.account()))
	}
	return dotfiles.FromPolicy(x.p, x.me, x.admin)
}

// record is the session hook's record, on a host and for a normal
// account; nil otherwise.
func (x *dotWhere) record() map[string]string {
	if !x.onHost() || x.admin {
		return nil
	}
	rec, err := dotfiles.ReadRecord(x.home)
	if err != nil {
		x.ui.Say("Note: %v", err)
	}
	return dotfiles.Hashes(rec)
}

// paths cleans the names a person typed, and checks each.
func (x *dotWhere) paths(given []string) ([]string, []error) {
	var out []string
	var errs []error
	for _, g := range given {
		p, err := dotfiles.Clean(x.home, g)
		if err == nil {
			err = dotfiles.CheckPath(p, x.me)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, errs
}

// failAll reports every error, one a line, and fails.
func failAll(env *cli.Env, errs []error) int {
	for _, err := range errs {
		fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
	}
	return cli.ExitFailure
}

// source names where a managed file comes from, for a person.
func source(f dotfiles.File) string {
	switch {
	case f.OverTeam:
		return "yours, in place of the team's"
	case f.Kind == dotfiles.Own:
		return "yours"
	case f.Kind == dotfiles.Admin:
		return "your admin account's, signed"
	}
	return "the team's"
}

// policyName names the policy's version of a file in a diff.
func (x *dotWhere) policyName(f dotfiles.File) string {
	if x.onHost() {
		return "policy (" + f.Kind.Source() + ") " + f.Path
	}
	return f.Kind.Tree(x.me).Dir() + f.Path
}

// ---- status

func dotfilesStatus(ctx context.Context, env *cli.Env, d dotDeps, args []string) int {
	var o dotOptions
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs, false, false)
	pos, code := parseMixed(env, fs, dotStatusUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(env, "unexpected argument %q", pos[0])
	}
	x, err := openDotfiles(ctx, env, d, &o, "", "")
	if err != nil {
		return fail(env, err)
	}
	rows, err := dotfiles.Compare(dotfiles.DirHome{Dir: x.home}, x.managed(), x.record())
	if err != nil {
		return fail(env, err)
	}
	ui := x.ui
	if x.onHost() {
		ui.Say("Dotfiles of %s on this machine, from policy serial %d:", x.account(), x.view.PolicySerial)
	} else if x.admin {
		ui.Say("Dotfiles of %s (signed), from %s, compared with your home:", x.account(), x.w.dir)
	} else {
		ui.Say("Dotfiles of %s, from %s, compared with your home:", x.me, x.w.dir)
	}
	if len(rows) == 0 {
		if x.admin {
			ui.Say("  None. Add one from your laptop: bunkhouse dotfiles push --admin FILE")
		} else {
			ui.Say("  None. Add one from your laptop: bunkhouse dotfiles push FILE")
		}
	}
	width := 0
	for _, r := range rows {
		width = max(width, len(r.Path))
	}
	missing := false
	differ := 0
	for _, r := range rows {
		ui.Say("  %-*s  %s; %s", width, r.Path, source(r.File), x.state(r))
		missing = missing || r.State == "missing"
		if r.Status != dotfiles.Same {
			differ++
		}
	}
	if missing {
		for _, r := range rows {
			if r.State == "missing" && r.Error != "" {
				ui.Say("%s", r.Error)
			}
		}
		ui.Say("None of %s's files were written: this machine's bundle lacks the content of one of them, and they are written only as a set. Nothing was written; an admin should run bunkhouse build again.", x.account())
	}
	if x.onHost() {
		for _, r := range x.view.Replaced {
			ui.Say("Kept aside: your edit of %s was replaced by a new signed version. Your edit is in %s (read it with sudo).", r.Path, r.Kept)
		}
	}
	x.personal()
	if x.onHost() {
		for _, n := range x.view.Notes {
			ui.Say("%s", n)
		}
	}
	if differ > 0 {
		push := "bunkhouse dotfiles push"
		if x.onHost() {
			name, _ := d.hostname()
			if name == "" {
				name = "MACHINE"
			}
			push = "from your laptop, bunkhouse dotfiles push --from " + name
		}
		if x.admin {
			push = strings.Replace(push, "push", "push --admin", 1)
		}
		ui.Say("\nbunkhouse dotfiles diff shows how they differ. To keep yours: %s. To take the policy's: bunkhouse dotfiles pull FILE (yours is kept).", push)
	}
	if !x.onHost() && !x.admin {
		if n := len(x.p.AdminDotfiles[x.me]); n > 0 {
			ui.Say("Your admin account %s-admin has %d dotfiles of its own: bunkhouse dotfiles status --admin", x.me, n)
		}
	}
	return cli.ExitOK
}

// state says how a row's home file stands, in words.
func (x *dotWhere) state(r dotfiles.Row) string {
	if r.Kind == dotfiles.Admin && x.onHost() {
		switch r.State {
		case "missing":
			return "not written: this machine's bundle lacks its content (signed hash " + dotfiles.ShortHash(r.Hash) + ")"
		case "failed":
			return "not written: " + r.Error
		}
	}
	switch r.Status {
	case dotfiles.Same:
		if x.onHost() {
			return "your home has the policy's version"
		}
		return "same in your home"
	case dotfiles.NotFile:
		return "your home has " + map[dotfiles.FileKind]string{dotfiles.Link: "a symbolic link", dotfiles.Dir: "a directory", dotfiles.Other: "something other than a file"}[r.Home.Kind] + " there, so Bunkhouse leaves it"
	case dotfiles.Absent:
		switch {
		case !x.onHost():
			return "not in your home (bunkhouse dotfiles pull " + r.Path + ")"
		case r.Kind == dotfiles.Admin || r.Recorded != "":
			return "you removed it (bunkhouse dotfiles pull " + r.Path + " puts it back)"
		}
		return "not here yet: it arrives at your next login"
	}
	mode := ""
	if r.Home.Data != nil && r.Home.Hash() == r.Hash && !r.Home.SameMode(r.Mode) {
		mode = fmt.Sprintf(" (its mode: %#o in your home, %#o in the policy)", r.Home.Mode, r.Mode)
	}
	switch {
	case !x.onHost():
		return "changed in your home" + mode
	case r.Kind == dotfiles.Admin:
		return "you changed it" + mode
	case r.Recorded == r.Hash:
		return "you changed it, so Bunkhouse leaves it" + mode
	case r.Recorded != "" && r.Home.Data != nil && r.Home.Hash() == r.Recorded:
		return "an older version of the policy's: it is updated at your next login"
	case r.Recorded != "":
		return "you changed it, and the policy's version has changed since (bunkhouse dotfiles diff " + r.Path + ")"
	}
	return "yours was here first, so Bunkhouse leaves it"
}

// personal says how the personal dotfiles repository stands, if there is
// one.
func (x *dotWhere) personal() {
	if x.admin {
		return
	}
	var repo, method string
	if x.onHost() {
		if x.view.Personal != nil {
			repo, method = x.view.Personal.Repo, x.view.Personal.Method
		}
	} else {
		for _, e := range x.p.Extras {
			if e.Username == x.me && e.Dotfiles != nil {
				repo, method = e.Dotfiles.Repo, e.Dotfiles.Method
			}
		}
	}
	if repo == "" {
		return
	}
	line := fmt.Sprintf("Personal dotfiles: %s with %s, run once on each machine at your first login there.", repo, method)
	if x.onHost() {
		line += " " + lastRun(x.home)
	}
	x.ui.Say("%s", line)
}

// lastRun says how the last run of the personal repository on this
// machine went, from the session hook's record of it.
func lastRun(home string) string {
	log := "~/" + accountview.StateDir + "/" + accountview.PersonalLog
	data, err := os.ReadFile(filepath.Join(home, accountview.StateDir, accountview.PersonalName))
	var run accountview.PersonalRun
	if err != nil || json.Unmarshal(data, &run) != nil || run.Started == 0 {
		return "Not run here yet."
	}
	at := time.Unix(run.Started, 0).UTC().Format("2006-01-02 15:04 UTC")
	switch {
	case run.Error != "":
		return fmt.Sprintf("The last run here, at %s, failed: %s (%s).", at, run.Error, log)
	case run.Finished == 0:
		return fmt.Sprintf("The last run here started at %s and has not finished (%s).", at, log)
	}
	return fmt.Sprintf("Last run here: %s (%s).", at, log)
}

// ---- diff

func dotfilesDiff(ctx context.Context, env *cli.Env, d dotDeps, args []string) int {
	var o dotOptions
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs, false, false)
	pos, code := parseMixed(env, fs, dotDiffUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	x, err := openDotfiles(ctx, env, d, &o, "", "")
	if err != nil {
		return fail(env, err)
	}
	rows, errs := x.chosen(pos)
	if len(errs) > 0 {
		return failAll(env, errs)
	}
	shown := false
	for _, r := range rows {
		switch {
		case r.Status == dotfiles.Same:
			if len(pos) > 0 {
				x.ui.Say("%s: your home has the policy's version.", r.Path)
			}
			continue
		case r.Status == dotfiles.NotFile:
			x.ui.Say("%s: %v", r.Path, r.Home.Problem(r.Path))
			continue
		case r.Data == nil:
			x.ui.Say("%s: the policy's version is not here: %s", r.Path, r.Unavailable)
			continue
		}
		var home []byte
		homeName := "~/" + r.Path
		if r.Status == dotfiles.Absent {
			homeName = "/dev/null (not in your home)"
		} else {
			home = r.Home.Data
		}
		if r.Home.Data != nil && !r.Home.SameMode(r.Mode) {
			fmt.Fprintf(env.Stdout, "mode of %s: %#o in the policy, %#o in your home\n", r.Path, r.Mode, r.Home.Mode)
		}
		fmt.Fprint(env.Stdout, dotfiles.Unified(x.policyName(r.File), homeName, r.Data, home))
		shown = true
	}
	if !shown && len(pos) == 0 {
		x.ui.Say("Your home has the policy's version of every dotfile Bunkhouse manages for %s.", x.account())
	}
	return cli.ExitOK
}

// chosen are the rows of the files named, each of which must be managed,
// or of every managed file.
func (x *dotWhere) chosen(given []string) ([]dotfiles.Row, []error) {
	files := x.managed()
	paths, errs := x.paths(given)
	if len(given) > 0 {
		var keep []dotfiles.File
		for _, p := range paths {
			f, ok := dotfiles.Find(files, p)
			if !ok {
				errs = append(errs, fmt.Errorf("%s is not a dotfile Bunkhouse manages for %s: bunkhouse dotfiles status lists them", p, x.account()))
				continue
			}
			keep = append(keep, f)
		}
		files = keep
	}
	if len(errs) > 0 {
		return nil, errs
	}
	rows, err := dotfiles.Compare(dotfiles.DirHome{Dir: x.home}, files, x.record())
	if err != nil {
		return nil, []error{err}
	}
	return rows, nil
}

// ---- pull

func dotfilesPull(ctx context.Context, env *cli.Env, d dotDeps, args []string) int {
	var o dotOptions
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs, false, false)
	pos, code := parseMixed(env, fs, dotPullUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	x, err := openDotfiles(ctx, env, d, &o, "", "")
	if err != nil {
		return fail(env, err)
	}
	rows, errs := x.chosen(pos)
	if len(errs) > 0 {
		return failAll(env, errs)
	}
	var todo []dotfiles.Row
	for _, r := range rows {
		switch {
		case r.Status == dotfiles.Same:
			if len(pos) > 0 {
				x.ui.Say("%s: your home has the policy's version already.", r.Path)
			}
		case r.Status == dotfiles.NotFile:
			errs = append(errs, fmt.Errorf("%v: move it away first, then pull again", r.Home.Problem(r.Path)))
		case r.Data == nil:
			errs = append(errs, fmt.Errorf("%s: the policy's version is not on this machine: %s", r.Path, r.Unavailable))
		default:
			todo = append(todo, r)
		}
	}
	if len(errs) > 0 {
		return failAll(env, errs)
	}
	if len(todo) == 0 {
		if len(pos) == 0 {
			x.ui.Say("Your home has the policy's version of every dotfile Bunkhouse manages for %s.", x.account())
		}
		return cli.ExitOK
	}
	backup := dotfiles.BackupName(d.now())
	recorded := map[string]accountview.HomeFile{}
	keptAny := false
	for _, r := range todo {
		kept, err := dotfiles.Restore(x.home, r.Path, r.Data, r.Mode, backup)
		if err != nil {
			return fail(env, fmt.Errorf("%s: %v", r.Path, err))
		}
		source := accountview.SourceTeam
		if r.Kind == dotfiles.Own {
			source = accountview.SourceOwn
		}
		recorded[r.Path] = accountview.HomeFile{Hash: r.Hash, Source: source}
		if kept != "" {
			keptAny = true
			x.ui.Say("Put the policy's %s in your home; yours is kept in ~/%s.", r.Path, kept)
		} else {
			x.ui.Say("Put the policy's %s in your home.", r.Path)
		}
	}
	if x.onHost() && !x.admin {
		// The hook counts the file as its own again, so that the next
		// version reaches it.
		if err := dotfiles.Recorded(x.home, recorded); err != nil {
			x.ui.Say("Note: the session hook's record was not updated (%v), so it treats these files as changed by you and leaves them as they are.", err)
		}
	}
	if keptAny {
		x.ui.Say("Your versions are in ~/%s/.", backup)
	}
	return cli.ExitOK
}

// ---- push

// pushFile is one file a push proposes.
type pushFile struct {
	path string
	home dotfiles.HomeFile

	// was is the version the policy gives the person now; new marks a
	// file the policy does not manage for them yet.
	was dotfiles.File
	new bool
}

func dotfilesPush(ctx context.Context, env *cli.Env, d dotDeps, args []string) int {
	var o dotOptions
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs, true, true)
	pos, code := parseMixed(env, fs, dotPushUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if o.team && o.admin {
		return usageFail(env, "--team and --admin change two different sets of dotfiles: give one")
	}
	first := ""
	if len(pos) > 0 {
		first = pos[0]
	}
	x, err := openDotfiles(ctx, env, d, &o, "push", first)
	if err != nil {
		return fail(env, err)
	}
	kind := o.kind(x.admin)
	if err := x.mayChange(kind); err != nil {
		return fail(env, err)
	}
	paths, errs := x.paths(pos)
	if len(errs) > 0 {
		return failAll(env, errs)
	}
	named := len(paths) > 0
	current := x.current(kind)
	if !named {
		for _, f := range current {
			// A team file the person has their own of is not what their
			// home holds: --team leaves it out unless it is named.
			if kind == dotfiles.Team && slices.ContainsFunc(x.p.OwnDotfiles[x.me], func(e load.FileEntry) bool { return e.Path == f.Path }) {
				continue
			}
			paths = append(paths, f.Path)
		}
	}

	var home dotfiles.Home = dotfiles.DirHome{Dir: x.home}
	from := "your home"
	if o.from != "" {
		target, err := sshTarget(o.from, x.me, kind == dotfiles.Admin)
		if err != nil {
			return usageFail(env, "%v", err)
		}
		x.ui.Say("Reading %d %s from %s over ssh...", len(paths), plural(len(paths), "file", "files"), target)
		f, err := dotfiles.Fetch(ctx, d.ssh, target, paths, kind.MaxFile())
		if err != nil {
			return fail(env, err)
		}
		home, from = f, "your home on "+o.from
	}

	var files []pushFile
	for _, p := range paths {
		hf, err := home.Read(p, kind.MaxFile())
		if err != nil {
			return fail(env, fmt.Errorf("%s: %w", p, err))
		}
		if problem := hf.Problem(p); problem != nil {
			if hf.Kind == dotfiles.Missing && o.from != "" {
				problem = fmt.Errorf("%s is not in your home on %s", p, o.from)
			}
			if named {
				errs = append(errs, problem)
			} else if hf.Kind != dotfiles.Missing {
				x.ui.Say("Left out: %v.", problem)
			}
			continue
		}
		if err := dotfiles.CheckSize(kind, p, hf.Size); err != nil {
			errs = append(errs, err)
			continue
		}
		was, managed := dotfiles.Find(current, p)
		if managed && hf.Hash() == was.Hash && hf.SameMode(was.Mode) {
			if named {
				x.ui.Say("%s: %s has the policy's version; nothing to push.", p, from)
			}
			continue
		}
		files = append(files, pushFile{path: p, home: hf, was: was, new: !managed})
	}
	if len(errs) > 0 {
		return failAll(env, errs)
	}
	if len(files) == 0 {
		if !named {
			x.ui.Say("Nothing to push: %s has the policy's version of every dotfile in %s.", from, kind.Tree(x.me).Dir())
		}
		return cli.ExitOK
	}
	put := map[string][]byte{}
	for _, f := range files {
		put[f.path] = f.home.Data
	}
	if errs := dotfiles.CheckLimits(x.p, kind, x.me, put, nil); len(errs) > 0 {
		return failAll(env, errs)
	}

	// The summary, then the questions.
	x.ui.Say("%s, from %s:", x.treeTitle(kind), from)
	for _, f := range files {
		what := "changed"
		switch {
		case f.new:
			what = "new: not managed until now"
		case kind == dotfiles.Own && f.was.Kind == dotfiles.Team:
			what = "yours from now on, in place of the team's"
		}
		x.ui.Say("  %s: %s", f.path, what)
	}
	for _, f := range files {
		old := f.was.Data
		oldName := kind.Tree(x.me).Dir() + f.path
		if f.new {
			oldName = "/dev/null (new)"
		} else if f.was.Kind != kind {
			oldName = f.was.Kind.Tree(x.me).Dir() + f.path
		}
		if !f.new && !f.home.SameMode(f.was.Mode) {
			x.ui.Say("mode of %s: %#o in the policy, %#o in %s", f.path, f.was.Mode, f.home.Mode, from)
		}
		fmt.Fprint(env.Stdout, dotfiles.Unified(oldName, from+": "+f.path, old, f.home.Data))
	}
	if err := x.warn(kind, files); err != nil {
		return fail(env, err)
	}
	for _, f := range files {
		switch {
		case f.new:
			if err := x.confirm(&o, fmt.Sprintf("Manage %s from now on?", f.path), true,
				f.path+" is not managed yet: give --yes to start managing it"); err != nil {
				return fail(env, err)
			}
		case kind == dotfiles.Own && f.was.Kind == dotfiles.Team:
			// A home's copy of a team file may differ for reasons of its
			// own, as a laptop's often does: it becomes the person's on
			// every machine only when they say so.
			if err := x.confirm(&o, fmt.Sprintf("Use your %s on every machine, in place of the team's?", f.path), true,
				f.path+" is the team's: give --yes to use yours in its place on every machine, or leave it out"); err != nil {
				return fail(env, err)
			}
		}
	}
	if kind == dotfiles.Team {
		if err := x.confirm(&o, "Change the team's dotfiles for everyone?", false,
			"--team changes every normal account's dotfiles: give --yes to go ahead"); err != nil {
			return fail(env, err)
		}
	}

	var dotfilesIn []edit.Dotfile
	for _, f := range files {
		mode := f.home.Mode
		if f.home.ModeUnknown {
			// Windows has no executable bit: a managed file keeps the
			// policy's mode, and a new one is not executable, said aloud.
			mode = f.was.Mode
			if f.new {
				mode = load.ModeFile
				x.ui.Say("%s: Windows cannot tell whether it is executable, so it is pushed as not executable (0644). If it should be, push it from a machine that can tell, with --from MACHINE.", f.path)
			} else {
				x.ui.Say("%s: Windows cannot tell whether it is executable, so it keeps the policy's mode, %#o.", f.path, mode)
			}
		}
		dotfilesIn = append(dotfilesIn, edit.Dotfile{Path: f.path, Data: f.home.Data, Executable: mode == load.ModeExecutable})
	}
	return x.propose(ctx, &o, kind, "dotfiles push", func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.PutDotfiles(src, now, kind.Tree(x.me), dotfilesIn)
	})
}

// mayChange refuses a tree the person may not change: an admin account
// they do not have, or own files when they are not an active person.
func (x *dotWhere) mayChange(kind dotfiles.Kind) error {
	i := slices.IndexFunc(x.p.People, func(q load.Person) bool { return q.Username == x.me })
	switch kind {
	case dotfiles.Admin:
		if !slices.Contains(x.p.AdminKeyFiles, x.me) {
			return fmt.Errorf("you have no admin account: people/admin-keys/%s.pub does not exist. Ask an admin to add one", x.me)
		}
	case dotfiles.Own:
		if i < 0 || !x.p.People[i].Active() {
			return fmt.Errorf("%s is not an active person in people/people.yaml, so no machine would get these files", x.me)
		}
	}
	return nil
}

// current are the files a push compares with: for the person's own files
// every file they get now, so that a changed team file becomes theirs;
// for the team's, the team's files; for their admin account, its files.
func (x *dotWhere) current(kind dotfiles.Kind) []dotfiles.File {
	switch kind {
	case dotfiles.Admin:
		return dotfiles.FromPolicy(x.p, x.me, true)
	case dotfiles.Team:
		// The team's files as anyone without their own gets them.
		return dotfiles.FromPolicy(x.p, "", false)
	}
	return dotfiles.FromPolicy(x.p, x.me, false)
}

// treeTitle names a tree in a summary.
func (x *dotWhere) treeTitle(kind dotfiles.Kind) string {
	dir := kind.Tree(x.me).Dir()
	switch kind {
	case dotfiles.Admin:
		return fmt.Sprintf("Signed dotfiles of %s-admin (%s)", x.me, dir)
	case dotfiles.Team:
		return fmt.Sprintf("The team's dotfiles (%s)", dir)
	}
	return fmt.Sprintf("Your own dotfiles (%s)", dir)
}

// warn says who a change reaches, where that is more than the person.
func (x *dotWhere) warn(kind dotfiles.Kind, files []pushFile) error {
	switch kind {
	case dotfiles.Team:
		var people, keep []string
		for _, q := range x.p.People {
			if !q.Active() {
				continue
			}
			people = append(people, q.Username)
			for _, f := range files {
				if slices.ContainsFunc(x.p.OwnDotfiles[q.Username], func(e load.FileEntry) bool { return e.Path == f.path }) {
					keep = append(keep, q.Username+" ("+f.path+")")
				}
			}
		}
		x.ui.Say("\nThe team's dotfiles reach every normal account on every machine where it may log in: %d %s (%s). Anyone who changed their copy keeps it.", len(people), plural(len(people), "person", "people"), strings.Join(people, ", "))
		if len(keep) > 0 {
			x.ui.Say("These keep their own file in place of the team's: %s.", strings.Join(keep, ", "))
		}
	case dotfiles.Admin:
		x.ui.Say("\nAdmin dotfiles are signed: whoever signs approves code that runs in a session that can become root.")
	}
	return nil
}

// confirm asks a question, unless --yes answers it. Without a terminal,
// and without --yes, it fails with refusal.
func (x *dotWhere) confirm(o *dotOptions, question string, def bool, refusal string) error {
	if o.yes {
		return nil
	}
	if !x.d.terminal(x.env) {
		return errors.New(refusal)
	}
	ok, err := x.ui.Confirm(question, def)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("nothing was written")
	}
	return nil
}

// sshTarget is what push --from passes to ssh: the person's account, or
// their admin account, on the machine.
func sshTarget(machine, me string, admin bool) (string, error) {
	if machine == "" || strings.HasPrefix(machine, "-") || strings.ContainsFunc(machine, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_@:", r))
	}) {
		return "", fmt.Errorf("--from %q is not a machine's name", machine)
	}
	if strings.Contains(machine, "@") {
		return machine, nil
	}
	if admin {
		return me + names.AdminSuffix + "@" + machine, nil
	}
	return me + "@" + machine, nil
}

// fetchSSH runs ssh for push --from. Its prompts, for a passphrase or a touch, go to the
// terminal, as ssh writes them there itself.
func fetchSSH(ctx context.Context, target, command string) ([]byte, error) {
	return runRemote(ctx, target, command, nil)
}

// remoteRun runs command on target over ssh, with stdin when it is not
// nil, and returns what it wrote to its standard output. An error from a
// command that ran and failed has the method ExitCode.
type remoteRun func(ctx context.Context, target, command string, stdin io.Reader) ([]byte, error)

// runRemote is the remoteRun of ssh itself. What the command writes to its
// standard error is in the error, when it fails.
func runRemote(ctx context.Context, target, command string, stdin io.Reader) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "ssh", "--", target, command)
	cmd.Stdin = stdin
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return out, fmt.Errorf("%w: %s", err, msg)
		}
		return out, err
	}
	return out, nil
}

// propose makes the change, signing it for an admin account's files when
// the person is an admin with a key here, and says what happens next
// (PLAN.md 1.1).
func (x *dotWhere) propose(ctx context.Context, o *dotOptions, kind dotfiles.Kind, command string, change func(*dirsource.Dir, time.Time) (*edit.Change, error)) int {
	env, w := x.env, x.w
	now := x.d.now().UTC().Truncate(time.Second)
	spec := changeSpec{
		command: command, slug: "dotfiles-" + x.me, writeOnly: o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			c, err := change(src, now)
			if err == nil {
				err = edit.Check(src, c, now)
			}
			return c, err
		},
	}
	signedBy, signed := "", false
	switch kind {
	case dotfiles.Team:
		spec.slug = "dotfiles-team"
	case dotfiles.Admin:
		spec.slug = "admin-dotfiles-" + x.me
		key := o.key
		if key == "" {
			k, cleanup, err := w.signKey()
			if err != nil {
				return fail(env, err)
			}
			defer cleanup()
			key = k
		}
		if key != "" {
			line, _, err := readKeyArg(key)
			if err != nil {
				return fail(env, fmt.Errorf("the signing key %s: %v", key, err))
			}
			signedBy = adminOf(x.p, line)
			if signedBy == "" && o.key != "" {
				return fail(env, fmt.Errorf("the key %s is not an admin's key in admins.yaml, so it cannot sign: leave out --key, and an admin signs the change after you", key))
			}
		}
		if signedBy != "" && !o.writeOnly {
			spec.after = signAfter(ctx, env, x.d.deps, w, x.ui, key, o.yes, &signed)
		}
	}
	if err := w.change(ctx, env, spec); err != nil {
		return fail(env, err)
	}
	x.next(kind, signed, signedBy, o.writeOnly, command == "dotfiles rm")
	return cli.ExitOK
}

// next says what happens to the change now, in words (PLAN.md 1.1): who
// still signs, who merges, and when the files arrive.
func (x *dotWhere) next(kind dotfiles.Kind, signed bool, signedBy string, writeOnly, removing bool) {
	w, ui := x.w, x.ui
	where := w.proposal
	if where == "" {
		where = w.target
	}
	if kind == dotfiles.Admin {
		var admins []string
		if x.p.Admins != nil {
			for _, a := range x.p.Admins.Admins {
				if a.Name != signedBy {
					admins = append(admins, a.Name)
				}
			}
		}
		quorum := int64(1)
		if x.p.Admins != nil {
			quorum = max(1, x.p.Admins.Quorum.Privileged.V)
		}
		switch {
		case writeOnly:
			ui.Say("An admin's signature is needed: once the files are committed, an admin runs bunkhouse sign on them.")
		case !signed:
			ui.Say("An admin signs it before it is merged: %s runs bunkhouse sign on %s.", oneOf(admins), where)
		case quorum > 1:
			ui.Say("Signed by %s. It needs %d more admin %s before a build accepts it: %s runs bunkhouse sign --cosign on %s.",
				signedBy, quorum-1, plural(int(quorum-1), "signature", "signatures"), oneOf(admins), where)
		default:
			ui.Say("Signed by %s.", signedBy)
		}
	}
	if writeOnly {
		return
	}
	arrives := "you get it at your next login on each machine where you may log in, unless you changed your copy there"
	switch {
	case kind == dotfiles.Team && removing:
		arrives = "it takes effect at each person's next login, as said above"
	case kind == dotfiles.Admin && removing:
		arrives = fmt.Sprintf("each machine where %s-admin is active takes the files away within minutes, as said above", x.me)
	case removing:
		arrives = "it takes effect at your next login on each machine, as said above"
	case kind == dotfiles.Team:
		arrives = "every normal account gets it at their next login on each machine where they may log in, unless they changed their copy"
	case kind == dotfiles.Admin:
		arrives = fmt.Sprintf("each machine where %s-admin is active installs it within minutes", x.me)
	}
	switch {
	case w.proposal != "":
		ui.Say("Someone with merge rights reviews it. After the merge the next build publishes it, and %s.", arrives)
	case w.target != "" && w.target != w.branch:
		ui.Say("Once %s is merged into %s, the next build publishes it, and %s.", w.target, w.branch, arrives)
	default:
		ui.Say("The next build publishes it, and %s.", arrives)
	}
}

// oneOf names a choice of people: "tim", "tim or priya", "tim, priya or
// sam".
func oneOf(names []string) string {
	switch len(names) {
	case 0:
		return "an admin"
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// ---- rm

func dotfilesRm(ctx context.Context, env *cli.Env, d dotDeps, args []string) int {
	var o dotOptions
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs, true, false)
	pos, code := parseMixed(env, fs, dotRmUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) == 0 {
		return usageFail(env, "name the dotfiles to stop managing")
	}
	if o.team && o.admin {
		return usageFail(env, "--team and --admin change two different sets of dotfiles: give one")
	}
	x, err := openDotfiles(ctx, env, d, &o, "rm", pos[0])
	if err != nil {
		return fail(env, err)
	}
	kind := o.kind(x.admin)
	if err := x.mayChange(kind); err != nil && kind == dotfiles.Admin {
		return fail(env, err)
	}
	paths, errs := x.paths(pos)
	if len(errs) > 0 {
		return failAll(env, errs)
	}
	tree := x.current(kind)
	for _, p := range paths {
		f, ok := dotfiles.Find(tree, p)
		switch {
		case ok && f.Kind == kind:
		case ok && kind == dotfiles.Own:
			errs = append(errs, fmt.Errorf("%s is the team's file, not yours: to stop managing it for everyone, bunkhouse dotfiles rm --team %s", p, p))
		default:
			errs = append(errs, fmt.Errorf("%s is not in %s: bunkhouse dotfiles status lists your dotfiles", p, kind.Tree(x.me).Dir()))
		}
	}
	if len(errs) > 0 {
		return failAll(env, errs)
	}
	x.ui.Say("%s: stop managing %s. The copy in your home stays.", x.treeTitle(kind), strings.Join(paths, ", "))
	switch kind {
	case dotfiles.Own:
		for _, p := range paths {
			if slices.ContainsFunc(x.p.Dotfiles, func(e load.FileEntry) bool { return e.Path == p }) {
				x.ui.Say("On your machines the team's %s takes its place at your next login, unless you changed your copy there.", p)
			} else {
				x.ui.Say("On your machines, a copy of %s you never changed is removed at your next login; one you changed stays.", p)
			}
		}
	case dotfiles.Team:
		x.ui.Say("On every machine, a copy nobody changed is removed at their next login; one they changed stays.")
		if err := x.confirm(&o, "Stop managing these for everyone?", false, "--team changes every normal account's dotfiles: give --yes to go ahead"); err != nil {
			return fail(env, err)
		}
	case dotfiles.Admin:
		x.ui.Say("On machines where %s-admin is active, the agent removes them; an edit made there is kept aside first, root-only, and bunkhouse dotfiles status there says where.", x.me)
	}
	return x.propose(ctx, &o, kind, "dotfiles rm", func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.RemoveDotfiles(src, now, kind.Tree(x.me), paths)
	})
}
