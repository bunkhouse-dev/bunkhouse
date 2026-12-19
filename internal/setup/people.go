package setup

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/termfmt"
)

// Person returns the bunkhouse person command: add, remove and restore a
// person by hand, in a team without an identity provider, bring a person's
// keys up to date with GitHub, print the note to send them, and give a
// person an admin account or take it away.
func Person() cli.Command { return personCommand(osDeps()) }

func personCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "person",
		Summary: "Add, remove or restore a person by hand, bring their keys up to date with GitHub, print the note to send them, or give them an admin account.",
		Subcommands: []cli.Command{
			{Name: "add", Summary: "Add a person, with their keys, and commit or propose the change.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return personAdd(ctx, env, d, args)
			}},
			{Name: "welcome", Summary: "Print the note to send a person: their username, where they log in, and SSH config entries.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return personWelcome(ctx, env, d, args)
			}},
			{Name: "keys", Summary: "Bring a person's keys from GitHub up to date: add the new ones, take out the dropped ones.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return personKeys(ctx, env, d, args)
			}},
			{Name: "admin-key", Summary: "Give a person an admin account with their admin keys, or take it away; signed.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return personAdminKey(ctx, env, d, args)
			}},
			{Name: "remove", Summary: "Remove a person: their account is locked everywhere.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return personStatus(ctx, env, d, args, false)
			}},
			{Name: "restore", Summary: "Make a removed person active again.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return personStatus(ctx, env, d, args, true)
			}},
		},
	}
}

// noSignature is what the person commands say about signing. C1, "What
// needs an admin signature": people "are unsigned".
const noSignature = "No signature is needed: people, their keys and their groups are not signed (C1, \"What needs an admin signature\")."

// common are the options every day-to-day command takes.
type common struct {
	dir, org  string
	writeOnly bool
}

func (c *common) define(fs *flag.FlagSet) {
	fs.StringVar(&c.dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&c.org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.BoolVar(&c.writeOnly, "write-only", false, "only write the files: commit nothing, push nothing")
}

// parseMixed parses options and arguments in any order, as people type
// them: bunkhouse person add sarah "Sarah Chen" --key sarah.pub.
func parseMixed(env *cli.Env, fs *flag.FlagSet, usage string, args []string) ([]string, int) {
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprint(env.Stderr, usage)
		fs.PrintDefaults()
	}
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, cli.ExitOK
			}
			return nil, cli.ExitUsage
		}
		if fs.NArg() == 0 {
			return positional, -1
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func fail(env *cli.Env, err error) int {
	fmt.Fprintln(env.Stderr, termfmt.For(env.Stderr).Error(env.Prog, err.Error()))
	return cli.ExitFailure
}

func usageFail(env *cli.Env, format string, args ...any) int {
	s := termfmt.For(env.Stderr)
	fmt.Fprintln(env.Stderr, s.Error(env.Prog, fmt.Sprintf(format, args...)))
	fmt.Fprintf(env.Stderr, "%s\n", s.Dim(fmt.Sprintf("Run '%s -h' for the options.", env.Prog)))
	return cli.ExitUsage
}

const personAddUsage = `usage: bunkhouse person add USERNAME "DISPLAY NAME" (--key FILE | --github HANDLE)... [options]

Adds a person by hand, in a team without an identity provider: allocates
their UID and sub-ID block, writes people/people.yaml, appends their keys to
people/keys/USERNAME.pub and the IDs to retired-ids, and runs the checks.
Then it commits the change, and pushes it or opens a pull request. No
signature is needed.

--group adds the person to a group of groups.yaml, changing only its
members line, or makes a new group with the person as its member.

On a terminal it then prints a note to send the person, as bunkhouse
person welcome does, for the policy as the change leaves it: their
username, the machines they may log in to, how to log in, entries for
their SSH config and a link to the guide that sets up SSH on their
computer. Elsewhere it says how to print the note.

Options:
`

func personAdd(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var keyFiles, handles, groups multiFlag
	var email string
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.Var(&keyFiles, "key", "a file of SSH public keys, one a line, such as ~/.ssh/id_ed25519.pub; may be repeated")
	fs.Var(&handles, "github", "a GitHub account whose public SSH keys the person logs in with; may be repeated")
	fs.Var(&groups, "group", "a group of groups.yaml to add the person to, made when it is new; may be repeated")
	fs.StringVar(&email, "email", "", "the person's email, for people to read; Tailscale SSH rules use it as their tailnet login, so it must be theirs alone")
	pos, code := parseMixed(env, fs, personAddUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 2 {
		return usageFail(env, "give the username and the display name, such as: sarah \"Sarah Chen\"")
	}
	if len(keyFiles) == 0 && len(handles) == 0 {
		return usageFail(env, "give the person's keys with --key FILE or --github HANDLE")
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}
	var keys []string
	for _, f := range keyFiles {
		lines, err := readKeyFile(f)
		if err != nil {
			return fail(env, err)
		}
		keys = append(keys, lines...)
	}
	for _, h := range handles {
		lines, err := githubKeys(ctx, d, w, ui, h)
		if err != nil {
			return fail(env, err)
		}
		keys = append(keys, lines...)
	}
	now := d.now().UTC().Truncate(time.Second)
	n := edit.NewPerson{Username: pos[0], Name: pos[1], Email: email, Keys: keys, Groups: groups}
	// after is the policy as the change leaves it, for the welcome note.
	var after *accessReport
	err = w.change(ctx, env, changeSpec{
		command: "person add", slug: "add-" + n.Username, writeOnly: o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			c, err := edit.AddPerson(src, now, n)
			if err != nil {
				return nil, err
			}
			if err := edit.Check(src, c, now); err != nil {
				return nil, err
			}
			after, _ = gatherAccess(edit.With(src, c), now)
			return c, nil
		},
	})
	if err != nil {
		return fail(env, err)
	}
	ui.Say("%s", noSignature)
	if after != nil {
		welcomeAfterAdd(ui, d.terminal(env), after, n.Username)
	}
	return cli.ExitOK
}

// readKeyFile reads the key lines of a .pub file: every line that is not
// blank and not a comment.
func readKeyFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("%s holds no key", path)
	}
	return lines, nil
}

// githubKeys reads the public SSH keys GitHub lists for handle, the ones
// of the four allowed types, each with the comment github:HANDLE.
func githubKeys(ctx context.Context, d deps, w *workspace, ui *prompter, handle string) ([]string, error) {
	api := d.githubAPI
	if w.s != nil && w.s.GitHub != nil && w.s.GitHub.API != "" {
		api = w.s.GitHub.API
	}
	token, _, err := github.FindToken(ctx, d.lookPath, d.run, d.getenv)
	if err != nil {
		return nil, fmt.Errorf("--github %s needs a GitHub token to read the keys: %v", handle, err)
	}
	all, err := github.UserKeys(ctx, api, token, d.http, handle)
	if err != nil {
		return nil, err
	}
	var keys []string
	skipped := 0
	for _, line := range all {
		if _, problem := load.ParseKeyLine(line); problem != "" {
			skipped++
			continue
		}
		keys = append(keys, line+" github:"+handle)
	}
	if skipped > 0 {
		ui.Say("Left out %d of %s's GitHub keys: RSA and other types are not allowed for logins.", skipped, handle)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("GitHub lists no key of an allowed type for %s (ssh-ed25519, ecdsa-sha2-nistp256 or their security-key forms)", handle)
	}
	return keys, nil
}

const personStatusUsage = `usage: bunkhouse person remove|restore USERNAME [options]

remove sets the person's status to removed: their account is locked on
every machine with the next bundle, and their admin account, if they have
one, is suspended. restore makes them active again. It commits the change,
and pushes it or opens a pull request. No signature is needed.

Options:
`

func personStatus(ctx context.Context, env *cli.Env, d deps, args []string, active bool) int {
	var o common
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	pos, code := parseMixed(env, fs, personStatusUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give one username")
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}
	now := d.now().UTC().Truncate(time.Second)
	verb := "remove"
	if active {
		verb = "restore"
	}
	var outstanding []string
	err = w.change(ctx, env, changeSpec{
		command: "person " + verb, slug: verb + "-" + pos[0], writeOnly: o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			c, err := edit.SetStatus(src, now, pos[0], active)
			if err != nil {
				return nil, err
			}
			if err := edit.Check(src, c, now); err != nil {
				return nil, err
			}
			// C1, "Suspended and revoked": what is still outstanding for
			// a removed person is a follow-up, never a reason to stop.
			for _, f := range check.Tree(edit.With(src, c), now) {
				if f.Severity == load.FollowUp && f.Check == 2 && strings.Contains(f.Message, pos[0]) {
					outstanding = append(outstanding, f.Message)
				}
			}
			return c, nil
		},
	})
	if err != nil {
		return fail(env, err)
	}
	ui.Say("%s", noSignature)
	if len(outstanding) > 0 {
		ui.Say("Still outstanding for %s, which an admin signs away:", pos[0])
		for _, m := range outstanding {
			ui.Say("  - %s", m)
		}
	}
	if !active {
		ui.Say("Machines lock the account when the bundle built from this change reaches them; bunkhoused tick on a machine applies it at once.")
	}
	return cli.ExitOK
}
