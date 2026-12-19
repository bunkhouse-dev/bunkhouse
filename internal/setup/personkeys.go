package setup

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
)

// githubComment starts the comment that person add --github and person
// keys give a key from GitHub: github:HANDLE. It is where the policy
// records a person's GitHub account (C1, "Comments are for the policy
// directory").
const githubComment = "github:"

const personKeysUsage = `usage: bunkhouse person keys --github HANDLE USERNAME [options]
       bunkhouse person keys --all [options]

Reads the public SSH keys GitHub lists for HANDLE and compares them with
people/keys/USERNAME.pub: the keys that are new on GitHub, the keys from
github:HANDLE that GitHub no longer lists, and the ones that stay. Then it
asks, appends the new keys with the comment github:HANDLE, takes out the
lines of the keys GitHub no longer lists, runs the checks, commits the
change, and pushes it or opens a pull request. No signature is needed.

Only a line with the comment github:HANDLE is ever taken out: a key the
person added another way stays, whatever GitHub lists (C1, "People own
it").

--all does this for every active person whose keys file has a key with the
comment github:HANDLE, as person add --github and this command write it.

Options:
`

// fileLine is a line of a keys file, numbered from 1.
type fileLine struct {
	n    int
	text string
}

// keyDiff is a person's keys file against the keys GitHub lists for a
// handle.
type keyDiff struct {
	username, handle string

	// added are the lines to append; removed the lines from the handle
	// that GitHub no longer lists; unchanged the lines whose key GitHub
	// lists; kept the lines from elsewhere.
	added                    []string
	removed, unchanged, kept []fileLine
}

// diffKeys compares the keys file data with github, the lines GitHub lists
// for handle, each already with its comment github:HANDLE.
func diffKeys(username, handle string, data []byte, github []string) keyDiff {
	kd := keyDiff{username: username, handle: handle}
	have := map[string]bool{}
	listed := map[string]bool{}
	for _, line := range github {
		if k, problem := load.ParseKeyLine(line); problem == "" {
			listed[k.String()] = true
		}
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		k, problem := load.ParseKeyLine(line)
		if line == "" || strings.HasPrefix(line, "#") || problem != "" {
			continue
		}
		have[k.String()] = true
		l := fileLine{n: i + 1, text: line}
		switch {
		case listed[k.String()]:
			kd.unchanged = append(kd.unchanged, l)
		case slices.Contains(handles(line), handle):
			kd.removed = append(kd.removed, l)
		default:
			kd.kept = append(kd.kept, l)
		}
	}
	for _, line := range github {
		if k, problem := load.ParseKeyLine(line); problem == "" && !have[k.String()] {
			have[k.String()] = true
			kd.added = append(kd.added, line)
		}
	}
	return kd
}

// handles returns the GitHub accounts a key line's comment names.
func handles(line string) []string {
	var hs []string
	for i, f := range strings.Fields(line) {
		if h, ok := strings.CutPrefix(f, githubComment); ok && i >= 2 && h != "" {
			hs = append(hs, h)
		}
	}
	return hs
}

// describeKey names a key line by its type and fingerprint, and its
// comment.
func describeKey(line string) string {
	key, comment, err := signer.ParseKeyLine(line)
	if err != nil {
		return line
	}
	s := key.Type() + " " + key.Fingerprint()
	if comment != "" {
		s += " " + comment
	}
	return s
}

// show says the diff.
func (kd keyDiff) show(ui *prompter) {
	path := edit.KeysFile(kd.username)
	ui.Say("%s against the keys GitHub lists for %s:", path, kd.handle)
	for _, l := range kd.added {
		ui.Say("  + %s (new on GitHub)", describeKey(l))
	}
	for _, l := range kd.removed {
		ui.Say("  - line %d: %s (no longer on GitHub)", l.n, describeKey(l.text))
	}
	for _, l := range kd.unchanged {
		ui.Say("  = line %d: %s (unchanged)", l.n, describeKey(l.text))
	}
	for _, l := range kd.kept {
		ui.Say("    line %d: %s (not from %s%s, left as it is)", l.n, describeKey(l.text), githubComment, kd.handle)
	}
}

func personKeys(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var handle string
	var all, yes bool
	flags := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(flags)
	flags.StringVar(&handle, "github", "", "the GitHub account whose public SSH keys the person logs in with")
	flags.BoolVar(&all, "all", false, "every active person whose keys file has a key from GitHub")
	flags.BoolVar(&yes, "yes", false, "make the change without asking")
	pos, code := parseMixed(env, flags, personKeysUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	switch {
	case all && (handle != "" || len(pos) != 0):
		return usageFail(env, "--all takes neither --github nor a username")
	case !all && (handle == "" || len(pos) != 1):
		return usageFail(env, "give --github HANDLE and one username, or --all")
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}

	src, err := dirsource.Open(w.dir)
	if err != nil {
		return fail(env, err)
	}
	defer src.Close()
	p, _ := load.Load(src)
	read := func(username string) ([]byte, error) {
		data, err := src.ReadFile(edit.KeysFile(username), load.MaxFileSize)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return data, nil
	}
	type pair struct{ username, handle string }
	var pairs []pair
	if all {
		for _, person := range p.People {
			if !person.Active() {
				continue
			}
			data, err := read(person.Username)
			if err != nil {
				return fail(env, err)
			}
			var seen []string
			for line := range strings.SplitSeq(string(data), "\n") {
				for _, h := range handles(strings.TrimSpace(line)) {
					if !slices.Contains(seen, h) {
						seen = append(seen, h)
						pairs = append(pairs, pair{person.Username, h})
					}
				}
			}
		}
		if len(pairs) == 0 {
			ui.Say("No active person's keys file has a key from GitHub, one with the comment %sHANDLE that person add --github and person keys write, so the policy records no GitHub account to read. Give --github HANDLE USERNAME for a person.", githubComment)
			return cli.ExitOK
		}
	} else {
		if !slices.ContainsFunc(p.People, func(person load.Person) bool { return person.Username == pos[0] }) {
			return fail(env, fmt.Errorf("%s is not a person in %s", pos[0], edit.PeopleFile))
		}
		pairs = []pair{{pos[0], handle}}
	}

	updates := map[string]edit.KeyUpdate{}
	for _, pr := range pairs {
		github, err := githubKeys(ctx, d, w, ui, pr.handle)
		if err != nil {
			return fail(env, err)
		}
		data, err := read(pr.username)
		if err != nil {
			return fail(env, err)
		}
		kd := diffKeys(pr.username, pr.handle, data, github)
		kd.show(ui)
		u := updates[pr.username]
		u.Add = append(u.Add, kd.added...)
		for _, l := range kd.removed {
			k, _ := load.ParseKeyLine(l.text)
			u.Drop = append(u.Drop, edit.GitHubKey{Key: k.String(), Handle: pr.handle})
		}
		if len(u.Add)+len(u.Drop) > 0 {
			updates[pr.username] = u
		}
	}
	if len(updates) == 0 {
		ui.Say("The keys files match GitHub, so nothing is changed.")
		return cli.ExitOK
	}
	if !yes {
		ok, err := ui.Confirm("\nMake this change?", false)
		if err != nil {
			return fail(env, err)
		}
		if !ok {
			ui.Say("Nothing was changed.")
			return cli.ExitOK
		}
	}

	now := d.now().UTC().Truncate(time.Second)
	slug, summary := "keys-github", "bring keys up to date with GitHub"
	if !all {
		slug, summary = "keys-"+pos[0], "bring "+pos[0]+"'s keys up to date with GitHub"
	}
	err = w.change(ctx, env, changeSpec{
		command: "person keys", slug: slug, writeOnly: o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			c, err := edit.UpdateKeys(src, now, updates)
			if err != nil {
				return nil, err
			}
			if c == nil {
				return nil, errors.New("the accepted policy matches GitHub already")
			}
			c.Summary = summary
			return c, nil
		},
	})
	if err != nil {
		return fail(env, err)
	}
	ui.Say("%s", noSignature)
	return cli.ExitOK
}
