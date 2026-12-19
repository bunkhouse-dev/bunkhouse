package setup

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/release"
)

// Machine returns the bunkhouse machine command: add a machine, accept the
// entry it printed, and remove one.
func Machine() cli.Command { return machineCommand(osDeps()) }

func machineCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "machine",
		Summary: "Add a machine: print the line that enrolls it, then accept its entry; or remove one.",
		Subcommands: []cli.Command{
			{Name: "add", Summary: "Print the line to run on a new machine.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return machineAdd(ctx, env, d, args)
			}},
			{Name: "accept", Summary: "Take the entry a machine printed, sign it, and commit or propose the change.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return machineAccept(ctx, env, d, args)
			}},
			{Name: "remove", Summary: "Take a machine out: its entry, signed, and its access to the bundle.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return machineRemove(ctx, env, d, args)
			}},
		},
	}
}

const machineAddUsage = `usage: bunkhouse machine add --tags NAME[,NAME...] [options]
       bunkhouse machine add --tags ... --ssh root@HOST [--deb FILE | --rpm FILE] [options]

Prints the one line to run, as root, on a new machine: it installs
Bunkhouse there, checked against the release key, and runs bunkhoused
enroll with the organisation's anchor, where the bundle is, the machine's
tags and their kind. Each tag needs its machines/TAG.yaml first, and all
must be of one kind: the machine records the kind when it enrolls, and
keeps it. The machine sets itself up and prints a short entry; paste
it into bunkhouse machine accept.

With --ssh it does all of that from here instead: it copies the package
for the machine's system and architecture over ssh, checked against the
release key, installs it with apt-get, or dnf on the RHEL family, enrolls
the machine, and accepts the entry it prints as bunkhouse machine accept
does, which asks you to sign. The package comes from the release of this
bunkhouse (the latest, for a development build), through your GitHub
login while Bunkhouse's repository is private, or from --deb or --rpm.

Options:
`

func machineAdd(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var tags, name, bundle, target, debFile, rpmFile, key string
	var yes bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.StringVar(&tags, "tags", "", "the machine's tags, such as dev or tag:dev, separated by commas")
	fs.StringVar(&name, "name", "", "the machine's name in machines/enrolled.yaml (default: its host name)")
	fs.StringVar(&bundle, "bundle", "", "where machines fetch the bundle: github:OWNER/REPO, an https URL or an absolute path (default: where init set up publishing)")
	fs.StringVar(&target, "ssh", "", "install Bunkhouse on the machine over ssh, as root@HOST, enroll it and accept its entry")
	fs.StringVar(&debFile, "deb", "", "with --ssh: the .deb to install on a Debian or Ubuntu machine, with the release's SHA256SUMS and SHA256SUMS.sig beside it (default: from the release)")
	fs.StringVar(&rpmFile, "rpm", "", "with --ssh: the .rpm to install on a RHEL-family machine, with the release's SHA256SUMS and SHA256SUMS.sig beside it (default: from the release)")
	fs.StringVar(&key, "key", "", "with --ssh: your signing key, as ssh-keygen -f takes it (default: the one init used)")
	fs.BoolVar(&yes, "yes", false, "with --ssh: sign without asking")
	pos, code := parseMixed(env, fs, machineAddUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(env, "unexpected argument %q", pos[0])
	}
	if target == "" && (debFile != "" || rpmFile != "" || key != "" || yes) {
		return usageFail(env, "--deb, --rpm, --key and --yes go with --ssh")
	}
	if target != "" {
		if err := checkSSHTarget(target); err != nil {
			return usageFail(env, "--ssh: %v", err)
		}
	}
	list := splitTags(tags)
	if err := edit.CheckTags(list); err != nil {
		return usageFail(env, "--tags: %v", err)
	}
	if name != "" && names.TagHostSecret(name) != nil {
		return usageFail(env, "--name %q is not a host name: a-z, 0-9 and -, starting with a letter, at most 63", name)
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, true)
	if err != nil {
		return fail(env, err)
	}
	if bundle == "" && w.s != nil {
		bundle = w.s.FetchURL
	}
	if bundle == "" {
		return fail(env, errors.New("give --bundle: where machines fetch the bundle, github:OWNER/REPO, an https URL or an absolute path. init did not set up publishing here"))
	}
	store, err := anchorStore(d)
	if err != nil {
		return fail(env, err)
	}
	c, err := store.Configured("", d.getenv(anchors.EnvAnchor))
	if err != nil {
		return fail(env, err)
	}
	kind, err := tagsKind(w.dir, list)
	if err != nil {
		return fail(env, err)
	}
	enrollArgs := []string{"-anchor", c.Anchor.String(), "-bundle", bundle, "-tags", strings.Join(list, ","), "-kind", kind}
	if name != "" {
		enrollArgs = append(enrollArgs, "-name", name)
	}
	if target != "" {
		return machineAddSSH(ctx, env, d, ui, o, sshAdd{target: target, debFile: debFile, rpmFile: rpmFile, key: key, yes: yes, enroll: enrollArgs})
	}
	line := "sudo bunkhoused enroll " + shellJoin(enrollArgs)
	if base := releaseBase(d); base != "" {
		// sudo passes on no environment, so an address other than the
		// pinned one is given to sh after it.
		envs := ""
		if d.getenv(envReleaseURL) != "" {
			envs = envReleaseURL + "=" + shellQuote(base) + " "
		}
		ui.Say("Run this on the new machine. It installs Bunkhouse, checked against the release key, and enrolls the machine:\n\n  curl -fsSL %s/install-machine.sh | sudo %ssh -s -- %s\n", shellQuote(base), envs, shellJoin(enrollArgs))
		ui.Say("Where Bunkhouse is installed already, the line is:\n\n  %s\n", line)
	} else {
		ui.Say("Run this on the new machine, once Bunkhouse is installed there:\n\n  %s\n", line)
		ui.Say("Bunkhouse's repository is private for now, so a machine cannot download Bunkhouse by itself. Add --ssh root@HOST to this command to install it and enroll from here, over ssh; or copy install-machine.sh from the release (gh release download --repo %s --pattern install-machine.sh) to the machine and run it there as root with the options of the line above, which needs a GitHub login that can read %s there too.", release.Repo, release.Repo)
	}
	if strings.HasPrefix(bundle, "github:") {
		ui.Say("It prints the machine's entry, with the key it reads the bundle with, and waits. Run bunkhouse machine accept here and paste that entry: it lets the machine's key read the bundle, and you sign the entry. The machine then sets itself up, and is live once the change is accepted and built.")
		return cli.ExitOK
	}
	ui.Say("It sets the machine up and prints the machine's entry. Then run bunkhouse machine accept here and paste that entry: you sign it, and the machine is live once the change is accepted and built.")
	return cli.ExitOK
}

// tagsKind returns the one kind that the tags have in the policy directory
// dir. The machine records it when it enrolls, before any snapshot names it,
// and never operates under the other kind (C2, Enrollment, step 4; C3, R5).
// A tag with no file yet, and tags of two kinds, are refused.
func tagsKind(dir string, tags []string) (string, error) {
	src, err := dirsource.Open(dir)
	if err != nil {
		return "", err
	}
	p, _ := load.Load(src)
	src.Close()
	kind := ""
	for _, t := range tags {
		i := slices.IndexFunc(p.Tags, func(tag load.Tag) bool { return "tag:"+tag.Name == t })
		if i < 0 {
			name := strings.TrimPrefix(t, "tag:")
			return "", fmt.Errorf("%s has no machines/%s.yaml in %s, so it has no kind yet. Make the tag first, with its kind and who may log in: %s, or write the file by hand. Then add the machine: the machine records its kind when it enrolls, and keeps it", t, name, dir, edit.TagAddHint(name))
		}
		if k := p.Tags[i].Kind; k != "protected" && k != "delegated" {
			return "", fmt.Errorf("%s has the kind %q in machines/%s.yaml, and a kind is protected or delegated", t, k, p.Tags[i].Name)
		}
		if kind != "" && p.Tags[i].Kind != kind {
			return "", fmt.Errorf("the tags are of two kinds, %s and %s: a machine's tags are all of one kind", kind, p.Tags[i].Kind)
		}
		kind = p.Tags[i].Kind
	}
	return kind, nil
}

func splitTags(s string) []string {
	var out []string
	for t := range strings.SplitSeq(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			if !strings.HasPrefix(t, "tag:") {
				t = "tag:" + t
			}
			out = append(out, t)
		}
	}
	return out
}

// shellJoin quotes each word for a POSIX shell and joins them with spaces.
func shellJoin(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	return strings.Join(quoted, " ")
}

// shellQuote quotes s for a POSIX shell when it needs it.
func shellQuote(s string) string {
	plain := true
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/:._-=@%+,", c)) {
			plain = false
		}
	}
	if plain && s != "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

const machineAcceptUsage = `usage: bunkhouse machine accept [--from FILE] [options]

Takes the entry a new machine printed, pasted on standard input or read from
--from, and appends it to machines/enrolled.yaml. A machine is signed, so it
then signs the change as bunkhouse sign does, after showing what is about to
be signed. When the entry has a fetch_key, the key the machine reads the
bundle with, it then lets that key read the bundle: on GitHub, a read-only
deploy key on the bundle's repository. Then it commits the change, and
pushes it or opens a pull request. If the key cannot be added, nothing is
committed.

Any admin can accept a machine. Where init's settings are not on this
machine, the bundle's repository is the one the build job of the clone's
origin, a repository on github.com, publishes to, and the key is added
with your own GitHub token (GITHUB_TOKEN, or gh's login). With a policy
that is not on GitHub there is no key to add: the machine reads the bundle
where you publish it.

A machine enrolled again keeps its identity and may bring a new fetch_key:
its entry gets the new key, which replaces the old one on GitHub. The old
key is found by the key itself, not by its title; a deploy key under the
machine's name that is neither is left, and reported as stale.

Options:
`

func machineAccept(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var from, tags, key string
	var yes bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.StringVar(&from, "from", "", "a file holding the entry (default: standard input)")
	fs.StringVar(&tags, "tags", "", "the machine's tags, when its entry has none")
	fs.StringVar(&key, "key", "", "your signing key, as ssh-keygen -f takes it (default: the one init used)")
	fs.BoolVar(&yes, "yes", false, "sign without asking")
	pos, code := parseMixed(env, fs, machineAcceptUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(env, "unexpected argument %q", pos[0])
	}
	text, err := readEntry(env, d, from)
	if err != nil {
		return fail(env, err)
	}
	return acceptEntry(ctx, env, d, o, text, tags, key, yes)
}

// acceptEntry is machine accept once the entry's text is read.
func acceptEntry(ctx context.Context, env *cli.Env, d deps, o common, text, tags, key string, yes bool) int {
	e, err := edit.ParseEntry(text)
	if err != nil {
		return fail(env, err)
	}
	if given := splitTags(tags); len(given) > 0 {
		if len(e.Tags) > 0 && !slices.Equal(e.Tags, given) {
			return fail(env, fmt.Errorf("the entry has the tags %s and --tags gives %s: give one", strings.Join(e.Tags, ","), strings.Join(given, ",")))
		}
		e.Tags = given
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}
	if key == "" {
		k, cleanup, err := w.signKey()
		if err != nil {
			return fail(env, err)
		}
		defer cleanup()
		key = k
	}
	if key == "" {
		return fail(env, errNoKey)
	}
	// Where the machine's key is let read the bundle, found before anything
	// is signed, so that a missing token or setting stops the command
	// before it asks for a signature.
	var keys machineKeys
	none := ""
	if !o.writeOnly {
		if keys, none, err = w.machineKeys(ctx); err != nil {
			return fail(env, fmt.Errorf("letting %s's key read the bundle: %w", e.Name, err))
		}
	}
	// The machine's own access to the bundle. It asks for nothing that
	// matters until the change is accepted. It is granted once the entry
	// is taken and signed, so that an entry the policy refuses, such as
	// one under the name of another machine, changes no access; and before
	// the change is committed, so that a host that cannot grant it leaves
	// nothing behind.
	//
	// Access is matched by the key: a machine enrolled again loses the
	// access of the key its entry carried before (previous), and any other
	// key under its name is only reported.
	var previous string
	register := func() error {
		hasKey := e.FetchKey != "" || previous != ""
		switch {
		case o.writeOnly:
			return nil
		case keys == nil:
			// Said whenever the policy's host has no keys, and here
			// without settings only when the machine has one.
			switch {
			case w.host != nil:
				ui.Say("%s", none)
			case hasKey:
				ui.Say("%s If the bundle is published on GitHub, accept the entry again from a clone of the policy repository there: that adds %s's key.", none, e.Name)
			}
			return nil
		case !hasKey:
			return nil
		}
		stale, err := keys.RegisterMachine(ctx, e.Name, e.FetchKey, previous)
		for _, s := range stale {
			ui.Say("Stale: %s.", s)
		}
		if err != nil {
			return fmt.Errorf("letting %s's key read the bundle on %s: %w", e.Name, keys.PublishRepository(), err)
		}
		if e.FetchKey != "" {
			ui.Say("%s's key reads the bundle on %s, as a read-only deploy key.", e.Name, keys.PublishRepository())
		}
		return nil
	}
	now := d.now().UTC().Truncate(time.Second)
	signed := false
	sign := signAfter(ctx, env, d, w, ui, key, yes, &signed)
	err = w.change(ctx, env, changeSpec{
		command: "machine accept", slug: "enroll-" + e.Name, writeOnly: o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			p, err := fetchKeyOf(src, e.Name)
			if err != nil {
				return nil, err
			}
			previous = p
			return edit.AddHost(src, now, e)
		},
		after: func(ctx context.Context, acceptedRef string) ([]string, error) {
			files, err := sign(ctx, acceptedRef)
			if err == nil {
				err = register()
			}
			if err == nil && signed {
				// The secrets on the machine's tags, in the same change.
				files = append(files, secretsForMachine(ctx, env, d, w, ui, acceptedRef, e.Name, e.Tags, false)...)
			}
			return files, err
		},
	})
	if errors.Is(err, edit.ErrEnrolled) {
		// Listed as it is: its key is the one the policy has.
		if err := register(); err != nil {
			return fail(env, err)
		}
		ui.Say("%s is listed already with this entry: nothing to change.", e.Name)
		return cli.ExitOK
	}
	if err != nil {
		return fail(env, err)
	}
	if signed {
		ui.Say("%s is signed. Once the change is accepted and built, the machine applies the bundle within minutes.", e.Name)
	}
	return cli.ExitOK
}

// fetchKeyOf is the fetch_key that machines/enrolled.yaml in src gives the
// machine name, or "".
func fetchKeyOf(src *dirsource.Dir, name string) (string, error) {
	data, err := src.ReadFile(edit.EnrolledFile, load.MaxFileSize)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	hosts, err := load.Enrolled(data)
	if err != nil {
		return "", fmt.Errorf("%s: %w", edit.EnrolledFile, err)
	}
	for _, h := range hosts {
		if h.Name == name {
			return h.FetchKey.V, nil
		}
	}
	return "", nil
}

// signAfter is the step of a change to machines/enrolled.yaml that signs
// it, as bunkhouse sign does, against the accepted policy. signed reports
// that it did.
func signAfter(ctx context.Context, env *cli.Env, d deps, w *workspace, ui *prompter, key string, yes bool, signed *bool) func(context.Context, string) ([]string, error) {
	return func(ctx context.Context, acceptedRef string) ([]string, error) {
		if acceptedRef == "" && w.repo != nil {
			ref, err := w.accepted(ctx)
			if err != nil {
				return nil, err
			}
			acceptedRef = ref
		}
		if acceptedRef == "" {
			ui.Say("The policy directory is not in Git, so sign cannot read the accepted policy from it: run bunkhouse sign --base <a copy of the accepted policy>.")
			return nil, nil
		}
		req := author.SignRequest{Dir: w.dir, BaseRef: acceptedRef, Key: key, Yes: yes, Finisher: &collect{}}
		if d.signer != nil {
			s, err := d.signer(key)
			if err != nil {
				return nil, err
			}
			req.Signer = s
		}
		if code := author.SignChange(ctx, env, req); code != cli.ExitOK {
			return nil, errors.New("the change was not signed, so nothing was committed")
		}
		*signed = true
		return req.Finisher.(*collect).files, nil
	}
}

const machineRemoveUsage = `usage: bunkhouse machine remove NAME [options]

Takes the machine NAME out: its entry in machines/enrolled.yaml, and nothing
else of the file. A machine is signed, so it then signs the change as
bunkhouse sign does, and commits it, and pushes it or opens a pull request.
Then it takes away the machine's access to the bundle: on GitHub, its deploy
key on the bundle's repository. The machine stops getting bundles at once,
and stops serving logins once its bundle is too old (ttl.login). If the key
cannot be taken off, it exits 1 and says what to run.

Any admin can remove a machine. Where init's settings are not on this
machine, the bundle's repository is the one the build job of the clone's
origin, a repository on github.com, publishes to, and the key is taken off
with your own GitHub token (GITHUB_TOKEN, or gh's login). With a policy
that is not on GitHub there is no key to take off: the machine reads the
next bundle, which does not list it, and withdraws everything.

Options:
`

func machineRemove(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var key string
	var yes bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.StringVar(&key, "key", "", "your signing key, as ssh-keygen -f takes it (default: the one init used)")
	fs.BoolVar(&yes, "yes", false, "sign without asking")
	pos, code := parseMixed(env, fs, machineRemoveUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the machine's name, once")
	}
	name := pos[0]
	if names.TagHostSecret(name) != nil {
		return usageFail(env, "%q is not a machine's name", name)
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}
	if key == "" {
		k, cleanup, err := w.signKey()
		if err != nil {
			return fail(env, err)
		}
		defer cleanup()
		key = k
	}
	if key == "" {
		return fail(env, errNoKey)
	}
	// Where the machine's key is taken off, found before anything is
	// signed: once the removal is written, only the call that takes the
	// key off is left to fail.
	var keys machineKeys
	none := ""
	if !o.writeOnly {
		if keys, none, err = w.machineKeys(ctx); err != nil {
			return fail(env, fmt.Errorf("finding where %s's key reads the bundle, before anything is changed: %w", name, err))
		}
	}
	now := d.now().UTC().Truncate(time.Second)
	signed := false
	// The key the machine reads the bundle with, and its tags, as the
	// policy the change starts from lists them.
	var fetchKey string
	var tags []string
	sign := signAfter(ctx, env, d, w, ui, key, yes, &signed)
	err = w.change(ctx, env, changeSpec{
		command: "machine remove", slug: "remove-" + name, writeOnly: o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			c, err := edit.RemoveHost(src, now, name)
			if err != nil {
				return nil, err
			}
			data, err := src.ReadFile(edit.EnrolledFile, load.MaxFileSize)
			if err != nil {
				return nil, err
			}
			hosts, err := load.Enrolled(data)
			if err != nil {
				return nil, err
			}
			for _, h := range hosts {
				if h.Name == name {
					fetchKey = h.FetchKey.V
					tags = nil
					for _, t := range h.Tags {
						tags = append(tags, t.String())
					}
				}
			}
			return c, nil
		},
		after: func(ctx context.Context, acceptedRef string) ([]string, error) {
			files, err := sign(ctx, acceptedRef)
			if err == nil && signed {
				// The secrets the machine got, without it, in the same
				// change.
				files = append(files, secretsForMachine(ctx, env, d, w, ui, acceptedRef, name, tags, true)...)
			}
			return files, err
		},
	})
	if err != nil {
		return fail(env, err)
	}
	if signed {
		ui.Say("The removal of %s is signed. Once it is accepted and built, no bundle lists the machine.", name)
	}
	switch {
	case o.writeOnly:
		return cli.ExitOK
	case keys == nil:
		switch {
		case w.host != nil:
			ui.Say("%s", none)
		case fetchKey != "":
			ui.Say("%s If the bundle is published on GitHub, %s's key still reads it there: delete the deploy key titled %q on that repository.", none, name, github.MachineKeyPrefix+name)
		}
		return cli.ExitOK
	case fetchKey == "":
		return cli.ExitOK
	}
	if err := keys.UnregisterMachine(ctx, name, fetchKey); err != nil {
		return fail(env, unregisterFailed(name, fetchKey, keys.PublishRepository(), err))
	}
	ui.Say("%s can no longer read the bundle.", name)
	return cli.ExitOK
}

// unregisterFailed says that the machine can still read the bundle after
// its removal was written, and exactly what takes its key off.
func unregisterFailed(name, fetchKey, repo string, err error) error {
	key := strings.Fields(fetchKey)
	key = key[:min(2, len(key))]
	return fmt.Errorf("the removal of %s is written, but %s can still read the bundle: taking its deploy key off %s failed: %w. "+
		"Take it off now, as an admin of %s: gh repo deploy-key list -R %s shows its ID, by the title %q and the key %s, and gh repo deploy-key delete ID -R %s deletes it. "+
		"bunkhouse init --repair, where init ran, also deletes it once the removal is merged",
		name, name, repo, err, repo, repo, github.MachineKeyPrefix+name, strings.Join(key, " "), repo)
}

// machineKeys is where a machine's own key is let read the bundle, and that
// access taken away: the deploy keys of the bundle's repository on GitHub.
type machineKeys interface {
	RegisterMachine(ctx context.Context, name, fetchKey, previous string) ([]string, error)
	UnregisterMachine(ctx context.Context, name, fetchKey string) error
	PublishRepository() string
}

// machineKeys returns where machines' keys are managed from this working
// copy: the host of init's settings, when it is GitHub; without settings,
// the bundle's repository of the policy repository on github.com that the
// clone's origin names, with the person's own GitHub token, so that any
// admin can accept or remove a machine. Where the policy is not on GitHub
// it returns nil, and a sentence that says so for the person.
func (w *workspace) machineKeys(ctx context.Context) (machineKeys, string, error) {
	const none = "There is no download key to manage: the policy is not on GitHub, and machines read the bundle where you publish it."
	if w.host != nil {
		if k, ok := w.host.(machineKeys); ok {
			return k, "", nil
		}
		return nil, none, nil
	}
	var origin string
	if w.repo != nil {
		origin, _ = w.repo.OriginURL(ctx)
	}
	owner, name, ok := github.RepoOfRemote(origin)
	if !ok {
		return nil, "No download key is managed from here: init's settings are not on this machine, and " + w.dir + " has no origin on github.com.", nil
	}
	token, source, err := github.FindToken(ctx, w.d.lookPath, w.d.run, w.d.getenv)
	if err != nil {
		return nil, "", err
	}
	k, err := github.NewMachineKeys(ctx, github.Config{API: w.d.githubAPI, Token: token, Owner: owner, Repo: name, Client: w.d.http})
	if err != nil {
		return nil, "", err
	}
	w.ui.Say("No settings of init's here: machines' deploy keys are on %s, where the build job of %s/%s publishes, managed with the GitHub token from %s.", k.PublishRepository(), owner, name, source)
	return k, "", nil
}

// readEntry reads the entry from the file, or from standard input: to its
// end, or on a terminal to the first blank line after the entry.
func readEntry(env *cli.Env, d deps, from string) (string, error) {
	if from != "" {
		data, err := os.ReadFile(from)
		return string(data), err
	}
	if !d.terminal(env) {
		data, err := io.ReadAll(io.LimitReader(env.Stdin, 64<<10))
		return string(data), err
	}
	fmt.Fprintln(env.Stdout, "Paste the entry the machine printed, then an empty line:")
	var b strings.Builder
	in := bufio.NewReader(env.Stdin)
	started := false
	for {
		line, err := in.ReadString('\n')
		b.WriteString(line)
		if strings.TrimSpace(line) == "" && started || err != nil {
			break
		}
		if strings.Contains(line, "host_key:") {
			started = true
		}
	}
	return b.String(), nil
}

// collect is a Finisher that only keeps the names of the files written:
// the command that asked for the signing commits them with its own.
type collect struct{ files []string }

func (c *collect) Finish(_ context.Context, _ *cli.Env, _ string, files []string, _ string) error {
	c.files = append(c.files, files...)
	return nil
}
