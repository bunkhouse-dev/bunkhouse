package setup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/usernames"
	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/policyhost/localgit"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/termfmt"
)

// newPrompter makes the prompter for env.
func newPrompter(env *cli.Env, _ deps) *prompter {
	return &prompter{
		in:       bufio.NewReader(env.Stdin),
		out:      env.Stdout,
		errOut:   env.Stderr,
		outStyle: termfmt.For(env.Stdout),
		errStyle: termfmt.For(env.Stderr),
	}
}

// start is bunkhouse init without --check, --repair or --cosign.
func start(ctx context.Context, env *cli.Env, d deps, o *options) error {
	ui := newPrompter(env, d)
	ask := d.terminal(env) && !o.yes
	// C2, Genesis: init "refuses to run when an anchor is configured
	// anywhere". author refuses too; this says so before anything is
	// asked or created.
	store, err := anchorStore(d)
	if err != nil {
		return err
	}
	if where, err := store.AnyConfigured("", d.getenv(anchors.EnvAnchor)); err != nil {
		return err
	} else if where != "" {
		return fmt.Errorf("an anchor is configured in %s, so this is not a new organisation: bunkhouse init --check looks at the one set up here. To start another, use a separate configuration (another XDG_CONFIG_HOME, or %%APPDATA%% on Windows)", where)
	}
	// Every mode except --host dir makes a Git commit; check before asking
	// questions or creating repositories at the host.
	if o.host != "dir" {
		if err := localgit.CheckIdentity(ctx, o.dir, "", d.gitEnv); err != nil {
			return err
		}
	}
	p, err := gather(ctx, env, d, o, ui, ask)
	if err != nil {
		return err
	}
	defer p.cleanup()
	if p.dir, err = filepath.Abs(p.dir); err != nil {
		return err
	}
	if err := checkNewDir(p.dir); err != nil {
		return err
	}

	p.allowUnprotected, p.interactive = o.allowUnprotected, ask
	host, err := newHost(d, o.githubAPI, p)
	if err != nil {
		return err
	}
	// Preflight creates nothing.
	if err := host.Preflight(ctx, ui); err != nil {
		return err
	}
	// init writes over none of the person's files: a file it would write
	// may be there only as init wrote it, from a run that stopped.
	for path, data := range treeFiles(p, host) {
		have, err := os.ReadFile(filepath.Join(p.dir, filepath.FromSlash(path)))
		if err == nil && !bytes.Equal(have, data) {
			return fmt.Errorf("%s has a %s of its own: init writes one, and does not write over yours. Give another --dir", p.dir, path)
		}
	}

	now := d.now().UTC().Truncate(time.Second)
	if p.bundleKeyExpires.IsZero() {
		p.bundleKeyExpires = now.Add(signing.MaxBundleKeyLife * time.Second)
	}
	summary(ui, p, host)
	if !o.yes {
		ok, err := ui.Confirm("\nCreate all this?", false)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("nothing was created")
		}
	}

	// 1. The local repository.
	var repo *localgit.Repo
	if p.host != "dir" {
		if repo, err = localgit.Init(ctx, p.dir, p.branch, "", d.gitEnv); err != nil {
			return err
		}
	}

	// 2. The host, with the bundle key. The key is made here, in memory,
	// and leaves it only sealed for the build job's secret, or shown once.
	// Where GitHub refuses a ruleset or an environment, the host says what
	// going on without it leaves open and asks, once.
	var key ed25519.PrivateKey
	if p.bundleKeyPublic == "" {
		if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return err
		}
		p.bundleKeyName = "build-" + now.Format("2006-01")
		p.bundleKeyPublic = bundlekey.Public(key)
	}
	pub, err := host.Prepare(ctx, ui, key)
	if err != nil {
		return err
	}

	// 3. The tree, and the organisation. The files depend on the setup
	// Prepare made: the build workflow names the environment, if any.
	extra := treeFiles(p, host)
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return err
	}
	var extraPaths []string
	for _, path := range slices.Sorted(func(yield func(string) bool) {
		for k := range extra {
			if !yield(k) {
				return
			}
		}
	}) {
		if err := writeIn(p.dir, path, extra[path]); err != nil {
			return err
		}
		extraPaths = append(extraPaths, path)
	}
	admins := map[string][]string{}
	for _, a := range p.admins {
		admins[a.name] = a.keys
	}
	var finisher author.Finisher
	if repo != nil {
		finisher = &commitFinisher{repo: repo, extra: extraPaths}
	}
	anchor, err := startOrganisation(ctx, env, d, author.Genesis{
		Dir: p.dir, Admins: admins, SignWith: p.signWith, Quorum: p.quorum,
		TTLLogin: p.ttlLogin, TTLPrivileged: p.ttlPrivileged, RequireSecurityKeys: p.requireSK,
		BundleKeyName: p.bundleKeyName, BundleKeyPublic: p.bundleKeyPublic, BundleKeyExpires: p.bundleKeyExpires,
		// The summary was the one question.
		Yes:      true,
		Finisher: finisher,
	})
	if err != nil {
		return err
	}

	// The settings are kept from here on, marked unfinished, so that
	// whatever stops this run, running init again, or --repair, finds the
	// organisation and finishes it: the anchor may be configured already.
	org, err := orgOf(p.dir)
	if err != nil {
		return err
	}
	s := p.settings(org)
	if pub != nil {
		s.PublishLocation, s.FetchURL = pub.Location, pub.FetchURL
		if gh, ok := host.(*github.Host); ok {
			s.GitHub.Owner = gh.Owner()
			s.GitHub.NoRuleset, s.GitHub.NoEnvironment = gh.NoRuleset(), gh.NoEnvironment()
			s.GitHub.PublishBranch = gh.PublishBranch()
		}
	}
	s.Unfinished = true
	if err := saveSettings(d, s); err != nil {
		return err
	}

	// 4. The first admin as a person, in a commit of its own. With an
	// identity provider every person has an idp_id, and the sync job adds
	// them (C1, "One mode for each organisation").
	person := ""
	if p.directory == "" {
		if addFirstPerson(ctx, ui, p, repo, o.name, now) {
			person = p.admins[0].name
		}
	} else {
		ui.Say("The sync job adds you as a person, with everyone else at the identity provider, on its first run. Then add your login key as people/keys/USERNAME.pub in a pull request.")
	}

	// 5. A first kind of machine, so that the first machine needs no YAML.
	offerStarter(ctx, env, d, o, ui, p, repo, anchor, person, now)

	// 6. Push, finish.
	if remote := host.Remote(); remote != nil {
		if err := repo.Push(ctx, remote, p.branch); err != nil {
			return fmt.Errorf("pushing the first commit: %w (run bunkhouse init --repair to try again)", err)
		}
		ui.Say("Pushed the first commit to %s.", host)
	}
	err = host.Finish(ctx, ui, anchorText(anchor))
	if gh, ok := host.(*github.Host); ok && s.GitHub != nil {
		// Finish may have gone on without a ruleset GitHub refused.
		s.GitHub.NoRuleset, s.GitHub.NoEnvironment = gh.NoRuleset(), gh.NoEnvironment()
	}
	// With the anchor, Finish reached every step; without it, the ruleset,
	// the anchor and the first build wait for the co-signers.
	s.Unfinished = err != nil || anchor == nil
	if serr := saveSettings(d, s); err == nil {
		err = serr
	}
	if err != nil {
		return fmt.Errorf("%w (run bunkhouse init --repair, or init again, to finish)", err)
	}

	// What to know.
	ui.Say("\nThe bundle key %s expires on %s. Put that in a calendar: replacing it takes the admins' signatures (%d of them), and the build job warns from 14 days before.",
		p.bundleKeyName, p.bundleKeyExpires.Format("2006-01-02"), p.quorum[0])
	if s.GitHub != nil {
		ui.Say("Machines read the bundle from %s/%s, each with a read-only deploy key of its own: bunkhouse machine add prints the line that enrolls one, and bunkhouse machine accept lets its key in.", s.GitHub.Owner, s.GitHub.PublishRepo)
	}
	ui.Say("bunkhouse init --check reads all of this back and says what has drifted.")
	return nil
}

// newHost makes the host the plan names.
func newHost(d deps, api string, p *plan) (policyhost.Host, error) {
	switch p.host {
	case "github":
		c := github.Config{
			API: api, Token: p.token, Owner: p.owner, Repo: p.repo, PublishRepo: p.publishRepo,
			Settings: policyhost.Settings{Branch: p.branch, Approvals: p.approvals, Mergers: p.mergers,
				CodeOwners: p.codeOwners(), BunkhouseVersion: p.version, Directory: p.directory},
			DevSource:        p.devSource,
			AllowUnprotected: p.allowUnprotected, Interactive: p.interactive,
			Client: d.http, Wait: d.wait, Browser: d.browser,
		}
		if d.gitURL != nil {
			c.GitURL = d.gitURL(p.owner, p.repo)
		}
		return github.New(c)
	case "git":
		return &localgit.Host{Dir: p.dir, Branch: p.branch}, nil
	}
	return &dirHost{dir: p.dir}, nil
}

// settings are what is kept of p.
func (p *plan) settings(org string) *settings {
	s := &settings{OrgID: org, Host: p.host, Team: p.team, Domain: p.domain, Directory: p.directory, Dir: p.dir, Branch: p.branch}
	s.SignKey, s.SignKeyLine = p.signKeyPath, p.signKeyLine
	if p.host == "github" {
		s.GitHub = &githubSettings{API: p.api, Owner: p.owner, Repo: p.repo, PublishRepo: p.publishRepo,
			Approvals: p.approvals, Mergers: p.mergers, CodeOwners: p.codeOwners(),
			BunkhouseVersion: p.version, DevSource: p.devSource}
	}
	return s
}

// summary shows everything init is about to do.
func summary(ui *prompter, p *plan, host policyhost.Host) {
	ui.Say("\nbunkhouse init will set up %s:", p.team)
	if p.domain != "" {
		ui.Say("  domain: %s", p.domain)
	}
	switch p.directory {
	case "google":
		ui.Say("  people: mirrored from Google Workspace, %s, by a sync job; sync.yaml and usernames.go say what and how", p.domain)
	case "microsoft":
		ui.Say("  people: mirrored from Microsoft Entra ID, tenant %s, by a sync job; sync.yaml and usernames.go say what and how", p.tenant)
	default:
		ui.Say("  people: added by hand, with bunkhouse person add")
	}
	for _, line := range host.Plan() {
		ui.Say("  - %s", line)
	}
	ui.Say("  - the working copy %s", p.dir)
	ui.Say("\nThe organisation:")
	for i, a := range p.admins {
		who := ""
		if i == 0 {
			who = " (you)"
		}
		if a.github != "" {
			who += ", GitHub " + a.github
		}
		ui.Say("  admin %s%s, %d signing key(s)", a.name, who, len(a.keys))
	}
	if p.loginKey != "" {
		if key, _, err := signer.ParseKeyLine(p.loginKey); err == nil {
			ui.Say("  you log in to machines with %s %s, in people/keys/%s.pub; your signing keys stay for admin work", key.Type(), key.Fingerprint(), p.admins[0].name)
		}
	}
	ui.Say("  quorums: %d to change the admins, %d to sign policy, %d to approve a ticket", p.quorum[0], p.quorum[1], p.quorum[2])
	sk := "optional"
	if p.requireSK {
		sk = "required"
	}
	ui.Say("  security keys: %s", sk)
	ui.Say("  machines trust a bundle for %s for logins and %s for admin accounts and sudo", p.ttlLogin, p.ttlPrivileged)
	ui.Say("  the first bundle key expires on %s", p.bundleKeyExpires.Format("2006-01-02"))
	if p.host == "github" {
		if p.versionPinned {
			ui.Say("  the jobs install bunkhouse %s", p.version)
		} else {
			ui.Say("  the jobs install bunkhouse from %s: this is a development build. Give --bunkhouse-version a release to pin one", p.version)
		}
		if p.devSource != "" {
			ui.Say("  the jobs install this development build from %s, with a read-only deploy key there", p.devSource)
		}
	}
	if len(p.admins) == 1 && len(p.admins[0].keys) == 1 {
		ui.Say("\nWarning: one admin with one key. If it is lost, nobody can sign a new admins record and every machine is enrolled again. Add a second key with another --admin %s=KEY.", p.admins[0].name)
	}
}

// treeFiles are the files init writes beside what author writes: a README,
// a .gitignore, the .gitattributes that C1 asks for and the host's files.
func treeFiles(p *plan, host policyhost.Host) map[string][]byte {
	files := map[string][]byte{}
	for k, v := range host.Files() {
		files[k] = v
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s: Bunkhouse policy\n\n", p.team)
	b.WriteString("This repository decides who may log in to which machine, as whom, and who is\nroot there. Bunkhouse builds a signed bundle from it, and every machine follows\nthe bundle.\n\n")
	if p.domain != "" {
		fmt.Fprintf(&b, "People: %s.\n\n", p.domain)
	}
	b.WriteString("- Change it with a pull request. Whoever can merge here decides who may log\n  in where, so merges are reviewed.\n")
	b.WriteString("- `admins.yaml`, `admins.chain.json` and `privileged.sig.json` are signed by\n  the admins. A change to what they sign needs `bunkhouse sign` in the same\n  pull request.\n")
	b.WriteString("- Nothing private goes here in clear: secrets are encrypted to the machines\n  that read them.\n")
	files["README.md"] = []byte(b.String())
	if p.directory != "" {
		files["sync.yaml"] = starterSync(p)
		files["usernames.go"] = usernames.Starter
	}
	// Keys and editors' leftovers never belong in the policy.
	files[".gitignore"] = []byte("# Written by bunkhouse init.\n*.key\n*.pem\nid_*\n!id_*.pub\n.env\n*~\n.*.swp\n.DS_Store\n")
	// C1, "Conventions": Git converts no line ending, on any system, so
	// that what was signed is what every checkout holds.
	files[".gitattributes"] = []byte(gitAttributes)
	return files
}

// gitAttributes is the .gitattributes init writes at the policy's root.
const gitAttributes = "# Written by bunkhouse init. Git keeps every file's bytes as they are, on\n# every system: no line-ending conversion (C1, Conventions).\n* -text\n"

// starterSync is the sync.yaml init writes: the provider, and only the
// groups whose names start bh-, so that no group is mirrored until someone
// names it so or widens the pattern in a pull request. The prefix is not
// bunkhouse-, which C1/C2 reserve for Bunkhouse's own groups.
func starterSync(p *plan) []byte {
	var b strings.Builder
	b.WriteString("# Written by bunkhouse init. The sync job mirrors people and the groups\n# include matches from the identity provider (C1, \"sync.yaml\").\nschema: 1\n")
	switch p.directory {
	case "google":
		fmt.Fprintf(&b, "provider: google\ndomain: %s\n", p.domain)
	case "microsoft":
		fmt.Fprintf(&b, "provider: microsoft\ntenant: %q\n", p.tenant)
	}
	b.WriteString("groups:\n  include:\n    - \"bh-*\"\n# Stop and ask for confirmation when a run would remove more people than this.\nmax_removals_per_run: 5\n")
	return []byte(b.String())
}

// commitFinisher commits what init wrote, with the files it wrote before.
type commitFinisher struct {
	repo  *localgit.Repo
	extra []string
}

func (f *commitFinisher) Finish(ctx context.Context, env *cli.Env, _ string, files []string, summary string) error {
	all := slices.Concat(f.extra, files)
	// [skip ci]: the first build runs in its first-publish mode, started
	// on purpose once the anchor is in place, not by this push.
	msg := strings.ToUpper(summary[:1]) + summary[1:] + "\n\nWritten by bunkhouse init.\n\n[skip ci]"
	if err := f.repo.Commit(ctx, all, msg); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "\nCommitted %s in %s.\n", strings.Join(all, ", "), f.repo.Dir)
	return nil
}

// addFirstPerson adds the first admin as a person, with their signing keys
// as their login keys, or the login key the plan has in their place, so
// that they can log in to the first machine.
//
// C1, "Starting an organisation": "No person exists in people/people.yaml
// at this point", and the first person is added after init, by bunkhouse
// person add. So the genesis commit has no person, and the person is a
// second commit (with [skip ci], as the first), made the way person add
// makes it. When that is not possible, init says how to do it, and is
// done: the organisation is started either way. It reports whether it
// added the person.
func addFirstPerson(ctx context.Context, ui *prompter, p *plan, repo *localgit.Repo, name string, now time.Time) bool {
	a := p.admins[0]
	if name == "" {
		name = a.name
	}
	later := func(why error) {
		ui.Say("\nAdd yourself as a person, to log in to machines: bunkhouse person add %s %q --key <your .pub>. (%v)", a.name, name, why)
	}
	src, err := dirsource.Open(p.dir)
	if err != nil {
		later(err)
		return false
	}
	defer src.Close()
	keys, with := a.keys, "your signing keys as your login keys"
	if p.loginKey != "" {
		keys, with = []string{p.loginKey}, "your login key"
	}
	c, err := edit.AddPerson(src, now, edit.NewPerson{Username: a.name, Name: name, Keys: keys})
	if err == nil {
		err = edit.Check(src, c, now)
	}
	if err != nil {
		later(err)
		return false
	}
	for _, path := range c.Paths() {
		if err := writeIn(p.dir, path, c.Files[path]); err != nil {
			later(err)
			return false
		}
	}
	if repo != nil {
		if err := repo.Commit(ctx, c.Paths(), capitalise(c.Summary)+"\n\nWritten by bunkhouse init.\n\n[skip ci]"); err != nil {
			later(err)
			return false
		}
	}
	ui.Say("Added you as the person %s, with %s: people/people.yaml, people/keys/%s.pub and retired-ids. bunkhouse person add adds the others.", a.name, with, a.name)
	return true
}

// cosign adds a further admin's signature to the first record and
// snapshot, commits it when the directory is a Git repository, and pushes
// it to its origin when it has one.
func cosign(ctx context.Context, env *cli.Env, d deps, o *options) error {
	dir := o.dir
	if dir == "" {
		dir = "."
	}
	var finisher author.Finisher
	repo, err := localgit.Open(ctx, dir, "", d.gitEnv)
	if err == nil {
		finisher = &commitFinisher{repo: repo}
	}
	anchor, err := cosignWith(ctx, env, d, dir, o.key, o.yes, finisher)
	if err != nil {
		return err
	}
	if repo != nil {
		if pushed, err := repo.PushCurrent(ctx); err != nil {
			fmt.Fprintf(env.Stdout, "Push the commit to the policy repository yourself: %v\n", err)
		} else if pushed {
			fmt.Fprintf(env.Stdout, "Pushed the commit.\n")
		}
	}
	if anchor != nil {
		fmt.Fprintf(env.Stdout, "The admin who ran init now runs bunkhouse init --repair: it protects the branch, gives the build job the anchor and starts the first build.\n")
	}
	return nil
}

// cosignWith calls author.Cosign, with the tests' signer when there is
// one.
func cosignWith(ctx context.Context, env *cli.Env, d deps, dir, key string, yes bool, finisher author.Finisher) (*signing.Anchor, error) {
	if d.signer != nil {
		s, err := d.signer(key)
		if err != nil {
			return nil, err
		}
		return author.Cosign(ctx, env, dir, key, s, yes, finisher)
	}
	return author.Cosign(ctx, env, dir, key, nil, yes, finisher)
}

// dirHost is a plain directory: nothing to set up, nothing committed.
type dirHost struct{ dir string }

func (h *dirHost) String() string { return "the directory " + h.dir }
func (h *dirHost) Plan() []string {
	return []string{"the files in " + h.dir + ", committed nowhere: you keep them in version control yourself"}
}
func (h *dirHost) Preflight(context.Context, policyhost.UI) error { return nil }
func (h *dirHost) Prepare(ctx context.Context, ui policyhost.UI, key ed25519.PrivateKey) (*policyhost.Publishing, error) {
	return (&localgit.Host{Dir: h.dir}).Prepare(ctx, ui, key)
}
func (h *dirHost) SetBundleKey(context.Context, ed25519.PrivateKey) error {
	return policyhost.ErrNoBuildJob
}
func (h *dirHost) Files() map[string][]byte                            { return nil }
func (h *dirHost) Remote() *policyhost.Remote                          { return nil }
func (h *dirHost) Finish(context.Context, policyhost.UI, string) error { return nil }
func (h *dirHost) Inspect(context.Context, policyhost.Want, time.Time) ([]policyhost.Drift, error) {
	return nil, nil
}
func (h *dirHost) Repair(context.Context, policyhost.UI, []policyhost.Drift, policyhost.Want) error {
	return nil
}
func (h *dirHost) Reviewed() bool                                                  { return false }
func (h *dirHost) Propose(context.Context, string, string, string) (string, error) { return "", nil }
func (h *dirHost) Proposals(context.Context) ([]policyhost.Proposal, error)        { return nil, nil }
func (h *dirHost) PullRequest(context.Context, int) (*policyhost.PullRequest, error) {
	return nil, policyhost.ErrNoPullRequests
}
func (h *dirHost) Decline(context.Context, int, string) error { return policyhost.ErrNoPullRequests }
func (h *dirHost) Bundle(context.Context) (location.Location, error) {
	return nil, policyhost.ErrNoBuildJob
}
func (h *dirHost) RegisterMachine(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (h *dirHost) UnregisterMachine(context.Context, string, string) error { return nil }
