package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/policyhost/localgit"
	"bunkhouse.io/internal/signing"
)

// admin is one admin: a name, their GitHub account when known, and their
// signing keys as key lines.
type admin struct {
	name   string
	github string
	keys   []string
}

// plan is every answer init has, from the options and the questions.
type plan struct {
	team, domain string
	host         string

	// directory is the identity provider the sync job reads, "google" or
	// "microsoft", or "" for people added by hand; tenant is the Entra
	// tenant for microsoft.
	directory, tenant string

	// The GitHub token, where it came from, and its account.
	token, tokenSource, login string

	owner, repo, publishRepo, branch, dir string

	// admins are the first admins; the first is the person running init.
	admins []admin

	// signWith is the key that signs here, as sshkeygen takes it;
	// signKeyLine is its public half and signKeyPath the path it was
	// given by, or "" for a key only the agent holds.
	signWith, signKeyLine, signKeyPath string

	// loginKey is the key line init writes to the first admin's
	// people/keys/NAME.pub in place of their signing keys, or "" for the
	// signing keys.
	loginKey string

	// api is GitHub's API, or "" for api.github.com.
	api string

	requireSK bool
	quorum    []int

	mergers   []string
	approvals int

	ttlLogin, ttlPrivileged string

	// bundleKeyName and bundleKeyPublic are a bundle key made elsewhere,
	// with --host git or dir; empty when init makes one.
	bundleKeyName, bundleKeyPublic string
	bundleKeyExpires               time.Time

	version       string
	versionPinned bool

	// devSource is the Bunkhouse source, OWNER/REPO, that the build job
	// installs a development build from; "" for a release.
	devSource string

	// allowUnprotected accepts going on without a ruleset or an
	// environment that GitHub refuses; interactive lets the host ask
	// instead.
	allowUnprotected, interactive bool

	// cleanup removes what init made to sign with a key that is only in
	// the agent.
	cleanup func()
}

// gather fills a plan from the options, and from questions when ask is
// set.
func gather(ctx context.Context, env *cli.Env, d deps, o *options, ui *prompter, ask bool) (*plan, error) {
	p := &plan{host: o.host, owner: o.owner, repo: o.repo, publishRepo: o.publishRepo, branch: o.branch,
		dir: o.dir, requireSK: o.requireSK, ttlLogin: o.ttlLogin, ttlPrivileged: o.ttlPrivileged,
		team: o.team, domain: o.domain, api: o.githubAPI, tenant: strings.ToLower(o.tenant), cleanup: func() {}}
	if o.directory != "none" {
		p.directory = o.directory
	}
	p.version, p.versionPinned = defaultVersion(d.version)
	if o.bunkhouseVersion != "" {
		p.version, p.versionPinned = o.bunkhouseVersion, true
	}
	var err error

	// Team name and domain.
	if p.team == "" {
		p.team = defaultTeam()
	}
	if ask && !o.given("team") {
		if p.team, err = ui.ask("Team name", "Names the policy repository in its README and on GitHub.", p.team, checkTeam); err != nil {
			return nil, err
		}
	}
	if ask && !o.given("domain") {
		if p.domain, err = ui.ask("Your people's e-mail domain, such as example.com (empty for none)", "It names the team in the README, and is the domain a Google Workspace sync reads.", p.domain, checkDomain); err != nil {
			return nil, err
		}
	}
	if err := gatherDirectory(o, ui, ask, p); err != nil {
		return nil, err
	}
	if err := checkTeam(p.team); err != nil {
		return nil, fmt.Errorf("--team: %v", err)
	}
	if err := checkDomain(p.domain); err != nil {
		return nil, fmt.Errorf("--domain: %v", err)
	}

	// Where the policy lives.
	if ask && !o.given("host") {
		i, err := ui.choose("Where does the policy live?", "GitHub protects the main branch, runs the build job and publishes the bundle; local Git leaves all of that to you.",
			[]string{"GitHub, in a private repository (recommended)", "A local Git repository only"}, 1)
		if err != nil {
			return nil, err
		}
		p.host = []string{"github", "git"}[i]
	}
	if p.host == "github" {
		if err := gatherGitHub(ctx, d, o, ui, ask, p); err != nil {
			return nil, err
		}
	}
	// This development build's module may be private: the build job reads
	// its source with a deploy key init adds there.
	switch {
	case o.devSource != "" && (!development(d.version) || p.host != "github"):
		return nil, fmt.Errorf("--dev-source is for a development build of bunkhouse with --host github; this is bunkhouse %s", d.version)
	case o.devSource != "":
		if err := github.CheckSource(o.devSource); err != nil {
			return nil, fmt.Errorf("--dev-source: %v", err)
		}
		p.devSource = o.devSource
	case development(d.version) && p.host == "github":
		p.devSource = github.ModuleSource()
	}
	if p.dir == "" {
		switch p.host {
		case "github":
			p.dir = p.repo
		case "git":
			p.dir = "bunkhouse-policy"
		default:
			p.dir = "."
		}
		if ask && !o.given("dir") {
			if p.dir, err = ui.ask("Directory for the working copy", "init makes it, and keeps the policy's Git repository there.", p.dir, checkNewDir); err != nil {
				return nil, err
			}
		}
	}
	if p.host == "git" && ask && !o.given("branch") {
		if p.branch, err = ui.ask("Branch that holds the accepted policy", "Merges into it are what the build job builds.", p.branch, localgit.CheckBranch); err != nil {
			return nil, err
		}
	}
	if err := localgit.CheckBranch(p.branch); err != nil {
		return nil, fmt.Errorf("--branch: %v", err)
	}

	// The admins.
	if err := gatherAdmins(ctx, d, o, ui, ask, p); err != nil {
		return nil, err
	}

	// Security keys.
	if ask && !o.given("require-security-keys") {
		for {
			if p.requireSK, err = ui.yesNo("Require hardware security keys for every admin?", "A security key asks for a touch each time it signs; a key in a file signs for whatever can read it. Optional; you can require them later.", false); err != nil {
				return nil, err
			}
			if !p.requireSK {
				break
			}
			if bad := plainKeys(p.admins); len(bad) == 0 {
				break
			} else {
				ui.Say("  These keys are not security keys: %s. Choose security keys for them first, or answer no.", strings.Join(bad, "; "))
			}
		}
	}

	// The login key, when the admin key is a hardware key.
	if err := gatherLoginKey(ctx, d, o, ui, ask, p); err != nil {
		return nil, err
	}

	// Quorums.
	p.quorum = author.DefaultQuorum(len(p.admins))
	if o.quorum != "" {
		if p.quorum, err = author.ParseQuorum(o.quorum); err != nil {
			return nil, fmt.Errorf("--quorum: %v", err)
		}
	} else if ask && len(p.admins) > 1 {
		i, err := ui.choose("Quorums: how many admins sign each kind of change?", "C1's default: two admins to change the admins or the bundle key, one for everything else.",
			[]string{"2,1,1: two to change the admins, one to sign policy or a ticket", "2,2,2: two for everything"}, 1)
		if err != nil {
			return nil, err
		}
		if i == 1 {
			p.quorum = []int{2, 2, 2}
		}
	}

	// Who can merge, and how many approvals.
	if p.host == "github" {
		if err := gatherMergers(o, ui, ask, p); err != nil {
			return nil, err
		}
	}

	// TTLs.
	if ask && !o.given("ttl-login") {
		if p.ttlLogin, err = ui.ask("How long a machine trusts a bundle for ordinary logins", "With no fresh bundle for this long, new logins stop; open sessions go on.", p.ttlLogin, checkDuration); err != nil {
			return nil, err
		}
	}
	if ask && !o.given("ttl-privileged") {
		if p.ttlPrivileged, err = ui.ask("How long a machine trusts a bundle for admin accounts and sudo", "With no fresh bundle for this long, new sudo stops. At least 5m, at most the login one.", p.ttlPrivileged, checkDuration); err != nil {
			return nil, err
		}
	}

	// The bundle key.
	if o.bundleKey != "" {
		if p.host == "github" {
			return nil, errors.New("--bundle-key is for --host git or dir: with GitHub, init makes the bundle key and stores it as the build job's secret, and it is kept nowhere else")
		}
		var ok bool
		if p.bundleKeyName, p.bundleKeyPublic, ok = strings.Cut(o.bundleKey, "="); !ok {
			return nil, errors.New("--bundle-key is NAME=KEY: the name and the base64 of the Ed25519 public key")
		}
	}
	if o.bundleKeyExpires != "" {
		if p.bundleKeyExpires, err = time.Parse(time.RFC3339, o.bundleKeyExpires); err != nil || p.bundleKeyExpires.Location() != time.UTC {
			return nil, errors.New("--bundle-key-expires is a time such as 2027-03-17T09:30:00Z, in UTC")
		}
	}
	return p, validate(p)
}

// gatherGitHub finds the token and asks where the repositories go.
func gatherGitHub(ctx context.Context, d deps, o *options, ui *prompter, ask bool, p *plan) error {
	var err error
	p.token, p.tokenSource, err = github.FindToken(ctx, d.lookPath, d.run, d.getenv)
	if err != nil {
		return err
	}
	if p.login, err = github.Login(ctx, o.githubAPI, p.token, d.http); err != nil {
		return fmt.Errorf("the GitHub token from %s: %w", p.tokenSource, err)
	}
	ui.Say("Using the GitHub token from %s, which is %s's.", p.tokenSource, p.login)
	if p.owner == "" {
		p.owner = p.login
	}
	if ask && !o.given("owner") {
		if p.owner, err = ui.ask("GitHub account or organisation that owns the repositories", "GitHub Pro, Team or Enterprise protects the policy's branch; GitHub Free refuses that for a private repository, and init says what that leaves open.", p.owner, github.CheckHandle); err != nil {
			return err
		}
	}
	if ask && !o.given("repo") {
		if p.repo, err = ui.ask("Name of the policy repository", "It holds who may log in where. init makes it private.", p.repo, github.CheckRepoName); err != nil {
			return err
		}
	}
	if ask && !o.given("publish-repo") {
		check := func(s string) error {
			if err := github.CheckRepoName(s); err != nil {
				return err
			}
			if strings.EqualFold(s, p.repo) {
				return errors.New("it must be another repository than the policy's: every machine's deploy key reads it")
			}
			return nil
		}
		if p.publishRepo, err = ui.ask("Name of the repository that holds the published bundle", "It holds only bundle.json, so the deploy key each machine has reads nothing else. init makes it private.", p.publishRepo, check); err != nil {
			return err
		}
	}
	if ask && !o.given("branch") {
		if p.branch, err = ui.ask("Default branch of the policy repository", "It is the accepted policy: what the build job builds.", p.branch, localgit.CheckBranch); err != nil {
			return err
		}
	}
	return nil
}

// gatherAdmins reads the admins from the options, and asks for them when
// none is given.
func gatherAdmins(ctx context.Context, d deps, o *options, ui *prompter, ask bool, p *plan) error {
	index := map[string]int{}
	adminAt := func(name string) *admin {
		i, ok := index[name]
		if !ok {
			p.admins = append(p.admins, admin{name: name})
			i = len(p.admins) - 1
			index[name] = i
		}
		return &p.admins[i]
	}
	// mine are the paths of the first admin's keys, "" for a key line.
	var mine []string
	for _, a := range o.admins {
		name, key, ok := strings.Cut(a, "=")
		if !ok || name == "" || key == "" {
			return fmt.Errorf("--admin %s: give NAME=KEY", a)
		}
		line, path, err := readKeyArg(key)
		if err != nil {
			return fmt.Errorf("--admin %s: %v", a, err)
		}
		ad := adminAt(name)
		ad.keys = append(ad.keys, line)
		if index[name] == 0 {
			mine = append(mine, path)
		}
	}
	for _, a := range o.adminGitHub {
		name, handle, ok := strings.Cut(a, "=")
		if !ok || name == "" || handle == "" {
			return fmt.Errorf("--admin-github %s: give NAME=HANDLE", a)
		}
		if p.host != "github" {
			return errors.New("--admin-github needs --host github")
		}
		if err := github.CheckHandle(handle); err != nil {
			return fmt.Errorf("--admin-github %s: %v", a, err)
		}
		ad := adminAt(name)
		ad.github = handle
		if len(ad.keys) == 0 {
			keys, err := importKeys(ctx, d, o, ui, ask && !o.yes, handle)
			if err != nil {
				return err
			}
			if len(keys) == 0 {
				return fmt.Errorf("--admin-github %s: no key of %s was taken", a, handle)
			}
			ad.keys = keys
		}
	}
	if len(p.admins) > 0 {
		if p.host == "github" && p.admins[0].github == "" {
			p.admins[0].github = p.login
		}
		return chooseSigningKey(o, p, mine)
	}
	if !ask {
		return errors.New("no admin: give --admin NAME=KEY for yourself, and for each further admin")
	}

	// You.
	me := admin{github: p.login}
	var err error
	if me.name, err = ui.ask("Your admin name", "A label in admins.yaml; by convention your username on the machines.", defaultName(d), checkAdminName(nil)); err != nil {
		return err
	}
	line, path, err := askOwnKey(ctx, d, ui, "Your signing key", "It signs policy. A security key asks for a touch each time; a key in a file or the agent signs for whatever can use it.", nil)
	if err != nil {
		return err
	}
	me.keys = []string{line}
	if err := p.useKey(line, path); err != nil {
		return err
	}
	p.admins = []admin{me}

	// Further admins.
	for len(p.admins) < signing.MaxAdmins {
		taken := adminNames(p.admins)
		name, err := ui.ask("Another admin's name (empty when there are no more)", "Admins sign what a merge alone cannot change. The guide recommends two.", "", func(s string) error {
			if s == "" {
				return nil
			}
			return checkAdminName(taken)(s)
		})
		if err != nil {
			return err
		}
		if name == "" {
			break
		}
		a := admin{name: name}
		how := "A key line, or a .pub file"
		if p.host == "github" {
			how = "Their GitHub account, to read their keys from GitHub; or a key line, or a .pub file"
		}
		for {
			answer, err := ui.ask(how, "They sign with it. They can change it later in a signed change.", "", nonEmpty)
			if err != nil {
				return err
			}
			if line, _, err := readKeyArg(answer); err == nil {
				a.keys = []string{line}
				break
			}
			if p.host != "github" || github.CheckHandle(answer) != nil {
				ui.Say("  That is not a key line or a .pub file of one of the four key types.")
				continue
			}
			keys, err := importKeys(ctx, d, o, ui, true, answer)
			if err != nil {
				ui.Say("  %v", err)
				continue
			}
			if len(keys) == 0 {
				continue
			}
			a.github, a.keys = answer, keys
			break
		}
		if p.host == "github" && a.github == "" {
			if a.github, err = ui.ask("Their GitHub account (empty for none)", "They review changes to the signed files; without one, nobody reviews for them.", "", func(s string) error {
				if s == "" {
					return nil
				}
				return github.CheckHandle(s)
			}); err != nil {
				return err
			}
		}
		p.admins = append(p.admins, a)
	}

	// A team of one: a second key. C1: "init asks a single admin for a
	// second one and warns if there is only one."
	if len(p.admins) == 1 {
		ok, err := ui.yesNo("Add a second signing key of yours, kept somewhere else?", "With one admin and one key, losing the key ends the organisation: every machine is enrolled again.", true)
		if err != nil {
			return err
		}
		if ok {
			line, _, err := askOwnKey(ctx, d, ui, "Your second signing key", "Keep it apart from the first, such as a second security key in a drawer.", p.admins[0].keys)
			if err != nil {
				return err
			}
			p.admins[0].keys = append(p.admins[0].keys, line)
		}
	}
	return nil
}

// chooseSigningKey sets the key that signs here from --key, or from the
// only key of yours. mine are the paths of your keys, "" for a key line.
func chooseSigningKey(o *options, p *plan, mine []string) error {
	if o.key != "" {
		line, path, err := readKeyArg(o.key)
		if err != nil {
			return fmt.Errorf("--key: %v", err)
		}
		return p.useKey(line, path)
	}
	if len(p.admins[0].keys) != 1 {
		return errors.New("say which key signs here with --key")
	}
	line, path := p.admins[0].keys[0], ""
	if len(mine) == 1 {
		path = mine[0]
	}
	return p.useKey(line, path)
}

// useKey makes the key that signs here the one with line, given by path or
// held only by the agent when path is "".
func (p *plan) useKey(line, path string) error {
	var err error
	p.signKeyLine, p.signKeyPath = line, path
	p.signWith, p.cleanup, err = signPath(line, path)
	return err
}

// signPath returns a path sshkeygen signs with for a key: its own, or a
// .pub file made for a key that only the agent holds, with a function that
// removes it.
func signPath(line, path string) (string, func(), error) {
	if path != "" {
		return path, func() {}, nil
	}
	dir, err := os.MkdirTemp("", "bunkhouse-init-")
	if err != nil {
		return "", nil, err
	}
	pub := filepath.Join(dir, "signing-key.pub")
	if err := os.WriteFile(pub, []byte(line+"\n"), 0o600); err != nil {
		os.RemoveAll(dir)
		return "", nil, err
	}
	return pub, func() { os.RemoveAll(dir) }, nil
}

// askOwnKey asks the person to choose one of the keys this machine has, or
// to give another.
func askOwnKey(ctx context.Context, d deps, ui *prompter, question, reason string, skip []string) (line, path string, err error) {
	var found []localKey
	for _, k := range findKeys(ctx, d) {
		if !slices.ContainsFunc(skip, func(s string) bool { return strings.HasPrefix(s, k.key.String()) }) {
			found = append(found, k)
		}
	}
	options := make([]string, 0, len(found)+1)
	for _, k := range found {
		options = append(options, k.describe())
	}
	options = append(options, "another key: a .pub file or a key line")
	i, err := ui.choose(question, reason, options, 1)
	if err != nil {
		return "", "", err
	}
	if i < len(found) {
		return found[i].line(), found[i].path, nil
	}
	answer, err := ui.ask("The key: a .pub file, or a key line", "", "", func(s string) error {
		_, _, err := readKeyArg(s)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return readKeyArg(answer)
}

// importKeys reads an account's keys from GitHub, once, and keeps those
// the person confirms, or all of them when confirm is false.
func importKeys(ctx context.Context, d deps, o *options, ui *prompter, confirm bool, handle string) ([]string, error) {
	token, _, err := github.FindToken(ctx, d.lookPath, d.run, d.getenv)
	if err != nil {
		return nil, err
	}
	lines, err := github.UserKeys(ctx, o.githubAPI, token, d.http, handle)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, l := range lines {
		key, _, err := signer.ParseKeyLine(l)
		if err != nil {
			ui.Say("  Left out a key of %s that cannot sign for an admin: %s", handle, strings.SplitN(l, " ", 2)[0])
			continue
		}
		line := key.String() + " github:" + handle
		if confirm {
			ok, err := ui.Confirm(fmt.Sprintf("  Take %s %s from GitHub for %s?", key.Type(), key.Fingerprint(), handle), true)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
		}
		keys = append(keys, line)
		if len(keys) == 4 {
			break
		}
	}
	if len(keys) == 0 {
		ui.Say("  No key of %s was taken.", handle)
	}
	return keys, nil
}

// gatherMergers decides who can merge and how many approvals a merge needs.
func gatherMergers(o *options, ui *prompter, ask bool, p *plan) error {
	if len(o.mergers) > 0 {
		p.mergers = slices.Clone(o.mergers)
	} else {
		for _, a := range p.admins {
			if a.github != "" && !slices.Contains(p.mergers, a.github) {
				p.mergers = append(p.mergers, a.github)
			}
		}
		if ask {
			answer, err := ui.ask("Who can merge to the policy repository? GitHub accounts, separated by commas", "Whoever can merge decides who may log in where. Keep the list short; admins are a separate list.", strings.Join(p.mergers, ", "), checkHandles)
			if err != nil {
				return err
			}
			p.mergers = splitList(answer)
		}
	}
	if !slices.ContainsFunc(p.mergers, func(m string) bool { return strings.EqualFold(m, p.login) }) {
		p.mergers = append([]string{p.login}, p.mergers...)
	}
	p.approvals = 1
	if len(p.mergers) <= 1 {
		p.approvals = 0
	}
	if o.approvals >= 0 {
		p.approvals = o.approvals
	} else if ask {
		reason := "Each merge needs this many approvals from someone else."
		if p.approvals == 0 {
			reason = "Nobody else can merge, and GitHub does not let a person approve their own pull request, so 0."
		}
		answer, err := ui.ask("Approvals a merge needs", reason, fmt.Sprint(p.approvals), func(s string) error {
			var n int
			if _, err := fmt.Sscan(s, &n); err != nil || n < 0 || n > 10 || fmt.Sprint(n) != s {
				return errors.New("a number from 0 to 10")
			}
			if n >= len(p.mergers) {
				return fmt.Errorf("only %d other people can merge, so at most %d", len(p.mergers)-1, len(p.mergers)-1)
			}
			return nil
		})
		if err != nil {
			return err
		}
		fmt.Sscan(answer, &p.approvals)
	}
	return nil
}

// codeOwners are the admins' accounts that can merge: a code owner without
// write access counts for nothing on GitHub.
func (p *plan) codeOwners() []string {
	var out []string
	for _, a := range p.admins {
		if a.github != "" && slices.ContainsFunc(p.mergers, func(m string) bool { return strings.EqualFold(m, a.github) }) && !slices.Contains(out, a.github) {
			out = append(out, a.github)
		}
	}
	return out
}

// validate checks the plan before anything is created. author checks the
// admins.yaml it gives again, whole, before anything is signed.
func validate(p *plan) error {
	if err := checkDirectory(p); err != nil {
		return err
	}
	if len(p.admins) == 0 {
		return errors.New("no admin")
	}
	if len(p.admins) > signing.MaxAdmins {
		return fmt.Errorf("%d admins: at most %d", len(p.admins), signing.MaxAdmins)
	}
	seen := map[string]string{}
	for _, a := range p.admins {
		if err := names.AdminName(a.name); err != nil {
			return fmt.Errorf("the admin name %q: %v", a.name, err)
		}
		if len(a.keys) == 0 || len(a.keys) > 4 {
			return fmt.Errorf("%s has %d keys: an admin has 1 to 4", a.name, len(a.keys))
		}
		for _, l := range a.keys {
			key, _, err := signer.ParseKeyLine(l)
			if err != nil {
				return fmt.Errorf("a key of %s: %v", a.name, err)
			}
			if other, ok := seen[key.String()]; ok {
				return fmt.Errorf("one key is listed for %s and %s: a key may appear only once", other, a.name)
			}
			seen[key.String()] = a.name
			if p.requireSK && !key.SecurityKey() {
				return fmt.Errorf("security keys are required, and %s's key %s is not one", a.name, key.Fingerprint())
			}
		}
	}
	for _, q := range p.quorum {
		if q < 1 || q > len(p.admins) {
			return fmt.Errorf("the quorums %v: each is at least 1 and at most the number of admins, %d", p.quorum, len(p.admins))
		}
	}
	for _, t := range []string{p.ttlLogin, p.ttlPrivileged} {
		if err := checkDuration(t); err != nil {
			return err
		}
	}
	if p.host == "github" {
		for _, h := range p.mergers {
			if err := github.CheckHandle(h); err != nil {
				return err
			}
		}
		if p.approvals < 0 || p.approvals > 10 {
			return fmt.Errorf("%d approvals: 0 to 10", p.approvals)
		}
		if p.approvals >= len(p.mergers) {
			return fmt.Errorf("%d approvals, and only %d other people can merge: no merge could ever be approved", p.approvals, len(p.mergers)-1)
		}
	}
	return nil
}

// directories are the answers to "Where do your people come from?", in
// the order asked.
var directories = []struct{ name, label string }{
	{"", "Nowhere: people are added by hand, with bunkhouse person add"},
	{"google", "Google Workspace: a sync job mirrors its people and chosen groups"},
	{"microsoft", "Microsoft Entra ID: a sync job mirrors its people and chosen groups"},
}

// gatherDirectory asks where people come from, and what the sync job
// needs to find them: the Google domain or the Entra tenant.
func gatherDirectory(o *options, ui *prompter, ask bool, p *plan) error {
	if ask && !o.given("directory") {
		labels := make([]string, len(directories))
		for i, d := range directories {
			labels[i] = d.label
		}
		i, err := ui.choose("Where do your people come from?", "With an identity provider, the sync job adds, updates and removes people and the groups you choose, and nobody adds people by hand (C1, \"One mode for each organisation\").", labels, 1)
		if err != nil {
			return err
		}
		p.directory = directories[i].name
	}
	var err error
	switch p.directory {
	case "google":
		if ask && p.domain == "" {
			if p.domain, err = ui.ask("The Google Workspace domain, such as example.com", "The sync job lists the users and groups of this domain.", "", checkDomain); err != nil {
				return err
			}
		}
	case "microsoft":
		if ask && !o.given("tenant") {
			if p.tenant, err = ui.ask("The Entra tenant ID, a GUID", "Entra admin center, Overview: Tenant ID. The sync job reads this tenant.", p.tenant, checkTenant); err != nil {
				return err
			}
			p.tenant = strings.ToLower(p.tenant)
		}
	}
	return nil
}

func checkDirectory(p *plan) error {
	switch p.directory {
	case "":
		if p.tenant != "" {
			return errors.New("--tenant is for --directory microsoft")
		}
	case "google":
		if p.domain == "" {
			return errors.New("--directory google needs --domain, the Google Workspace domain")
		}
		if p.tenant != "" {
			return errors.New("--tenant is for --directory microsoft")
		}
	case "microsoft":
		if err := checkTenant(p.tenant); err != nil {
			return fmt.Errorf("--tenant: %v", err)
		}
	default:
		return fmt.Errorf("--directory %q: none, google or microsoft", p.directory)
	}
	return nil
}

func checkTenant(s string) error {
	if !load.ValidTenant(strings.ToLower(s)) {
		return fmt.Errorf("%q is not a tenant ID, a GUID such as 0f3e5c1a-1234-4abc-9def-0123456789ab", s)
	}
	return nil
}

// plainKeys names the admins' keys that are not security keys.
func plainKeys(admins []admin) []string {
	var out []string
	for _, a := range admins {
		for _, l := range a.keys {
			if key, _, err := signer.ParseKeyLine(l); err == nil && !key.SecurityKey() {
				out = append(out, a.name+"'s "+key.Fingerprint())
			}
		}
	}
	return out
}

func adminNames(admins []admin) []string {
	var out []string
	for _, a := range admins {
		out = append(out, a.name)
	}
	return out
}

func checkAdminName(taken []string) func(string) error {
	return func(s string) error {
		if err := names.AdminName(s); err != nil {
			return err
		}
		if slices.Contains(taken, s) {
			return fmt.Errorf("%s is an admin already", s)
		}
		return nil
	}
}

func nonEmpty(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("an answer is needed")
	}
	return nil
}

var (
	durationForm = regexp.MustCompile(`^[1-9][0-9]{0,5}[mhd]$`)
	domainForm   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	teamForm     = regexp.MustCompile(`^[\pL\pN][\pL\pN .&'_-]{0,63}$`)
)

func checkDuration(s string) error {
	if !durationForm.MatchString(s) {
		return fmt.Errorf("%q is not a duration such as 30m, 24h or 7d", s)
	}
	return nil
}

func checkDomain(s string) error {
	if s != "" && !domainForm.MatchString(s) {
		return fmt.Errorf("%q is not a domain such as example.com", s)
	}
	return nil
}

func checkTeam(s string) error {
	if !teamForm.MatchString(s) {
		return fmt.Errorf("%q: a team name is letters, digits, spaces and . & ' _ -, at most 64", s)
	}
	return nil
}

func checkNewDir(s string) error {
	if s == "" {
		return errors.New("an answer is needed")
	}
	for _, name := range []string{"admins.yaml", "admins.chain.json"} {
		if _, err := os.Lstat(filepath.Join(s, name)); err == nil {
			return fmt.Errorf("%s has %s already", s, name)
		}
	}
	return nil
}

func checkHandles(s string) error {
	for _, h := range splitList(s) {
		if err := github.CheckHandle(h); err != nil {
			return err
		}
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for f := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// defaultTeam is the name of the current directory.
func defaultTeam() string {
	wd, err := os.Getwd()
	if err != nil {
		return "Our team"
	}
	if base := filepath.Base(wd); checkTeam(base) == nil {
		return base
	}
	return "Our team"
}

// defaultName is the login name, when it is an admin name.
func defaultName(d deps) string {
	for _, v := range []string{"USER", "LOGNAME"} {
		if u := d.getenv(v); names.AdminName(u) == nil {
			return u
		}
	}
	return ""
}
