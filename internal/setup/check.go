package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/policyhost/localgit"
	"bunkhouse.io/internal/signing/sshsig"
)

// checkCommand is init --check and --repair: read back what init set up,
// say how it drifted, and with --repair fix what can be fixed.
//
// Exit codes: 0 when nothing drifted (warnings aside) or everything that
// drifted was repaired, 1 otherwise.
func checkCommand(ctx context.Context, env *cli.Env, d deps, o *options) int {
	fail := func(err error) int {
		fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
		return cli.ExitFailure
	}
	ui := newPrompter(env, d)
	s, err := findSettings(d, o.org)
	if err != nil {
		return fail(err)
	}
	// --repair may meet a protection GitHub refuses: it asks on a
	// terminal, as init does, or takes --allow-unprotected.
	host, err := hostFor(ctx, d, s, ui, hostAsk{allowUnprotected: o.allowUnprotected, interactive: o.repair && d.terminal(env) && !o.yes})
	if err != nil {
		return fail(err)
	}
	anchor, err := configuredAnchor(d, s.OrgID)
	if err != nil {
		return fail(err)
	}
	if anchor == "" && o.repair {
		// The first record may have reached its quorum since: the
		// co-signers pushed their signatures. Bring the working copy up
		// to date and count again; this signs nothing new.
		if anchor, err = completeGenesis(ctx, env, d, s, host); err != nil {
			return fail(err)
		}
	}

	machines, read, err := acceptedMachines(ctx, d, s, host)
	if err != nil {
		return fail(err)
	}
	want := policyhost.Want{Anchor: anchor, Machines: machines, MachinesRead: read}
	if read {
		if want.Leaving, err = leavingMachines(ctx, d, s, host, machines); err != nil {
			return fail(err)
		}
	}
	adopted, err := adoptDevSource(ctx, d, s, host)
	if err != nil {
		return fail(err)
	}

	ui.Say("Checking %s.", host)
	if adopted {
		ui.Say("This is a development build of bunkhouse, and its source %s is private, or not one your token can see: the jobs install it from there, with a read-only deploy key, which the setup does not name yet.", s.GitHub.DevSource)
	}
	mode := setupMode(host, s)
	if mode != "" {
		ui.Say("%s", mode)
	}
	drifts, err := host.Inspect(ctx, want, d.now())
	if err != nil {
		return fail(err)
	}
	if anchor == "" {
		ui.Say("No anchor is configured here yet: the first record may still wait for co-signers.")
	}
	report(ui, drifts)
	if !o.repair || !problems(drifts, true) {
		if problems(drifts, false) {
			return cli.ExitFailure
		}
		return finished(d, s, o, fail)
	}

	if !o.yes {
		ok, err := ui.Confirm("\nRepair what can be repaired?", false)
		if err != nil {
			return fail(err)
		}
		if !ok {
			return cli.ExitFailure
		}
	}
	for _, dr := range drifts {
		if dr.ID == github.DriftBranchMissing && dr.Repairable {
			// The first push failed: push the working copy.
			repo, err := localgit.Open(ctx, s.Dir, "", d.gitEnv)
			if err != nil {
				return fail(err)
			}
			if err := repo.Push(ctx, host.Remote(), s.Branch); err != nil {
				return fail(fmt.Errorf("pushing the first commit: %w", err))
			}
			ui.Say("Pushed the first commit.")
		}
	}
	// The first build waits for the files: a run started now would install
	// bunkhouse with the workflow on the default branch.
	var firstPublish []policyhost.Drift
	drifts = slices.DeleteFunc(drifts, func(dr policyhost.Drift) bool {
		if dr.ID == github.DriftFirstPublish {
			firstPublish = append(firstPublish, dr)
			return true
		}
		return false
	})
	if err := host.Repair(ctx, ui, drifts, want); err != nil {
		return fail(err)
	}
	if adopted {
		if err := saveSettings(d, s); err != nil {
			return fail(err)
		}
	}
	after, err := host.Inspect(ctx, want, d.now())
	if err != nil {
		return fail(err)
	}
	// Repair may have changed what this bunkhouse writes, the build
	// workflow once there is an environment, so the files are judged
	// after it.
	if paths := filePaths(after); len(paths) > 0 {
		committed, err := repairFiles(ctx, env, d, ui, s, host, paths)
		if err != nil {
			return fail(err)
		}
		if committed {
			if after, err = host.Inspect(ctx, want, d.now()); err != nil {
				return fail(err)
			}
		}
	}
	if len(firstPublish) > 0 {
		if workflowsDrift(after) {
			ui.Say("The first build waits for the workflows: once %s holds this bunkhouse's, as the pull request brings them, run bunkhouse init --repair again to start it.", s.Branch)
		} else if err := host.Repair(ctx, ui, firstPublish, want); err != nil {
			return fail(err)
		}
	}

	ui.Say("\nAfter repair:")
	if now := setupMode(host, s); now != mode {
		ui.Say("%s", now)
	}
	report(ui, after)
	if problems(after, false) {
		return cli.ExitFailure
	}
	return finished(d, s, o, fail)
}

// finished is the end of a --check or --repair that left no problem: a
// --repair that did so finished what an init that stopped part way did not
// reach, and the settings say so.
func finished(d deps, s *settings, o *options, fail func(error) int) int {
	if !o.repair || !s.Unfinished {
		return cli.ExitOK
	}
	s.Unfinished = false
	if err := saveSettings(d, s); err != nil {
		return fail(err)
	}
	return cli.ExitOK
}

// unfinished returns the settings of the organisation whose anchor is
// configured here when the init that set it up stopped before it finished,
// or nil.
func unfinished(d deps) *settings {
	store, err := anchorStore(d)
	if err != nil {
		return nil
	}
	if where, err := store.AnyConfigured("", d.getenv(anchors.EnvAnchor)); err != nil || where == "" {
		return nil
	}
	s, err := findSettings(d, "")
	if err != nil || !s.Unfinished {
		return nil
	}
	return s
}

// setupMode says which protections the GitHub host has, for --check to say
// each time; "" for another host.
func setupMode(host policyhost.Host, s *settings) string {
	gh, ok := host.(*github.Host)
	if !ok {
		return ""
	}
	branch := fmt.Sprintf("a ruleset on %s", s.Branch)
	if gh.NoRuleset() {
		branch = fmt.Sprintf("NO RULESET on %s, which GitHub refused: anyone with write access can push to it without a review", s.Branch)
	}
	secrets := fmt.Sprintf("the build job's secrets in the %s environment, which only %s deploys to", github.Environment, s.Branch)
	if gh.NoEnvironment() {
		secrets = "the build job's secrets as REPOSITORY SECRETS, since GitHub refused an environment: a workflow on any branch could read them"
	}
	mode := fmt.Sprintf("Setup: %s; %s.", branch, secrets)
	if gh.NoRuleset() || gh.NoEnvironment() {
		mode += " So everyone with write access can read the bundle key and the build job's deploy key: that is fine only when everyone with write access is trusted like an admin."
	}
	return mode
}

// report says each drift in plain words.
func report(ui policyhost.UI, drifts []policyhost.Drift) {
	if len(drifts) == 0 {
		ui.Say("Nothing has drifted from what init set up.")
		return
	}
	for _, d := range drifts {
		kind := "Drift"
		if d.Warning {
			kind = "Warning"
		}
		how := "to do by hand"
		if d.Repairable {
			how = "--repair does this"
		}
		ui.Say("- %s: %s\n    fix (%s): %s", kind, d.Problem, how, d.Fix)
	}
}

// problems reports whether drifts holds a problem: a drift that is not a
// warning, or with repairable, any repairable drift.
func problems(drifts []policyhost.Drift, repairable bool) bool {
	for _, d := range drifts {
		if repairable && d.Repairable || !repairable && !d.Warning {
			return true
		}
	}
	return false
}

// findSettings finds the settings of org, or of the configured anchor's
// organisation, or of the only one there is.
func findSettings(d deps, org string) (*settings, error) {
	if org == "" {
		store, err := anchorStore(d)
		if err == nil {
			if c, err := store.Configured("", d.getenv(anchors.EnvAnchor)); err == nil {
				if s, err := loadSettings(d, c.Anchor.OrgID); err == nil {
					return s, nil
				}
			}
		}
	}
	return loadSettings(d, org)
}

// anchorStore is the store of anchors in the configuration directory.
func anchorStore(d deps) (anchors.Store, error) {
	dir, err := d.configDir()
	if err != nil {
		return anchors.Store{}, err
	}
	return anchors.Store{Dir: filepath.Join(dir, "bunkhouse")}, nil
}

// configuredAnchor is the anchor configured for org, or "".
func configuredAnchor(d deps, org string) (string, error) {
	store, err := anchorStore(d)
	if err != nil {
		return "", err
	}
	c, err := store.Configured("", d.getenv(anchors.EnvAnchor))
	if errors.Is(err, anchors.ErrNoAnchor) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if c.Anchor.OrgID != org {
		return "", fmt.Errorf("the anchor configured in %s is for %s, not %s", c.From, c.Anchor.OrgID, org)
	}
	return c.Anchor.String(), nil
}

// hostAsk is how the host may go on without a protection GitHub refuses:
// with --allow-unprotected, or by asking on a terminal. Neither, for the
// day-to-day commands, which never change the setup.
type hostAsk struct {
	allowUnprotected, interactive bool
}

// hostFor makes the host that s describes again.
func hostFor(ctx context.Context, d deps, s *settings, ui policyhost.UI, ask hostAsk) (policyhost.Host, error) {
	switch s.Host {
	case "git":
		return &localgit.Host{Dir: s.Dir, Branch: s.Branch}, nil
	case "dir":
		return &dirHost{dir: s.Dir}, nil
	case "github":
	default:
		return nil, fmt.Errorf("the settings name the host %q", s.Host)
	}
	g := s.GitHub
	if g == nil {
		return nil, errors.New("the settings say GitHub and hold nothing about it")
	}
	token, source, err := github.FindToken(ctx, d.lookPath, d.run, d.getenv)
	if err != nil {
		return nil, err
	}
	ui.Say("Using the GitHub token from %s.", source)
	c := github.Config{
		API: g.API, Token: token, Owner: g.Owner, Repo: g.Repo, PublishRepo: g.PublishRepo,
		Settings: policyhost.Settings{Branch: s.Branch, Approvals: g.Approvals, Mergers: g.Mergers,
			CodeOwners: g.CodeOwners, BunkhouseVersion: g.BunkhouseVersion, Directory: s.Directory},
		PublishBranch:    g.PublishBranch,
		DevSource:        g.DevSource,
		NoRuleset:        g.NoRuleset,
		NoEnvironment:    g.NoEnvironment,
		AllowUnprotected: ask.allowUnprotected,
		Interactive:      ask.interactive,
		Client:           d.http, Wait: d.wait, Browser: d.browser,
	}
	var gh *github.Host
	c.OnChange = func() error {
		g.NoRuleset, g.NoEnvironment = gh.NoRuleset(), gh.NoEnvironment()
		return saveSettings(d, s)
	}
	if d.gitURL != nil {
		c.GitURL = d.gitURL(g.Owner, g.Repo)
	}
	gh, err = github.New(c)
	if err != nil {
		return nil, err
	}
	return gh, nil
}

// completeGenesis brings the working copy up to date and, when the first
// record and snapshot have reached their quorum there, configures the
// first anchor as init --cosign would. It signs nothing: what it pulled may
// be anyone's who can push to the branch, so the first record and snapshot
// must carry this admin's signature already, which init made; otherwise it
// stops and points to init --cosign, which signs after showing what. It
// returns the anchor, or "" while they wait.
func completeGenesis(ctx context.Context, env *cli.Env, d deps, s *settings, host policyhost.Host) (string, error) {
	repo, err := localgit.Open(ctx, s.Dir, "", d.gitEnv)
	if err != nil {
		return "", err
	}
	// Nothing to pull while the first push has not reached the host:
	// nobody could have co-signed there.
	if remote := host.Remote(); remote != nil {
		if on, err := repo.OriginHasBranch(ctx, remote, s.Branch); err != nil {
			return "", err
		} else if on {
			if err := repo.Pull(ctx, remote); err != nil {
				return "", fmt.Errorf("bringing %s up to date: %w", s.Dir, err)
			}
		}
	}
	// The anchor configured here is of the organisation init started.
	if org, err := orgOf(s.Dir); err != nil {
		return "", err
	} else if org != s.OrgID {
		return "", fmt.Errorf("admins.yaml in %s, as just pulled from %s, is of %s, not of %s, which init started here: someone with write access replaced it. init --repair configures no anchor for it", s.Dir, host, org, s.OrgID)
	}
	line := s.SignKeyLine
	if line == "" {
		if line, _, err = readKeyArg(s.SignKey); err != nil {
			return "", fmt.Errorf("the signing key %s: %w", s.SignKey, err)
		}
	}
	pub, _, err := signer.ParseKeyLine(line)
	if err != nil {
		return "", err
	}
	// author says what it is about to sign before it signs; that is only
	// worth showing when nothing is.
	var said bytes.Buffer
	quiet := *env
	quiet.Stdout = &said
	refuse := &noSigner{key: pub}
	a, err := author.Cosign(ctx, &quiet, s.Dir, s.SignKey, refuse, true, &commitFinisher{repo: repo})
	if refuse.asked {
		return "", fmt.Errorf("init --repair signs nothing, and the first record or snapshot in %s, as just pulled from %s, lacks your signature: it is not the one init made here, or someone with write access replaced it. Look at it; to sign it, run bunkhouse init --cosign --dir %s", s.Dir, host, s.Dir)
	}
	env.Stdout.Write(said.Bytes())
	if err != nil {
		return "", err
	}
	return anchorText(a), nil
}

// noSigner is a signer for a step that must sign nothing: it has the
// admin's public key, so that what is signed already can be counted, and
// refuses to sign, noting that it was asked.
type noSigner struct {
	key   *sshsig.PublicKey
	asked bool
}

func (n *noSigner) Key() *sshsig.PublicKey { return n.key }

func (n *noSigner) Sign(context.Context, string, []byte) ([]byte, error) {
	n.asked = true
	return nil, errors.New("this step signs nothing")
}

// leavingMachines are the machines, by name, that an open proposal removes:
// listed in machines/enrolled.yaml where the proposal's branch left the
// default branch, and no more at its head. A proposal from before a machine
// was enrolled does not remove it.
func leavingMachines(ctx context.Context, d deps, s *settings, host policyhost.Host, machines []policyhost.Machine) ([]string, error) {
	if len(machines) == 0 {
		return nil, nil
	}
	proposals, err := host.Proposals(ctx)
	if err != nil || len(proposals) == 0 {
		return nil, err
	}
	repo, err := localgit.Open(ctx, s.Dir, "", d.gitEnv)
	if err != nil {
		return nil, err
	}
	var leaving []string
	for _, p := range proposals {
		b := p.Branch
		if localgit.CheckBranch(b) != nil {
			// Not a branch a tool makes, or fetches.
			continue
		}
		if err := repo.Fetch(ctx, host.Remote(), b); err != nil {
			return nil, fmt.Errorf("fetching the proposal %s: %w", b, err)
		}
		base, err := repo.MergeBase(ctx, "origin/"+s.Branch, "origin/"+b)
		if err != nil {
			return nil, err
		}
		// A proposal --check cannot read removes nothing.
		before, ok := enrolledNames(ctx, repo, base)
		if !ok {
			continue
		}
		after, ok := enrolledNames(ctx, repo, "origin/"+b)
		if !ok {
			continue
		}
		for _, m := range machines {
			if before[m.Name] && !after[m.Name] && !slices.Contains(leaving, m.Name) {
				leaving = append(leaving, m.Name)
			}
		}
	}
	return leaving, nil
}

// enrolledNames are the names machines/enrolled.yaml lists at ref, or false
// when it cannot be read.
func enrolledNames(ctx context.Context, repo *localgit.Repo, ref string) (map[string]bool, bool) {
	data, err := repo.Show(ctx, ref, edit.EnrolledFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	listed := map[string]bool{}
	if data != nil {
		hosts, err := load.Enrolled(data)
		if err != nil {
			return nil, false
		}
		for _, h := range hosts {
			listed[h.Name] = true
		}
	}
	return listed, true
}

// acceptedMachines are the machines of the accepted policy, with their
// fetch keys: machines/enrolled.yaml on the default branch, as fetched from
// the host when there is one, or in the policy directory outside Git. read
// is false when they are not known: the working copy is gone, or the
// default branch is not on the host, as after a first push that failed.
func acceptedMachines(ctx context.Context, d deps, s *settings, host policyhost.Host) (machines []policyhost.Machine, read bool, err error) {
	var data []byte
	if repo, err := localgit.Open(ctx, s.Dir, "", d.gitEnv); err == nil {
		ref := s.Branch
		if remote := host.Remote(); remote != nil && repo.HasOrigin(ctx) {
			if on, err := repo.OriginHasBranch(ctx, remote, s.Branch); err != nil {
				return nil, false, err
			} else if !on {
				return nil, false, nil
			}
			if err := repo.Fetch(ctx, remote, s.Branch); err != nil {
				return nil, false, fmt.Errorf("fetching %s: %w", s.Branch, err)
			}
			ref = "origin/" + s.Branch
		}
		data, err = repo.Show(ctx, ref, edit.EnrolledFile)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, false, err
		}
	} else {
		if _, err := os.Stat(filepath.Join(s.Dir, "admins.yaml")); err != nil {
			// No policy directory here to read.
			return nil, false, nil
		}
		data, err = os.ReadFile(filepath.Join(s.Dir, filepath.FromSlash(edit.EnrolledFile)))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, false, err
		}
	}
	if data == nil {
		return nil, true, nil
	}
	hosts, err := load.Enrolled(data)
	if err != nil {
		return nil, false, fmt.Errorf("%s on %s: %w", edit.EnrolledFile, s.Branch, err)
	}
	for _, h := range hosts {
		machines = append(machines, policyhost.Machine{Name: h.Name, FetchKey: h.FetchKey.V})
	}
	return machines, true, nil
}
