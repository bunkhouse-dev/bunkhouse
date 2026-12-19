package setup

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/policyhost/localgit"
	"bunkhouse.io/internal/signing"
)

// Request returns the bunkhouse request command: a person asks the admins
// for temporary access, in the policy directory, where an admin approves
// it.
func Request() cli.Command { return requestCommand(osDeps()) }

func requestCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "request",
		Summary: "Ask the admins for temporary access; an admin approves it with bunkhouse approve --pr.",
		Subcommands: []cli.Command{
			{Name: "admin", Summary: "Ask for root on a protected tag or machine, through your admin account, for up to 7 days.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return requestAdmin(ctx, env, d, args)
			}},
		},
	}
}

const requestAdminUsage = `usage: bunkhouse request admin (--tag TAG | --host NAME) --for DURATION --reason TEXT [--start TIME] [options]

Asks the admins for root through your admin account, USER-admin, on every
machine with the protected tag TAG, or on the machine NAME, for DURATION
(30m, 4h, 7d; at most 7 days), from TIME (RFC 3339; default: when it is
approved). It writes requests/<request_id>.yaml on a branch of its own and
opens a pull request, which asks the admins for a review.

The request grants nothing. An admin approves it with bunkhouse approve
--pr NUMBER, which pushes the signed approval ticket it asks for to the
request's branch, and then merges the pull request; or turns it down with
bunkhouse approve --deny --pr NUMBER. The access starts once the merged
policy is published and the ticket's start has come.

You are the person --as names, which is kept for the next time, or the
one this machine's keys say. Your admin account must exist: an admin adds
it with bunkhouse person admin-key USER --key FILE.

Where the policy is in Git alone, with no pull requests, the request is
committed on a branch of its own, and the command prints what to send an
admin.

Options:
`

func requestAdmin(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var tag, host, length, reason, start, as string
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.StringVar(&tag, "tag", "", "the protected tag, NAME or tag:NAME: root on every machine that carries it")
	fs.StringVar(&host, "host", "", "the machine, by its name in machines/enrolled.yaml")
	fs.StringVar(&length, "for", "", "how long: 30m, 4h, 7d, at most 7 days")
	fs.StringVar(&reason, "reason", "", "why, in 1 to 200 printable ASCII characters; the admins read it, and it is signed into the ticket")
	fs.StringVar(&start, "start", "", "when to start, as 2026-12-18T14:00:00Z (default: when it is approved)")
	fs.StringVar(&as, "as", "", "your username in people/people.yaml, when this machine cannot tell; it is kept")
	pos, code := parseMixed(env, fs, requestAdminUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	switch {
	case len(pos) > 0:
		return usageFail(env, "unexpected argument %q: the request is for your own admin account", pos[0])
	case (tag == "") == (host == ""):
		return usageFail(env, "give where: --tag TAG or --host NAME, one of them")
	case length == "":
		return usageFail(env, "--for is required: how long you need it, at most 7d")
	case strings.TrimSpace(reason) == "":
		return usageFail(env, "--reason is required: say why you need root, in a few words; the admins read it, and it is signed into the ticket")
	}
	tag = strings.TrimPrefix(tag, "tag:")
	seconds, err := author.ParseLength(length)
	switch {
	case err != nil:
		return usageFail(env, "--for %s: %v", length, err)
	case seconds > load.MaxRequestFor:
		return usageFail(env, "--for %s: a request asks for at most 7 days (7d), the longest a ticket runs; ask again when it ends", length)
	case seconds%60 != 0:
		return usageFail(env, "--for %s: a request asks in whole minutes", length)
	}
	if err := checkReason(reason); err != nil {
		return usageFail(env, "--reason: %v", err)
	}
	now := d.now().UTC().Truncate(time.Second)
	var from time.Time
	if start != "" {
		if from, err = time.Parse(time.RFC3339, start); err != nil {
			return usageFail(env, "--start %s: not a time such as 2026-12-18T14:00:00Z", start)
		}
		if !from.After(now) {
			return usageFail(env, "--start %s is not in the future: leave it out to start when the request is approved", start)
		}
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
	p, _ := load.Load(src)
	src.Close()
	me, err := whoAmI(ctx, d, w, p, as)
	if err != nil {
		return fail(env, err)
	}
	if err := canRequest(p, w.dir, me, tag, host); err != nil {
		return fail(env, err)
	}
	id, err := newRequestID(d.random)
	if err != nil {
		return fail(env, err)
	}
	q := load.Request{ID: id, Person: me, Tag: tag, Host: host, Start: from, For: seconds, Reason: reason, AskedAt: now}
	where := tag + host
	title := fmt.Sprintf("%s asks for admin on %s for %s: %s", me, where, load.DurationText(seconds), reason)
	path := load.RequestFile(id)
	spec := changeSpec{
		command: "request admin", slug: "request-" + me + "-" + where, writeOnly: o.writeOnly,
		ownBranch: true, title: title,
		body: "A request for admin access, made with bunkhouse request admin. It grants nothing by itself.\n\n" +
			"An admin approves it with `bunkhouse approve --pr NUMBER`, NUMBER being this pull request's, which signs the approval ticket and pushes it here; " +
			"merging it then starts the access. `bunkhouse approve --deny --pr NUMBER` turns it down.",
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			c := &edit.Change{Files: map[string][]byte{path: load.RenderRequest(q)}, Summary: title}
			return c, edit.Check(src, c, now)
		},
	}
	if !o.writeOnly {
		w.proposer = originProposer(ctx, d, w)
	}
	if err := w.change(ctx, env, spec); err != nil {
		return fail(env, err)
	}
	admins := policyAdmins(p, "")
	switch n := prNumber(w.proposal); {
	case o.writeOnly:
		ui.Say("Commit %s alone, on a branch of its own, and propose it: an admin approves it with bunkhouse approve --pr NUMBER.", path)
	case n > 0:
		ui.Say("It grants nothing yet. %s approves it with bunkhouse approve --pr %d, then merges the pull request; or turns it down with bunkhouse approve --deny --pr %d.", oneOf(admins), n, n)
	case w.proposal != "":
		ui.Say("It grants nothing yet. %s approves it with bunkhouse approve --pr and the number of %s.", oneOf(admins), w.proposal)
	default:
		cmd := fmt.Sprintf("bunkhouse approve %s --%s %s --for %s --reason %s", me, map[bool]string{true: "tag", false: "host"}[tag != ""], where, load.DurationText(seconds), shellQuote(reason))
		if !from.IsZero() {
			cmd += " --start " + from.Format(time.RFC3339)
		}
		ui.Say("It grants nothing yet, and the policy's Git has no pull requests to ask the admins in. Send %s this, to run in their copy of the policy:\n  %s", oneOf(admins), cmd)
	}
	return cli.ExitOK
}

// originProposer is where a person without init's settings proposes a
// request: the repository on github.com that the clone's origin names,
// with the person's own GitHub token, as sign --pr reads one. nil where
// there are settings, or no such origin or token: the branch is pushed,
// and the person opens the pull request.
func originProposer(ctx context.Context, d deps, w *workspace) proposer {
	if w.host != nil || w.repo == nil {
		return nil
	}
	origin, _ := w.repo.OriginURL(ctx)
	owner, name, ok := github.RepoOfRemote(origin)
	if !ok {
		return nil
	}
	token, source, err := github.FindToken(ctx, d.lookPath, d.run, d.getenv)
	if err != nil {
		return nil
	}
	prs, err := github.NewPullRequests(github.Config{API: d.githubAPI, Token: token, Owner: owner, Repo: name, Client: d.http})
	if err != nil {
		return nil
	}
	w.ui.Say("No settings of init's here: the request goes to %s/%s, the clone's origin, with the GitHub token from %s.", owner, name, source)
	return prs
}

// canRequest refuses a request that no admin could approve, with what to
// do instead: the person has no admin account, or it is not signed yet, or
// the target is not a protected tag or a machine with one. The policy and
// the snapshot are the working copy's, read without verifying: what the
// admin's approve checks again.
func canRequest(p *load.Policy, dir, me, tag, host string) error {
	if i := slices.IndexFunc(p.People, func(q load.Person) bool { return q.Username == me }); i < 0 || !p.People[i].Active() {
		return fmt.Errorf("%s is not an active person in people/people.yaml, and an admin account works only for one", me)
	}
	if !slices.ContainsFunc(p.AdminKeys, func(k load.KeyFile) bool { return k.Username == me }) {
		return fmt.Errorf("you (%s) have no admin account to be given access with: an admin adds it with bunkhouse person admin-key %s --key FILE, FILE being the .pub of the key you will log in to %s%s with", me, me, me, names.AdminSuffix)
	}
	if s := snapshotIn(dir); s != nil && !slices.ContainsFunc(s.AdminAccounts, func(a signing.AdminAccount) bool { return a.Name == me+names.AdminSuffix }) {
		return fmt.Errorf("%s%s is in people/admin-keys and not signed yet: an admin signs it first, with bunkhouse sign", me, names.AdminSuffix)
	}
	protected := func(name string) bool {
		i := slices.IndexFunc(p.Tags, func(t load.Tag) bool { return t.Name == name })
		return i >= 0 && p.Tags[i].Kind == "protected"
	}
	if tag != "" {
		switch i := slices.IndexFunc(p.Tags, func(t load.Tag) bool { return t.Name == tag }); {
		case i < 0:
			return fmt.Errorf("there is no tag %s: machines/%s.yaml does not exist", tag, tag)
		case !protected(tag):
			return fmt.Errorf("the tag %s is %s, not protected: there sudo is given in machines/%s.yaml, unsigned, and there is no admin access to ask for", tag, p.Tags[i].Kind, tag)
		}
		return nil
	}
	i := slices.IndexFunc(p.Hosts, func(h load.Host) bool { return h.Name == host })
	if i < 0 {
		return fmt.Errorf("there is no machine %s in machines/enrolled.yaml", host)
	}
	if !slices.ContainsFunc(p.Hosts[i].Tags, func(r load.Ref) bool { return protected(r.Name) }) {
		return fmt.Errorf("the machine %s carries no protected tag, so there is no admin access to ask for there: sudo on its tags is unsigned", host)
	}
	return nil
}

// snapshotIn is the snapshot privileged.sig.json in dir holds, unverified,
// or nil.
func snapshotIn(dir string) *signing.Snapshot {
	data, err := os.ReadFile(filepath.Join(dir, signed.SnapshotFile))
	if err != nil {
		return nil
	}
	e, err := signed.ReadSnapshot(data)
	if err != nil {
		return nil
	}
	s, err := signing.ParseSnapshot(e.Payload)
	if err != nil {
		return nil
	}
	return s
}

// checkReason applies C2's rule for a ticket's reason to a request's: 1 to
// 200 printable ASCII characters.
func checkReason(reason string) error {
	if len(reason) > load.MaxReason {
		return fmt.Errorf("%d characters, and a reason has at most %d", len(reason), load.MaxReason)
	}
	for _, c := range []byte(reason) {
		if c < 0x20 || c > 0x7e {
			return errors.New("a reason is printable ASCII, letters, digits, spaces and punctuation, on one line")
		}
	}
	return nil
}

// requestAlphabet is Crockford's base32 in small letters, as approval ids
// use it.
const requestAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

// newRequestID draws a request id at random: req- and 26 characters.
func newRequestID(random io.Reader) (string, error) {
	if random == nil {
		random = rand.Reader
	}
	var raw [26]byte
	if _, err := io.ReadFull(random, raw[:]); err != nil {
		return "", fmt.Errorf("drawing a request id: %w", err)
	}
	id := []byte("req-")
	for _, b := range raw {
		id = append(id, requestAlphabet[b%32])
	}
	return string(id), nil
}

// policyAdmins are the names of the admins of p, but for except.
func policyAdmins(p *load.Policy, except string) []string {
	var out []string
	if p.Admins != nil {
		for _, a := range p.Admins.Admins {
			if a.Name != except {
				out = append(out, a.Name)
			}
		}
	}
	return out
}

// requestChange returns the request file that pull request pr adds, when
// that is all it changes against the accepted policy at base: an admin
// who approves a request signs nothing else. Its branch is fetched.
func requestChange(ctx context.Context, repo *localgit.Repo, base string, pr *policyhost.PullRequest) (string, error) {
	from, err := repo.MergeBase(ctx, base, pr.Head)
	if err != nil {
		return "", fmt.Errorf("pull request %d has no history in common with %s: %w", pr.Number, base, err)
	}
	changed, err := repo.Changed(ctx, from, pr.Head)
	if err != nil {
		return "", err
	}
	if path, ok := onlyRequest(changed); ok {
		return path, nil
	}
	var files []string
	for _, c := range changed {
		files = append(files, c.Path)
	}
	what := "nothing"
	if len(files) > 0 {
		what = strings.Join(files, ", ")
	}
	return "", fmt.Errorf("pull request %d is not a request: a request changes only its request file, requests/<request_id>.yaml, which it adds, and this one changes %s. Sign a change with bunkhouse sign --pr %d", pr.Number, what, pr.Number)
}

// onlyRequest returns the request file of changed when the change adds it
// and does nothing else.
func onlyRequest(changed []localgit.FileChange) (string, bool) {
	if len(changed) == 1 && changed[0].Status == "A" && isRequestFile(changed[0].Path) {
		return changed[0].Path, true
	}
	return "", false
}

// isRequestFile reports whether path is a request file's.
func isRequestFile(path string) bool {
	rest, ok := strings.CutPrefix(path, "requests/")
	id, yaml := strings.CutSuffix(rest, ".yaml")
	return ok && yaml && load.ValidRequestID(id)
}

// declineRequest is approve --deny --pr: it reads the request in the pull
// request, shows it, asks, and closes the pull request with a comment that
// says who turned it down and why. Nothing is signed or written.
func declineRequest(d deps) func(ctx context.Context, env *cli.Env, number int, reason string, yes bool) error {
	return func(ctx context.Context, env *cli.Env, number int, reason string, yes bool) error {
		w, prs, pr, err := openPullRequest(ctx, env, d, "approve", number)
		if err != nil {
			return err
		}
		base, err := w.accepted(ctx)
		if err != nil {
			return err
		}
		path, err := requestChange(ctx, w.repo, base, pr)
		if err != nil {
			return err
		}
		data, err := w.repo.Show(ctx, pr.Head, path)
		if err != nil {
			return err
		}
		q, findings := load.ParseRequest(path, data)
		w.ui.Say("Pull request %d, %q: %s at %.12s.\n%s\n", pr.Number, pr.Title, pr.Branch, pr.Head, pr.Link)
		if len(findings) > 0 {
			w.ui.Say("%s is not a request as C1 writes one: %s", path, findings[0])
		} else {
			where := "the host " + q.Host
			if q.Tag != "" {
				where = "the protected tag " + q.Tag
			}
			w.ui.Say("%s asks for root as %s%s on %s, for %s.\n  reason: %s", q.Person, q.Person, names.AdminSuffix, where, load.DurationText(q.For), q.Reason)
		}
		by := ""
		if key, cleanup, err := w.signKey(); err == nil {
			line, _, kerr := readKeyArg(key)
			src, serr := dirsource.Open(w.dir)
			if kerr == nil && serr == nil {
				p, _ := load.Load(src)
				by = adminOf(p, line)
			}
			if serr == nil {
				src.Close()
			}
			cleanup()
		}
		if !yes {
			ok, err := w.ui.Confirm("Turn it down, and close the pull request?", false)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("nothing was done")
			}
		}
		comment := "Turned down with bunkhouse approve --deny"
		if by != "" {
			comment = "Turned down by " + by + ", with bunkhouse approve --deny"
		}
		if strings.TrimSpace(reason) != "" {
			comment += ": " + strings.TrimSpace(reason)
		} else {
			comment += "."
		}
		if err := prs.Decline(ctx, pr.Number, comment); err != nil {
			return err
		}
		w.ui.Say("Closed pull request %d, with the comment: %s\nNo ticket was signed.", pr.Number, comment)
		return nil
	}
}
