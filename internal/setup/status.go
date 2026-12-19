package setup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/build"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/history/dirhistory"
	"bunkhouse.io/internal/build/history/githistory"
	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/build/publish"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/localgit"
	"bunkhouse.io/internal/signing"
)

// Status returns the bunkhouse status command. Where there is a policy to
// show, it shows the policy at a glance, for an admin; anywhere else it
// runs onHost, the report of what the agent on this host last applied,
// which C3 shows under the same name.
func Status(onHost cli.Command) cli.Command { return statusCommand(osDeps(), onHost) }

const statusUsage = `usage: bunkhouse status [--json] [options]

Shows the policy at a glance: the organisation and the anchor configured
here, whether the working copy is behind the accepted policy, the bundle
published last and until when hosts trust it, the changes proposed and not
merged, the machines that are proposed and not accepted, and how the setup
init made has drifted, in short (bunkhouse init --check says more).

It does so where there is a policy: with --dir, --org or --publish, in a
policy directory, or where init set one up. Anywhere else, or with --host,
it shows what the agent on this host last applied, and anything it refused,
with why and what to do.

The published bundle is read where the build job publishes it, with your
own access on GitHub. Elsewhere give the location with --publish, as
bunkhouse build takes it. It is checked against the accepted policy and
the anchor configured here, as the builder checks it.

Options:
`

// statusReport is what status shows. It is also the --json output.
type statusReport struct {
	OrgID string `json:"org_id"`
	Team  string `json:"team,omitempty"`

	// Anchor is the anchor configured here, or "" for none.
	Anchor string `json:"anchor"`

	Policy   statusPolicy     `json:"policy"`
	Bundle   statusBundle     `json:"bundle"`
	Pending  []statusProposal `json:"pending"`
	Machines []statusMachine  `json:"machines_not_accepted"`
	Setup    statusSetup      `json:"setup"`

	// Problems are what status could not read, a line each.
	Problems []string `json:"problems"`
}

// statusPolicy is where the policy lives and how the working copy stands.
type statusPolicy struct {
	Dir  string `json:"dir"`
	Host string `json:"host,omitempty"`

	// Branch is the accepted policy's branch, and Current the one the
	// working copy is on, when it is in Git.
	Branch  string `json:"branch,omitempty"`
	Current string `json:"current,omitempty"`

	// Accepted is the ref that names the accepted policy, as just
	// fetched; Behind and Ahead count the commits of Branch here that it
	// lacks and has.
	Accepted string `json:"accepted,omitempty"`
	Behind   int    `json:"behind"`
	Ahead    int    `json:"ahead"`
}

// statusBundle is the published bundle.
type statusBundle struct {
	// Location names where it was read, or is "" when that is not known.
	Location  string `json:"location,omitempty"`
	Published bool   `json:"published"`

	// Verified says that it verified against the accepted policy and the
	// anchor; otherwise Problem says why not, and the rest is read without
	// checking a signature.
	Verified bool   `json:"verified"`
	Problem  string `json:"problem,omitempty"`

	Epoch    int64  `json:"epoch,omitempty"`
	Serial   int64  `json:"serial,omitempty"`
	IssuedAt string `json:"issued_at,omitempty"`

	// PrivilegedUntil and LoginUntil are when a host stops trusting it,
	// without a newer one, for admin accounts and sudo, and for ordinary
	// logins: issued_at plus the head record's ttl.
	PrivilegedUntil   string `json:"privileged_until,omitempty"`
	LoginUntil        string `json:"login_until,omitempty"`
	PrivilegedExpired bool   `json:"privileged_expired"`
	LoginExpired      bool   `json:"login_expired"`
}

type statusProposal struct {
	Branch string `json:"branch"`
	Title  string `json:"title,omitempty"`
	Link   string `json:"link,omitempty"`
	// Number is the pull request's, which bunkhouse sign --pr takes; 0
	// where the host has no pull requests.
	Number int `json:"number,omitempty"`

	// Request is the request file the proposal adds, when that is all it
	// changes: an admin approves it with bunkhouse approve --pr.
	Request string `json:"request,omitempty"`
}

// statusMachine is a machine that machines/enrolled.yaml lists on Branch
// and the accepted policy does not.
type statusMachine struct {
	Name   string `json:"name"`
	Branch string `json:"branch"`
}

// statusSetup is init --check, in short.
type statusSetup struct {
	Checked    bool          `json:"checked"`
	Problems   int           `json:"problems"`
	Warnings   int           `json:"warnings"`
	Repairable int           `json:"repairable"`
	Drifts     []statusDrift `json:"drifts"`
}

type statusDrift struct {
	ID         string `json:"id"`
	Problem    string `json:"problem"`
	Warning    bool   `json:"warning"`
	Repairable bool   `json:"repairable"`
}

func statusCommand(d deps, onHost cli.Command) cli.Command {
	return cli.Command{
		Name:    "status",
		Summary: "Show the policy at a glance, or what the agent on this host last applied.",
		Run: func(ctx context.Context, env *cli.Env, args []string) int {
			if i := slices.Index(args, "--host"); i >= 0 || !policyHere(d, args) {
				if i >= 0 {
					args = slices.Delete(slices.Clone(args), i, i+1)
				}
				if onHost.Run == nil {
					fmt.Fprintf(env.Stderr, "%s: no report of this host's agent is built into this bunkhouse\n", env.Prog)
					return cli.ExitFailure
				}
				return onHost.Run(ctx, env, args)
			}
			return policyStatus(ctx, env, d, args)
		},
	}
}

// policyHere reports whether status shows a policy: an option names one,
// the current directory is one, or init set one up on this machine.
func policyHere(d deps, args []string) bool {
	for _, a := range args {
		for _, opt := range []string{"dir", "org", "publish"} {
			if a == "-"+opt || a == "--"+opt || strings.HasPrefix(a, "-"+opt+"=") || strings.HasPrefix(a, "--"+opt+"=") {
				return true
			}
		}
	}
	if _, err := os.Stat("admins.yaml"); err == nil {
		return true
	}
	dir, err := setupDir(d)
	if err != nil {
		return false
	}
	files, _ := filepath.Glob(filepath.Join(dir, "org-*.json"))
	return len(files) > 0
}

func policyStatus(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var dir, org, publishAt string
	var asJSON bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.StringVar(&dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.StringVar(&publishAt, "publish", "", "where the bundle is published, as bunkhouse build --publish takes it (default: where the build job publishes)")
	fs.BoolVar(&asJSON, "json", false, "write the report as JSON")
	pos, code := parseMixed(env, fs, statusUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(env, "unexpected argument %q", pos[0])
	}
	// What the backends say as they work goes to standard error, so that
	// standard output holds the report alone.
	ui := &prompter{in: bufio.NewReader(env.Stdin), out: env.Stderr, errOut: env.Stderr}
	w, err := openWorkspace(ctx, d, ui, dir, org, true)
	if err != nil {
		return fail(env, err)
	}
	r := gatherStatus(ctx, d, ui, w, publishAt)
	if asJSON {
		out, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return fail(env, err)
		}
		fmt.Fprintf(env.Stdout, "%s\n", out)
		return cli.ExitOK
	}
	writeStatus(env.Stdout, r)
	return cli.ExitOK
}

// gatherStatus reads everything status shows. What it cannot read it notes
// in Problems and goes on.
func gatherStatus(ctx context.Context, d deps, ui policyhost.UI, w *workspace, publishAt string) *statusReport {
	r := &statusReport{Pending: []statusProposal{}, Machines: []statusMachine{}, Problems: []string{}}
	r.Setup.Drifts = []statusDrift{}
	problem := func(format string, args ...any) { r.Problems = append(r.Problems, fmt.Sprintf(format, args...)) }
	r.Policy.Dir, r.Policy.Branch = w.dir, w.branch

	if id, err := orgOf(w.dir); err == nil {
		r.OrgID = id
	} else {
		problem("the organisation: %v", err)
	}
	if w.s != nil {
		r.Team = w.s.Team
		host, err := hostFor(ctx, d, w.s, ui, hostAsk{})
		if err != nil {
			problem("where the policy lives (%s): %v", w.s.Host, err)
		} else {
			w.host = host
			r.Policy.Host = host.String()
		}
	}
	var anchor *signing.Anchor
	if r.OrgID != "" {
		text, err := configuredAnchor(d, r.OrgID)
		switch {
		case err != nil:
			problem("the anchor: %v", err)
		case text != "":
			a, err := signing.ParseAnchor(text)
			if err != nil {
				problem("the anchor: %v", err)
			} else {
				r.Anchor, anchor = text, &a
			}
		}
	}

	// The working copy against the accepted policy, as just fetched.
	accepted := ""
	if w.repo != nil {
		r.Policy.Current, _ = w.repo.Branch(ctx)
		ref, err := w.accepted(ctx)
		if err != nil {
			problem("the accepted policy: %v", err)
		} else {
			accepted, r.Policy.Accepted = ref, ref
			if ref != w.branch && w.repo.HasBranch(ctx, w.branch) {
				if r.Policy.Behind, err = w.repo.Count(ctx, w.branch, ref); err == nil {
					r.Policy.Ahead, err = w.repo.Count(ctx, ref, w.branch)
				}
				if err != nil {
					problem("comparing %s with %s: %v", w.branch, ref, err)
				}
			}
		}
	}

	r.Bundle = readBundle(ctx, d, w, publishAt, anchor, accepted)

	if w.host != nil {
		proposals, err := w.host.Proposals(ctx)
		if err != nil {
			problem("the proposed changes: %v", err)
		}
		for _, p := range proposals {
			r.Pending = append(r.Pending, statusProposal{Branch: p.Branch, Title: p.Title, Link: p.Link, Number: p.Number})
		}
	}
	if w.repo != nil && accepted != "" {
		machines, err := proposedMachines(ctx, w, accepted, r.Pending, r.Policy.Current)
		if err != nil {
			problem("the machines proposed: %v", err)
		}
		r.Machines = append(r.Machines, machines...)
		for i, p := range r.Pending {
			r.Pending[i].Request = proposedRequest(ctx, w, accepted, p)
		}
	}

	if w.s != nil && w.host != nil {
		if err := setupDrift(ctx, d, w, r.Anchor, &r.Setup); err != nil {
			problem("the setup: %v", err)
		}
	}
	return r
}

// proposedRequest is the request file that proposal p adds, when that is
// all it changes, or "". Its branch was fetched for proposedMachines.
func proposedRequest(ctx context.Context, w *workspace, accepted string, p statusProposal) string {
	if p.Number == 0 || localgit.CheckBranch(p.Branch) != nil {
		return ""
	}
	head, err := w.repo.Resolve(ctx, "refs/remotes/origin/"+p.Branch)
	if err != nil {
		return ""
	}
	from, err := w.repo.MergeBase(ctx, accepted, head)
	if err != nil {
		return ""
	}
	changed, err := w.repo.Changed(ctx, from, head)
	if err != nil {
		return ""
	}
	path, _ := onlyRequest(changed)
	return path
}

// readBundle reads the published bundle where publishAt says, or where the
// host's build job publishes, and checks it against the accepted policy at
// the ref accepted and the anchor.
func readBundle(ctx context.Context, d deps, w *workspace, publishAt string, anchor *signing.Anchor, accepted string) statusBundle {
	var b statusBundle
	var loc location.Location
	var err error
	switch {
	case publishAt != "":
		loc, err = build.OpenLocation(publishAt)
	case w.host != nil:
		loc, err = w.host.Bundle(ctx)
		if errors.Is(err, policyhost.ErrNoBuildJob) && w.s.PublishLocation != "" {
			loc, err = build.OpenLocation(w.s.PublishLocation)
		}
	default:
		err = errors.New("init's settings are not on this machine")
	}
	if errors.Is(err, policyhost.ErrNoBuildJob) {
		b.Problem = "where the bundle is published is not known here: give it with --publish"
		return b
	}
	if err != nil {
		b.Problem = fmt.Sprintf("where the bundle is published: %v; give it with --publish", err)
		return b
	}
	b.Location = loc.String()
	file, _, err := loc.Read(ctx, signing.MaxBundleFile)
	if errors.Is(err, location.ErrNotFound) {
		return b
	}
	if err != nil {
		b.Problem = fmt.Sprintf("reading it: %v", err)
		return b
	}
	b.Published = true

	// First what the file says, then whether it verifies.
	env, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		b.Problem = fmt.Sprintf("it is not a bundle: %v", err)
		return b
	}
	p, err := outer.Parse(env.Payload)
	if err != nil {
		b.Problem = fmt.Sprintf("its payload: %v", err)
		return b
	}
	head, err := signing.ParseAdminsRecord(env.AdminsChain[len(env.AdminsChain)-1].Payload)
	if err != nil {
		b.Problem = fmt.Sprintf("its last admins record: %v", err)
		return b
	}
	b.Epoch, b.Serial = p.Epoch, p.Serial
	b.IssuedAt = utc(p.IssuedAt)
	b.PrivilegedUntil, b.LoginUntil = utc(p.IssuedAt+head.TTL.Privileged), utc(p.IssuedAt+head.TTL.Login)
	b.PrivilegedExpired = d.now().Unix() >= p.IssuedAt+head.TTL.Privileged
	b.LoginExpired = d.now().Unix() >= p.IssuedAt+head.TTL.Login

	switch {
	case anchor == nil:
		b.Problem = "not verified: no anchor is configured here"
	case accepted == "" && w.repo != nil:
		b.Problem = "not verified: the accepted policy could not be read"
	default:
		if err := verifyBundle(ctx, w, accepted, *anchor, file, d.now()); err != nil {
			b.Problem = "it does not verify against the accepted policy: " + err.Error()
		} else {
			b.Verified = true
		}
	}
	return b
}

// verifyBundle checks file as the builder checks the published bundle (C2,
// Publishing, step 2): against the accepted policy, which passes the
// release check from anchor, read through the history backend of the
// working copy.
func verifyBundle(ctx context.Context, w *workspace, accepted string, anchor signing.Anchor, file []byte, now time.Time) error {
	var h history.History
	if w.repo != nil {
		g, err := githistory.Open(ctx, w.dir, accepted)
		if err != nil {
			return err
		}
		h = g
	} else {
		dh, err := dirhistory.Open(w.dir)
		if err != nil {
			return err
		}
		defer dh.Close()
		h = dh
	}
	v, err := release.Check(ctx, h, anchor, now)
	if err != nil {
		return err
	}
	defer v.Close()
	_, err = publish.Verify(file, v.Chain, v.Records, anchor.OrgID)
	return err
}

// proposedMachines are the machines that machines/enrolled.yaml lists on
// the branch of a proposal, or on the branch the working copy is on, and
// not on the accepted policy at accepted.
func proposedMachines(ctx context.Context, w *workspace, accepted string, proposals []statusProposal, current string) ([]statusMachine, error) {
	have, ok := enrolledNames(ctx, w.repo, accepted)
	if !ok {
		return nil, fmt.Errorf("%s on %s cannot be read", "machines/enrolled.yaml", accepted)
	}
	var out []statusMachine
	add := func(branch, ref string) {
		names, ok := enrolledNames(ctx, w.repo, ref)
		if !ok {
			return
		}
		for _, n := range slices.Sorted(func(yield func(string) bool) {
			for n := range names {
				if !have[n] && !yield(n) {
					return
				}
			}
		}) {
			out = append(out, statusMachine{Name: n, Branch: branch})
		}
	}
	for _, p := range proposals {
		if localgit.CheckBranch(p.Branch) != nil {
			continue
		}
		if err := w.repo.Fetch(ctx, w.remote(), p.Branch); err != nil {
			return out, fmt.Errorf("fetching the proposal %s: %w", p.Branch, err)
		}
		add(p.Branch, "origin/"+p.Branch)
	}
	if current != "" && current != w.branch && !slices.ContainsFunc(proposals, func(p statusProposal) bool { return p.Branch == current }) {
		add(current, "HEAD")
	}
	return out, nil
}

// setupDrift is init --check, in short.
func setupDrift(ctx context.Context, d deps, w *workspace, anchor string, out *statusSetup) error {
	machines, read, err := acceptedMachines(ctx, d, w.s, w.host)
	if err != nil {
		return err
	}
	want := policyhost.Want{Anchor: anchor, Machines: machines, MachinesRead: read}
	if read {
		if want.Leaving, err = leavingMachines(ctx, d, w.s, w.host, machines); err != nil {
			return err
		}
	}
	drifts, err := w.host.Inspect(ctx, want, d.now())
	if err != nil {
		return err
	}
	out.Checked = true
	for _, dr := range drifts {
		if dr.Warning {
			out.Warnings++
		} else {
			out.Problems++
		}
		if dr.Repairable {
			out.Repairable++
		}
		out.Drifts = append(out.Drifts, statusDrift{ID: dr.ID, Problem: dr.Problem, Warning: dr.Warning, Repairable: dr.Repairable})
	}
	return nil
}

// utc writes Unix seconds as a UTC time.
func utc(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) }

// writeStatus writes the report as plain text.
func writeStatus(out io.Writer, r *statusReport) {
	var b strings.Builder
	line := func(label, format string, args ...any) {
		fmt.Fprintf(&b, "%-14s%s\n", label, fmt.Sprintf(format, args...))
	}
	more := func(format string, args ...any) { line("", format, args...) }

	org := r.OrgID
	if r.Team != "" {
		org += " (" + r.Team + ")"
	}
	line("Organisation", "%s", org)
	if r.Anchor != "" {
		line("Anchor", "%s", r.Anchor)
	} else {
		line("Anchor", "none configured here")
	}

	p := r.Policy
	where := p.Dir
	if p.Host != "" {
		where = p.Host + ", working copy " + p.Dir
	}
	line("Policy", "%s", where)
	switch {
	case p.Accepted == "":
		if p.Branch != "" {
			more("the accepted policy is %s", p.Branch)
		}
	case p.Accepted == p.Branch:
		more("the accepted policy is %s here, with nowhere to push it", p.Branch)
	case p.Behind == 0 && p.Ahead == 0:
		more("%s is up to date with %s", p.Branch, p.Accepted)
	default:
		more("%s is %s behind %s and %s ahead: run git pull on %s", p.Branch, commits(p.Behind), p.Accepted, commits(p.Ahead), p.Branch)
	}
	if p.Current != "" && p.Current != p.Branch {
		more("the working copy is on the branch %s", p.Current)
	}

	bd := r.Bundle
	switch {
	case bd.Location == "":
		line("Bundle", "%s", bd.Problem)
	case !bd.Published && bd.Problem == "":
		line("Bundle", "nothing is published in %s yet", bd.Location)
	case !bd.Published || bd.IssuedAt == "":
		line("Bundle", "%s: %s", bd.Location, bd.Problem)
	default:
		line("Bundle", "serial %d of epoch %d, issued at %s, in %s", bd.Serial, bd.Epoch, bd.IssuedAt, bd.Location)
		if bd.Verified {
			more("verified against the accepted policy and the anchor")
		} else if bd.Problem != "" {
			more("NOT VERIFIED: %s", bd.Problem)
		}
		until := func(expired bool, at string) string {
			if expired {
				return "EXPIRED at " + at
			}
			return "until " + at
		}
		more("hosts trust it for admin accounts and sudo %s, for logins %s", until(bd.PrivilegedExpired, bd.PrivilegedUntil), until(bd.LoginExpired, bd.LoginUntil))
	}

	if len(r.Pending) == 0 {
		line("Proposed", "no change is waiting")
	} else {
		line("Proposed", "%d %s waiting to be merged:", len(r.Pending), plural(len(r.Pending), "change", "changes"))
		for _, c := range r.Pending {
			text := c.Branch
			if c.Title != "" {
				text = c.Title + " (" + c.Branch + ")"
			}
			if c.Link != "" {
				text += " " + c.Link
			}
			switch {
			case c.Request != "":
				text += fmt.Sprintf("; a request: to approve it, bunkhouse approve --pr %d, or --deny --pr %d", c.Number, c.Number)
			case c.Number > 0:
				text += fmt.Sprintf("; to sign it: bunkhouse sign --pr %d", c.Number)
			}
			more("  %s", text)
		}
	}

	if len(r.Machines) == 0 {
		line("Machines", "none proposed and not accepted")
	} else {
		line("Machines", "proposed and not accepted:")
		for _, m := range r.Machines {
			more("  %s, on %s", m.Name, m.Branch)
		}
	}

	s := r.Setup
	switch {
	case !s.Checked:
		line("Setup", "not checked: init's settings are not on this machine, or the host could not be read")
	case len(s.Drifts) == 0:
		line("Setup", "nothing has drifted from what init set up")
	default:
		summary := fmt.Sprintf("%d %s, %d %s", s.Problems, plural(s.Problems, "problem", "problems"), s.Warnings, plural(s.Warnings, "warning", "warnings"))
		if s.Repairable > 0 {
			summary += fmt.Sprintf("; bunkhouse init --repair fixes %d", s.Repairable)
		}
		line("Setup", "%s (bunkhouse init --check says more):", summary)
		for _, dr := range s.Drifts {
			kind := "problem"
			if dr.Warning {
				kind = "warning"
			}
			first, _, _ := strings.Cut(dr.Problem, "\n")
			more("  %s: %s", kind, first)
		}
	}

	if len(r.Problems) > 0 {
		line("Not read", "%s", r.Problems[0])
		for _, pr := range r.Problems[1:] {
			more("%s", pr)
		}
	}
	io.WriteString(out, b.String())
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func commits(n int) string { return fmt.Sprintf("%d %s", n, plural(n, "commit", "commits")) }
