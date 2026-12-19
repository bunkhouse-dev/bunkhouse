package author

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// RequestDefaults are what approve --pr works in: SignDefaults for the
// copy of the pull request, as sign --pr has them, and Request, the path of
// the request file the pull request adds, or "" for --cosign, which
// co-signs a ticket the pull request holds already.
type RequestDefaults struct {
	SignDefaults
	Request string
}

// ParseLength reads a duration as approve's --for takes it: as C1 writes
// one (30m, 4h, 7d) or as Go writes one (90m, 4h30m), in whole seconds.
func ParseLength(s string) (int64, error) { return parseLength(s) }

// fromRequest fills in the ticket's options from the request q, as the
// person asked: the account, the target, how long and why. A start that
// has passed while the request waited becomes now, and the note says so;
// the ticket still runs for as long as was asked.
func (f *approveFlags) fromRequest(q load.Request, now time.Time) (note string) {
	f.account = q.Person + adminSuffix
	f.tag, f.host = q.Tag, q.Host
	f.length = load.DurationText(q.For)
	f.reason = q.Reason
	f.start = ""
	if !q.Start.IsZero() {
		if q.Start.After(now) {
			f.start = q.Start.UTC().Format(time.RFC3339)
		} else {
			note = fmt.Sprintf("The request asked to start at %s, which has passed: the ticket starts now, and runs for the %s asked.", q.Start.UTC().Format(time.RFC3339), f.length)
		}
	}
	return note
}

// requestIn is the request of the change at path, or an error that says
// why there is none to approve.
func requestIn(p *load.Policy, path string) (*load.Request, error) {
	i := slices.IndexFunc(p.Requests, func(q load.Request) bool { return q.File == path })
	if i < 0 {
		return nil, fmt.Errorf("%s: no request file of that name", path)
	}
	return &p.Requests[i], nil
}

// describeRequest shows the request in plain words, before the ticket it
// becomes: who asks, for where, for how long and why, and who holds admin
// there now, so that the admin knows whom else to ask.
func (a *approval) describeRequest(q *load.Request, target signing.TicketTarget) {
	s := a.work.snapshot
	p := &printer{w: a.env.Stdout}
	p.line("Pull request %d asks for this, in %s:", a.f.pr, q.File)
	where := "the host " + q.Host
	if q.Tag != "" {
		where = fmt.Sprintf("the protected tag %s (now %s)", q.Tag, hostNames(hostsWithTag(s, q.Tag)))
	}
	when := "from when it is approved"
	if !q.Start.IsZero() {
		when = "from " + q.Start.UTC().Format(time.RFC3339)
	}
	p.item("%s asks for root as %s%s on %s, for %s %s", q.Person, q.Person, adminSuffix, where, duration(q.For), when)
	p.item("reason: %s", q.Reason)
	p.item("asked at %s", q.AskedAt.UTC().Format(time.RFC3339))
	holders := a.holders(target)
	if len(holders) == 0 {
		p.item("nobody holds admin there now")
	} else {
		p.item("who holds admin there now: %s", strings.Join(holders, "; "))
	}
	if a.requestNote != "" {
		p.line("%s", a.requestNote)
	}
	p.line("")
}

// holders are the admin accounts that are active on the target now, with
// why: standing admins of its protected tags, and tickets of the change
// that run now and name the target, one of its tags, or, for a tag, one of
// its hosts.
func (a *approval) holders(target signing.TicketTarget) []string {
	s, p := a.work.snapshot, a.change.policy
	var tags, hosts []string
	if target.Tag != "" {
		tags, hosts = []string{target.Tag}, hostsWithTag(s, target.Tag)
	} else if h := hostWithKey(s, target.HostKey); h != nil {
		tags, hosts = h.Tags, []string{h.Name}
	}
	var out []string
	for _, t := range s.Tags {
		if t.Kind != signing.Protected || !slices.Contains(tags, t.Name) {
			continue
		}
		for _, acct := range t.StandingAdmins {
			out = append(out, fmt.Sprintf("%s, standing admin of tag %s", acct, t.Name))
		}
	}
	for _, tf := range p.Tickets {
		t := tf.Ticket
		if t == nil || t.IssuedAt > a.now || t.ExpiresAt <= a.now || slices.Contains(s.RevokedApprovals, t.ApprovalID) ||
			slices.ContainsFunc(p.Revoked, func(v load.Value[string]) bool { return v.V == t.ApprovalID }) {
			continue
		}
		on := slices.Contains(tags, t.Target.Tag)
		if h := hostWithKey(s, t.Target.HostKey); t.Target.Tag == "" && h != nil {
			on = slices.Contains(hosts, h.Name)
		}
		if on {
			out = append(out, fmt.Sprintf("%s, approved on %s until %s (%s)", t.Account, targetWords(t.Target, s), timestamp(t.ExpiresAt), t.ApprovalID))
		}
	}
	return out
}

// withoutRequest deletes the request file from the copy once its ticket is
// written, with its directory when that is left empty, and returns the
// files to commit: the request's deletion goes in the same commit as the
// ticket.
func (a *approval) withoutRequest(written []string) ([]string, error) {
	if a.request == nil {
		return written, nil
	}
	path := filepath.Join(a.f.dir, filepath.FromSlash(a.request.File))
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return written, fmt.Errorf("removing %s: %w", a.request.File, err)
	}
	os.Remove(filepath.Dir(path))
	out := append(slices.Clone(written), a.request.File)
	slices.Sort(out)
	return out, nil
}

// prUsageProblem says what is wrong with approve --pr's command line, or
// "". The pull request says what a new ticket holds, and the copy is made
// for it, so none of the options of a new ticket or of the copy are taken.
func (f *approveFlags) prUsageProblem(pos []string) string {
	switch {
	case f.dir != "" || f.base != "" || f.baseRef != "" || len(f.earlier) > 0 || f.writeOnly:
		return "--pr works in a copy of the pull request's branch of its own, against the branch it goes into: it takes no --dir, --base, --base-ref, --earlier or --write-only"
	case f.revokes != "":
		return "--revoke goes on a change of your own, not with --pr"
	case len(pos) > 0 || f.tag != "" || f.host != "" || f.length != "" || f.start != "":
		return "--pr takes the account, the target and the time from the request in the pull request: give no ACCOUNT, --tag, --host, --for or --start"
	case f.deny && f.cosignID != "":
		return "--deny turns a request down and --cosign signs a ticket: give one"
	case f.reason != "" && !f.deny:
		return "--pr takes the reason from the request; --reason goes with --deny, as the comment that says why"
	}
	if f.cosignID != "" {
		if err := signing.ValidApprovalID(f.cosignID); err != nil {
			return fmt.Sprintf("%q is not an approval id: apr- and 26 characters of 0-9 and a-z without i, l, o and u", f.cosignID)
		}
	}
	return ""
}

// runDecline turns down the request of pull request f.pr, through
// d.decline: no ticket, nothing signed.
func runDecline(ctx context.Context, env *cli.Env, d deps, f approveFlags) int {
	if d.decline == nil {
		fmt.Fprintf(env.Stderr, "%s: --deny needs the policy's host, and none is set up here: close the pull request where it is\n", env.Prog)
		return cli.ExitUsage
	}
	if err := d.decline(ctx, env, f.pr, f.reason, f.yes); err != nil {
		if errors.As(err, new(UsageError)) {
			fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
			return cli.ExitUsage
		}
		return failf(env, "%v", err)
	}
	return cli.ExitOK
}

// prDefaults makes the copy approve --pr works in, through d.pullRequest:
// for a new ticket, a copy of a pull request that adds one request file and
// changes nothing else.
func (f *approveFlags) prDefaults(ctx context.Context, env *cli.Env, d deps) (SignDefaults, error) {
	def, err := d.requestCopy(ctx, env, f.pr, f.cosignID == "")
	f.requestFile = def.Request
	return def.SignDefaults, err
}
