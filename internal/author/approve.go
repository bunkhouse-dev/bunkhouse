package author

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
)

const approveUsage = `usage: bunkhouse approve ACCOUNT (--tag TAG | --host NAME) --for DURATION --reason TEXT [--start TIME] [options]
       bunkhouse approve --pr NUMBER [--key KEY] [--yes]
       bunkhouse approve --deny --pr NUMBER [--reason TEXT]
       bunkhouse approve --cosign APPROVAL_ID [--pr NUMBER] [options]
       bunkhouse approve --revoke APPROVAL_ID [options]

Signs an approval ticket: the admin account ACCOUNT (USER or USER-admin)
becomes active, with root, on every machine with the protected tag TAG, or
on the machine NAME, for DURATION (30m, 4h, 7d; at most 7 days) from TIME
(RFC 3339; default now). It writes approvals/<approval_id>.json.

The ticket is signed under the admins record and the snapshot of the change
in --dir when they are the base's or signed on top of it, as bunkhouse sign
leaves them: so one change can add people/admin-keys/USER.pub, sign, and
approve. The accepted policy is read as bunkhouse sign reads it.

--cosign adds your signature to a ticket of the change, after checking it,
and changes no other byte: the way a ticket reaches a quorum.approval of 2
or more. --revoke writes APPROVAL_ID as a line of approvals/revoked and then
signs the change as bunkhouse sign does, so the snapshot carries it.

--pr approves the request in pull request NUMBER, which bunkhouse request
admin opened: it shows the request, with who holds admin there now, and
signs the ticket the request asks for, as above. It works in a copy of the
pull request's branch, as bunkhouse sign --pr does, deletes the request
file, and pushes the ticket to the branch; merging it starts the access.
A pull request that changes anything but its request file is refused.
--deny --pr turns the request down: it closes the pull request with a
comment, the reason if given, and signs nothing. --cosign --pr co-signs a
ticket on a pull request's branch.

Then it finishes the job as sign does: it commits the change, and pushes it
or opens a pull request. --write-only only writes the files.

Options:
`

// approveFlags are the options of bunkhouse approve: sign's, for the base,
// the key and the finishing, and the ticket's.
type approveFlags struct {
	signFlags

	account                   string // the one argument
	tag, host, length, start  string
	reason, cosignID, revokes string

	// deny is --deny, and requestFile the path of the request that the
	// pull request of --pr adds, once its copy is made.
	deny        bool
	requestFile string
}

// ApproveConfig is what a caller of the approve command supplies, as
// SignConfig is for sign.
type ApproveConfig struct {
	// Finisher finishes the job once the files are written. Nil prints
	// what to commit.
	Finisher Finisher

	// Defaults fills in what the command line leaves out, as for sign.
	Defaults func(ctx context.Context, env *cli.Env, dir string) (SignDefaults, error)

	// Signer, when set, makes the signer in place of ssh-keygen: tests.
	Signer func(path string) (signer.Signer, error)

	// PullRequest, for --pr, makes a working copy of pull request number,
	// as SignConfig.PullRequest does. With request, the pull request must
	// add one request file and change nothing else, and Request is its
	// path. A UsageError ends approve with cli.ExitUsage. Nil refuses
	// --pr.
	PullRequest func(ctx context.Context, env *cli.Env, number int, request bool) (RequestDefaults, error)

	// Decline, for --deny --pr, shows the request of pull request number,
	// asks unless yes, and closes the pull request with a comment that
	// gives reason. Nil refuses --deny.
	Decline func(ctx context.Context, env *cli.Env, number int, reason string, yes bool) error

	// Random, when set, is where approval ids are drawn from: tests.
	Random io.Reader

	// Now, when set, is the clock tickets are issued by; nil is the
	// system's.
	Now func() time.Time
}

// ApproveCommand returns the bunkhouse approve command with c.
func ApproveCommand(c ApproveConfig) cli.Command {
	d := osDeps()
	if c.Finisher != nil {
		d.finisher = c.Finisher
	}
	if c.Signer != nil {
		d.newSigner = func(path string, _ *cli.Env) (signer.Signer, error) { return c.Signer(path) }
	}
	if c.Now != nil {
		d.now = c.Now
	}
	if c.Random != nil {
		d.random = c.Random
	}
	d.defaults = c.Defaults
	d.requestCopy = c.PullRequest
	d.decline = c.Decline
	return approveCommand(d)
}

func approveCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "approve",
		Summary: "Issue an approval ticket for temporary privileged access.",
		Run: func(ctx context.Context, env *cli.Env, args []string) int {
			var f approveFlags
			fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
			fs.SetOutput(env.Stderr)
			fs.Usage = func() {
				fmt.Fprint(env.Stderr, approveUsage)
				fs.PrintDefaults()
			}
			fs.StringVar(&f.tag, "tag", "", "the protected tag the ticket names, NAME or tag:NAME: every machine that carries it while the ticket runs")
			fs.StringVar(&f.host, "host", "", "the machine the ticket names, by its name in machines/enrolled.yaml; the ticket names its host key")
			fs.StringVar(&f.length, "for", "", "how long the ticket runs: 30m, 4h, 7d, at most 7 days")
			fs.StringVar(&f.start, "start", "", "when the ticket starts, as 2026-12-18T14:00:00Z (default: now)")
			fs.StringVar(&f.reason, "reason", "", "why, in 1 to 200 printable ASCII characters, signed into the ticket; bunkhouse access shows it")
			fs.StringVar(&f.cosignID, "cosign", "", "add your signature to the ticket with this approval id, and change nothing else")
			fs.StringVar(&f.revokes, "revoke", "", "revoke the ticket with this approval id: write it to approvals/revoked and sign")
			fs.StringVar(&f.dir, "dir", "", "the policy directory with the change (default: the current directory, or the one init set up)")
			fs.StringVar(&f.baseRef, "base-ref", "", "the Git ref of the accepted policy (default: the policy repository's default branch, as last fetched)")
			fs.StringVar(&f.base, "base", "", "the accepted policy as you last obtained it, as a directory, in place of Git")
			fs.Var(&f.earlier, "earlier", "with --base: an earlier accepted state (a directory); may be repeated")
			fs.StringVar(&f.anchor, "anchor", "", "the anchor to trust, in place of BUNKHOUSE_ANCHOR and the configuration file")
			fs.StringVar(&f.key, "key", "", "your signing key, as ssh-keygen -f takes it (default: the one init used)")
			fs.BoolVar(&f.yes, "yes", false, "sign without asking")
			fs.BoolVar(&f.writeOnly, "write-only", false, "only write the files: commit nothing, push nothing")
			fs.Func("pr", "approve the request in pull request `NUMBER`, or with --cosign co-sign a ticket on its branch: in a temporary copy of its branch, pushing the ticket to it (GitHub only)", func(s string) error {
				n, err := strconv.Atoi(s)
				if err != nil || n <= 0 {
					return errors.New("not a pull request's number")
				}
				f.pr = n
				return nil
			})
			fs.BoolVar(&f.deny, "deny", false, "with --pr: turn the request down, closing the pull request with a comment, and sign nothing")
			pos, err := parseInterspersed(fs, args)
			if err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return cli.ExitOK
				}
				return cli.ExitUsage
			}
			if msg := f.usageProblem(pos); msg != "" {
				fmt.Fprintf(env.Stderr, "%s: %s\nRun '%s -h' for the options.\n", env.Prog, msg, env.Prog)
				return cli.ExitUsage
			}
			defaults := d.defaults
			if f.pr != 0 {
				if f.deny {
					return runDecline(ctx, env, d, f)
				}
				if d.requestCopy == nil {
					fmt.Fprintf(env.Stderr, "%s: --pr needs the policy's host, and none is set up here: check the branch out and run bunkhouse approve there\n", env.Prog)
					return cli.ExitUsage
				}
				defaults = func(ctx context.Context, env *cli.Env, _ string) (SignDefaults, error) {
					return f.prDefaults(ctx, env, d)
				}
			}
			store, err := d.store()
			if err != nil {
				return failf(env, "%v", err)
			}
			if defaults != nil {
				def, err := defaults(ctx, env, f.dir)
				if err != nil {
					if def.Cleanup != nil {
						def.Cleanup()
					}
					if errors.As(err, new(UsageError)) {
						fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
						return cli.ExitUsage
					}
					return failf(env, "%v", err)
				}
				if def.Cleanup != nil {
					defer def.Cleanup()
				}
				if f.dir == "" {
					f.dir = def.Dir
				}
				if f.key == "" {
					f.key = def.Key
				}
				if f.base == "" && f.baseRef == "" {
					f.baseRef = def.BaseRef
				}
			}
			if f.dir == "" {
				f.dir = "."
			}
			if f.key == "" {
				fmt.Fprintf(env.Stderr, "%s: --key is required: the key you sign with\n", env.Prog)
				return cli.ExitUsage
			}
			if f.writeOnly {
				d.finisher = printFinisher{}
			}
			if f.revokes != "" {
				return runRevoke(ctx, env, d, store, f)
			}
			return runApprove(ctx, env, d, store, f)
		},
	}
}

// parseInterspersed parses args with fs, allowing arguments between the
// options, and returns the arguments.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos, args = append(pos, args[0]), args[1:]
	}
}

// usageProblem says what is wrong with the command line, or "".
func (f *approveFlags) usageProblem(pos []string) string {
	if f.pr != 0 {
		return f.prUsageProblem(pos)
	}
	if f.deny {
		return "--deny turns down the request in a pull request: give --pr NUMBER"
	}
	switch {
	case f.base != "" && f.baseRef != "":
		return "--base and --base-ref are two places for the accepted policy; give one"
	case len(f.earlier) > 0 && f.base == "":
		return "--earlier goes with --base; Git holds the earlier states"
	case f.cosignID != "" && f.revokes != "":
		return "--cosign and --revoke are two commands; give one"
	}
	if f.cosignID != "" || f.revokes != "" {
		if len(pos) > 0 || f.tag != "" || f.host != "" || f.length != "" || f.start != "" || f.reason != "" {
			return "--cosign and --revoke take the approval id and none of the options of a new ticket"
		}
		id := f.cosignID + f.revokes
		if err := signing.ValidApprovalID(id); err != nil {
			return fmt.Sprintf("%q is not an approval id: apr- and 26 characters of 0-9 and a-z without i, l, o and u", id)
		}
		return ""
	}
	switch {
	case len(pos) != 1:
		return "give the admin account, once: USER or USER-admin"
	case (f.tag == "") == (f.host == ""):
		return "give the target: --tag TAG or --host NAME, one of them"
	case f.length == "":
		return "--for is required: how long the ticket runs"
	case f.reason == "":
		return "--reason is required: why the access is needed"
	}
	f.tag = strings.TrimPrefix(f.tag, "tag:")
	f.account = pos[0]
	if !strings.HasSuffix(f.account, adminSuffix) {
		f.account += adminSuffix
	}
	return ""
}

// approval is one run of approve, once the base is verified and the change
// loaded and checked.
type approval struct {
	env    *cli.Env
	d      deps
	f      approveFlags
	signer signer.Signer
	base   *base
	change *proposed

	// basePolicy is the base's files, loaded: its tickets and revoked
	// lines.
	basePolicy *load.Policy

	// work is the change's signed state: the head and the snapshot the
	// ticket is signed under.
	work *working

	// request is the request that approve --pr signs a ticket for, with
	// requestNote, what fromRequest said about it; nil otherwise.
	request     *load.Request
	requestNote string

	now int64
}

// runApprove signs a new ticket, or co-signs one. Like sign, it works from
// the base: it refuses an old base and verifies the base's chain and
// snapshot from the anchor (C1, "What bunkhouse sign and bunkhouse approve
// do"). It takes the head and the snapshot from the change when they are the
// base's or signed on top of it (checkWorking): C2's "bunkhouse approve sets
// admins_head to the hash of the head and min_policy_serial to the current
// policy_serial", where a change that adds an admin account, signs and
// approves (C1, "people/admin-keys/") names the head and the snapshot it
// signed.
//
// It runs the blocking checks, as sign does.
func runApprove(ctx context.Context, env *cli.Env, d deps, store anchors.Store, f approveFlags) int {
	configured, err := store.Configured(f.anchor, d.getenv(anchors.EnvAnchor))
	if err != nil {
		return failf(env, "%v", err)
	}
	now := d.now()
	baseSrc, earlier, closeBase, err := openBase(ctx, env, f.signFlags)
	if err != nil {
		return failf(env, "the base: %v", err)
	}
	defer closeBase()
	b, err := verifyBase(baseSrc, earlier, store, configured, now.Unix())
	if err != nil {
		return failf(env, "%v", err)
	}
	dirSrc, closeDir, err := openState(f.dir)
	if err != nil {
		return failf(env, "the change: %v", err)
	}
	defer closeDir()
	// The checks are made with the lines that sign appends to retired-ids,
	// as sign makes them: a change that needs them is not signed yet, and
	// checkWorking says so.
	change, err := loadProposed(dirSrc, now, true)
	if err != nil {
		return failf(env, "%v", err)
	}
	if org := change.policy.Admins.OrgID.V; org != b.head.OrgID {
		return failf(env, "admins.yaml in %s is of %s, and the base is %s", f.dir, org, b.head.OrgID)
	}
	if err := change.againstBase(baseSrc); err != nil {
		return failf(env, "%v", err)
	}
	files, err := readSigned(dirSrc)
	if err != nil {
		return failf(env, "the change: %v", err)
	}
	w, err := checkWorking(b, files, change.policy, now.Unix())
	if err != nil {
		return failf(env, "the change's signed files: %v", err)
	}
	basePolicy, _ := load.Load(baseSrc)
	s, err := d.newSigner(f.key, env)
	if err != nil {
		return failf(env, "--key %s: %v", f.key, err)
	}
	a := &approval{env: env, d: d, f: f, signer: s, base: b, change: change, basePolicy: basePolicy, work: w, now: now.Unix()}
	if f.requestFile != "" {
		q, err := requestIn(change.policy, f.requestFile)
		if err != nil {
			return failf(env, "%v", err)
		}
		a.request, a.requestNote = q, a.f.fromRequest(*q, now)
	}
	// The change is read. Let go of the directory before asking, as sign
	// does: approve --pr removes its copy as soon as it is interrupted at
	// the question, and on Windows a directory held open can't be removed.
	closeDir()
	if a.f.cosignID != "" {
		return a.cosign(ctx)
	}
	return a.issue(ctx)
}

// issue signs a new ticket.
func (a *approval) issue(ctx context.Context) int {
	env, f, s, head := a.env, &a.f, a.work.snapshot, a.work.head
	acct := accountNamed(s, f.account)
	if acct == nil {
		return failf(env, "%s is not an admin account of snapshot %d: add people/admin-keys/%s.pub and sign the change first",
			f.account, s.PolicySerial, strings.TrimSuffix(f.account, adminSuffix))
	}
	if err := ownersActive(a.change.policy, []string{f.account}); err != nil {
		return failf(env, "%v, and a host honours a ticket only for an account with an active owner", err)
	}
	var target signing.TicketTarget
	if f.tag != "" {
		target.Tag = f.tag
	} else {
		i := slices.IndexFunc(s.Hosts, func(h signing.SnapshotHost) bool { return h.Name == f.host })
		if i < 0 {
			return failf(env, "--host %s: no machine of that name is in the signed host list of snapshot %d", f.host, s.PolicySerial)
		}
		target.HostKey = s.Hosts[i].HostKey
	}
	if err := checkTarget(target, s); err != nil {
		return failf(env, "%v", err)
	}
	length, err := parseLength(f.length)
	if err != nil {
		return failf(env, "--for %s: %v", f.length, err)
	}
	if length > signing.MaxTicketDuration {
		return failf(env, "--for %s: a ticket runs at most 7 days (604800 seconds), and this is %d seconds", f.length, length)
	}
	start := a.now
	if f.start != "" {
		t, err := time.Parse(time.RFC3339, f.start)
		if err != nil {
			return failf(env, "--start %s: not a time such as 2026-12-18T14:00:00Z", f.start)
		}
		if t.Unix() < a.now {
			return failf(env, "--start %s is in the past: a ticket starts now or later", f.start)
		}
		start = t.Unix()
	}
	if err := roomForTicket(a.change.policy, a.now); err != nil {
		return failf(env, "%v", err)
	}
	id, err := a.newID()
	if err != nil {
		return failf(env, "%v", err)
	}
	t := &signing.Ticket{
		OrgID:           head.OrgID,
		Epoch:           head.Epoch,
		AdminsHead:      head.Hash,
		ApprovalID:      id,
		Account:         acct.Name,
		UID:             acct.UID,
		Target:          target,
		MinPolicySerial: s.PolicySerial,
		IssuedAt:        start,
		ExpiresAt:       start + length,
		Reason:          f.reason,
	}
	payload, err := t.Payload()
	if err != nil {
		return failf(env, "the ticket: %v", err)
	}
	admin := adminOf(head.AdminsRecord, a.signer.Key())
	if admin == "" {
		return failf(env, "the key %s is not a signing key of any admin of admins record version %d", keyName(a.signer.Key()), head.Version)
	}
	if a.request != nil {
		a.describeRequest(a.request, target)
	}
	a.describe(t, "What you are about to sign: a new approval ticket.")
	fmt.Fprintf(env.Stdout, "\nYou sign ticket %s as %s.\n", id, admin)
	if !confirm(env, f.yes) {
		return failf(env, "nothing was signed")
	}
	sig, err := signAs(ctx, a.signer, admin, signing.TicketDomain, payload)
	if err != nil {
		return failf(env, "signing ticket %s: %v", id, err)
	}
	e := signing.Envelope{Payload: payload, Signatures: []signing.AdminSignature{sig}}
	summary := fmt.Sprintf("approve %s for %s on %s", id, t.Account, targetWords(t.Target, s))
	if a.request != nil {
		summary += ", as " + a.request.ID + " asked"
	}
	return a.write(ctx, t, e, summary)
}

// cosign adds the key's signature to a ticket of the change. PLAN reading 2:
// it verifies the file against the change's head, shows it, adds one
// signature and changes no other byte, as sign's co-signing does.
//
// Only a ticket that is new in the change is co-signed: C1, "A file in
// approvals/ is never edited", once it is accepted.
func (a *approval) cosign(ctx context.Context) int {
	env, id, s, head := a.env, a.f.cosignID, a.work.snapshot, a.work.head
	path := ticketFile(id)
	if a.basePolicy.Has(path) {
		return failf(env, "%s is in the accepted policy, and a file in approvals/ is never edited (C1): approve again, for a new ticket", path)
	}
	i := slices.IndexFunc(a.change.policy.Tickets, func(tf load.TicketFile) bool { return tf.ID == id })
	if i < 0 || a.change.policy.Tickets[i].Ticket == nil {
		return failf(env, "%s: no ticket file of that name in %s", path, a.f.dir)
	}
	tf := a.change.policy.Tickets[i]
	t := tf.Ticket
	if payload, err := t.Payload(); err != nil || string(payload) != string(tf.Envelope.Payload) {
		return failf(env, "%s: the ticket is not in canonical form, and a tool signs only canonical bytes (C2, Value rules)", path)
	}
	switch {
	case t.OrgID != head.OrgID || t.Epoch != head.Epoch:
		return failf(env, "%s is of %s, epoch %d, and the change's head of %s, epoch %d", path, t.OrgID, t.Epoch, head.OrgID, head.Epoch)
	case t.AdminsHead != head.Hash:
		return failf(env, "%s names the admins record %s, and the change's head is version %d (%s): no host would honour it, so approve again", path, t.AdminsHead, head.Version, head.Hash)
	case t.MinPolicySerial > s.PolicySerial:
		return failf(env, "%s asks for snapshot %d or later, and the change's snapshot is %d", path, t.MinPolicySerial, s.PolicySerial)
	case t.ExpiresAt <= a.now:
		return failf(env, "%s expired at %s", path, timestamp(t.ExpiresAt))
	case slices.Contains(s.RevokedApprovals, id) || slices.ContainsFunc(a.change.policy.Revoked, func(v load.Value[string]) bool { return v.V == id }):
		return failf(env, "%s is revoked", path)
	}
	if acct := accountNamed(s, t.Account); acct == nil || acct.UID != t.UID {
		return failf(env, "%s names %s with uid %d, and snapshot %d has no such admin account", path, t.Account, t.UID, s.PolicySerial)
	}
	if err := checkTarget(t.Target, s); err != nil {
		return failf(env, "%s: %v", path, err)
	}
	tl, err := tally(tf.Envelope.Payload, signing.TicketDomain, tf.Envelope.Signatures, head.AdminsRecord, head.Quorum.Approval)
	if err == nil && len(tl.Ignored) > 0 {
		err = tl.Ignored[0].Err
	}
	if err != nil {
		return failf(env, "%s: its signatures do not verify under admins record version %d: %v", path, head.Version, err)
	}
	admin := adminOf(head.AdminsRecord, a.signer.Key())
	if admin == "" {
		return failf(env, "the key %s is not a signing key of any admin of admins record version %d", keyName(a.signer.Key()), head.Version)
	}
	if slices.Contains(tl.Signers, admin) {
		fmt.Fprintf(env.Stdout, "You have signed ticket %s already, as %s.\n", id, admin)
		return a.report(t, tf.Envelope)
	}
	a.describe(t, "What you are about to co-sign: an approval ticket of the change.")
	fmt.Fprintf(env.Stdout, "\nSigned so far by: %s.\nYou sign ticket %s as %s.\n", strings.Join(tl.Signers, ", "), id, admin)
	if !confirm(env, a.f.yes) {
		return failf(env, "nothing was signed")
	}
	sig, err := signAs(ctx, a.signer, admin, signing.TicketDomain, tf.Envelope.Payload)
	if err != nil {
		return failf(env, "signing ticket %s: %v", id, err)
	}
	e := signing.Envelope{Payload: tf.Envelope.Payload, Signatures: withSignature(tf.Envelope.Signatures, sig)}
	return a.write(ctx, t, e, fmt.Sprintf("co-sign %s", id))
}

// checkTarget fails unless target names a protected tag of s, or the host
// key of a host of s that carries a protected tag. C2, rule 6: "The host is
// a protected host, and target names one of its signed tags or its own
// host_key." A ticket that no host could honour is not signed.
func checkTarget(target signing.TicketTarget, s *signing.Snapshot) error {
	if target.Tag != "" {
		i := slices.IndexFunc(s.Tags, func(t signing.SnapshotTag) bool { return t.Name == target.Tag })
		switch {
		case i < 0:
			return fmt.Errorf("the tag %s is not a tag of snapshot %d", target.Tag, s.PolicySerial)
		case s.Tags[i].Kind != signing.Protected:
			return fmt.Errorf("the tag %s is %s, and a ticket names a protected tag: on a delegated tag sudo is unsigned (machines/%s.yaml)", target.Tag, s.Tags[i].Kind, target.Tag)
		}
		return nil
	}
	h := hostWithKey(s, target.HostKey)
	if h == nil {
		return fmt.Errorf("no host of snapshot %d has the host key %s", s.PolicySerial, hostKey(target.HostKey))
	}
	for _, name := range h.Tags {
		for _, t := range s.Tags {
			if t.Name == name && t.Kind == signing.Protected {
				return nil
			}
		}
	}
	return fmt.Errorf("the host %s carries no protected tag, and a ticket names a protected host", h.Name)
}

// maxLiveTickets is C1's limit on "Tickets in approvals/ that have not
// expired: at most 256", which check 15 enforces.
const maxLiveTickets = 256

// roomForTicket fails when p already holds as many tickets that have not
// expired at now as C1 allows, so that approve never writes a change that
// fails check 15.
func roomForTicket(p *load.Policy, now int64) error {
	live := 0
	for _, tf := range p.Tickets {
		if tf.Ticket != nil && tf.Ticket.ExpiresAt > now {
			live++
		}
	}
	if live >= maxLiveTickets {
		return fmt.Errorf("approvals/ holds %d tickets that have not expired, the most C1 allows: delete expired or revoked ones, or wait", live)
	}
	return nil
}

// lengthForm is a duration as C1 writes one: "a whole number and one unit,
// m for minutes, h for hours or d for days".
var lengthForm = regexp.MustCompile(`^([1-9][0-9]{0,5})([mhd])$`)

// parseLength reads --for: a duration as C1 writes one, or as Go writes one
// (90m, 4h30m, 604801s), in whole seconds.
func parseLength(s string) (int64, error) {
	if m := lengthForm.FindStringSubmatch(s); m != nil {
		var n int64
		for _, c := range m[1] {
			n = n*10 + int64(c-'0')
		}
		return n * map[string]int64{"m": 60, "h": 3600, "d": 86400}[m[2]], nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 || d%time.Second != 0 {
		return 0, errors.New("not a duration such as 30m, 4h or 7d")
	}
	return int64(d / time.Second), nil
}

// approvalAlphabet is Crockford's base32 in small letters: C2's
// [0-9a-hjkmnp-tv-z].
const approvalAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

// newID draws an approval id at random: apr- and 26 characters. C2: "An
// approval_id never repeats. bunkhouse approve draws each ID at random". An
// id that a ticket file or a line of approvals/revoked has already, in the
// change or at the base, is refused (C1, "An approval_id never repeats").
func (a *approval) newID() (string, error) {
	var raw [26]byte
	if _, err := io.ReadFull(a.d.random, raw[:]); err != nil {
		return "", fmt.Errorf("drawing an approval id: %w", err)
	}
	id := []byte("apr-")
	for _, b := range raw {
		id = append(id, approvalAlphabet[b%32])
	}
	s := string(id)
	for _, p := range []*load.Policy{a.change.policy, a.basePolicy} {
		if p.Has(ticketFile(s)) || slices.ContainsFunc(p.Revoked, func(v load.Value[string]) bool { return v.V == s }) {
			return "", fmt.Errorf("the approval id drawn, %s, is taken already: run approve again", s)
		}
	}
	return s, nil
}

// describe shows the ticket in plain words, with the three quorums and what
// is still outstanding for removed people. C2: "Before it asks for a touch,
// bunkhouse approve shows the three quorums and what is still outstanding
// for removed people (C1), as bunkhouse sign does."
func (a *approval) describe(t *signing.Ticket, title string) {
	s, head := a.work.snapshot, a.work.head
	p := &printer{w: a.env.Stdout}
	p.line("%s", title)
	p.section("Ticket %s, under admins record version %d", t.ApprovalID, head.Version)
	where := "the host " + targetWords(t.Target, s)
	if t.Target.Tag != "" {
		where = fmt.Sprintf("every machine with the protected tag %s, now %s, and any that gets the tag while the ticket runs", t.Target.Tag, hostNames(hostsWithTag(s, t.Target.Tag)))
	}
	p.item("%s (uid %d) is active, with root, on %s", t.Account, t.UID, where)
	p.item("from %s to %s (%s)", timestamp(t.IssuedAt), timestamp(t.ExpiresAt), duration(t.ExpiresAt-t.IssuedAt))
	p.item("reason: %s", t.Reason)
	if acct := accountNamed(s, t.Account); acct != nil {
		p.item("with the keys the snapshot gives %s while it runs: now %s; a key added later is covered too (L14)", t.Account, keyList(acct.Keys))
	}
	p.item("hosts honour it once they hold snapshot %d or later, and until it expires or is revoked (bunkhouse approve --revoke %s)", t.MinPolicySerial, t.ApprovalID)
	describeQuorums(p, head.AdminsRecord)
	describeOutstanding(p, a.change.outstanding)
}

// write writes the ticket's file, says where the ticket stands against
// quorum.approval, and finishes the job.
func (a *approval) write(ctx context.Context, t *signing.Ticket, e signing.Envelope, summary string) int {
	file, err := signed.WriteTicket(e)
	if err != nil {
		return failf(a.env, "%v", err)
	}
	written, err := writeFiles(a.f.dir, map[string][]byte{ticketFile(t.ApprovalID): file})
	if err != nil {
		return failf(a.env, "writing the ticket: %v", err)
	}
	if written, err = a.withoutRequest(written); err != nil {
		return failf(a.env, "%v", err)
	}
	if code := a.report(t, e); code != cli.ExitOK {
		return code
	}
	if err := a.d.finisher.Finish(ctx, a.env, a.f.dir, written, summary); err != nil {
		return failf(a.env, "%v", err)
	}
	return cli.ExitOK
}

// report says whether the ticket has reached quorum.approval under the head,
// and what is missing.
func (a *approval) report(t *signing.Ticket, e signing.Envelope) int {
	env, head := a.env, a.work.head
	tl, err := tally(e.Payload, signing.TicketDomain, e.Signatures, head.AdminsRecord, head.Quorum.Approval)
	if err != nil {
		return failf(env, "ticket %s: %v", t.ApprovalID, err)
	}
	fmt.Fprintf(env.Stdout, "Ticket %s: %d of the %d admins it needs (quorum.approval) have signed.\n", t.ApprovalID, len(tl.Signers), tl.Quorum)
	if !tl.Reached() {
		fmt.Fprintf(env.Stdout, "  It waits for a co-signer among: %s.\n", missing(tl, head.AdminsRecord))
		if a.f.pr != 0 {
			fmt.Fprintf(env.Stdout, "A co-signer runs: bunkhouse approve --cosign %s --pr %d\n", t.ApprovalID, a.f.pr)
		} else {
			fmt.Fprintf(env.Stdout, "A co-signer runs, in a copy of this change: bunkhouse approve --cosign %s --key <their key>\n", t.ApprovalID)
		}
		fmt.Fprintf(env.Stdout, "Until then bunkhouse build leaves it out of the bundle, and no host honours it.\n")
		return cli.ExitOK
	}
	fmt.Fprintf(env.Stdout, "Once the change is accepted, bunkhouse build carries it in the bundle until it expires at %s.\n", timestamp(t.ExpiresAt))
	return cli.ExitOK
}

// runRevoke writes id as a line of approvals/revoked, kept sorted, and then
// signs the change as bunkhouse sign does. C2, Revoking: "bunkhouse approve
// --revoke writes the ticket's ID as a line of approvals/revoked. An admin
// then signs, and the snapshot carries it." When the signing does not
// happen, the file is put back as it was.
func runRevoke(ctx context.Context, env *cli.Env, d deps, store anchors.Store, f approveFlags) int {
	id := f.revokes
	path := filepath.Join(f.dir, filepath.FromSlash(revokedFile))
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return failf(env, "%v", err)
	}
	exists := err == nil
	var lines []string
	for line := range strings.SplitSeq(string(old), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	changed := !slices.Contains(lines, id)
	if changed {
		lines = append(lines, id)
		slices.Sort(lines)
		if _, err := writeFiles(f.dir, map[string][]byte{revokedFile: []byte(strings.Join(lines, "\n") + "\n")}); err != nil {
			return failf(env, "writing %s: %v", revokedFile, err)
		}
		fmt.Fprintf(env.Stdout, "Wrote %s as a line of %s. It is signed now, as bunkhouse sign does, so that the snapshot carries it.\n", id, revokedFile)
	} else {
		fmt.Fprintf(env.Stdout, "%s is a line of %s already. It is signed now, as bunkhouse sign does.\n", id, revokedFile)
	}
	if _, err := os.Stat(filepath.Join(f.dir, filepath.FromSlash(ticketFile(id)))); err != nil {
		fmt.Fprintf(env.Stdout, "No file in approvals/ has this id; it is revoked all the same, for anyone who kept a copy of the ticket.\n")
	}
	d.finisher = alsoWrote{Finisher: d.finisher, file: revokedFile, what: "revoke " + id}
	code := runSign(ctx, env, d, store, f.signFlags)
	if code != cli.ExitOK && changed {
		if exists {
			_, err = writeFiles(f.dir, map[string][]byte{revokedFile: old})
		} else {
			err = os.Remove(path)
		}
		if err != nil {
			fmt.Fprintf(env.Stderr, "%s: putting back %s: %v\n", env.Prog, revokedFile, err)
		}
	}
	return code
}

// alsoWrote is a Finisher that adds a file the command wrote before it
// signed to the files sign wrote.
type alsoWrote struct {
	Finisher
	file, what string
}

func (a alsoWrote) Finish(ctx context.Context, env *cli.Env, dir string, files []string, summary string) error {
	if !slices.Contains(files, a.file) {
		files = append([]string{a.file}, files...)
		slices.Sort(files)
	}
	return a.Finisher.Finish(ctx, env, dir, files, a.what+"; "+summary)
}
