package author

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/build/history/githistory"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/termfmt"
)

const signUsage = `usage: bunkhouse sign [--key KEY] [--dir DIR] [--base-ref REF | --base DIR] [options]
       bunkhouse sign --pr NUMBER [--cosign] [--key KEY] [options]
       bunkhouse sign --trust-anchor ANCHOR
       bunkhouse sign --show-anchors [--anchor ANCHOR]

Signs the change in --dir against the accepted policy: derives the signed
objects from the files, shows what changes in plain words, asks, and writes
admins.chain.json and privileged.sig.json. With --cosign it adds your
signature to what another admin signed, after checking it is what the files
give. With --reinstate it reinstates the admin account of a person who is
active in the files: its since becomes the new snapshot's number, which ends
every hold on it.

The accepted policy is read from Git, as bunkhouse build reads it: the
commit REF names, and the accepted states before it on its first-parent
line. REF is the default branch of the policy repository unless --base-ref
names another; --base reads it from a directory instead.

Then it finishes the job: it commits the change, and pushes it or opens a
pull request where the policy repository takes changes that way.
--write-only only writes the files.

--pr signs pull request NUMBER of the policy repository without checking
its branch out: it fetches the branch into a temporary copy, signs there
against the branch it goes into, and pushes the signature to the pull
request's branch. Your own working copy is left as it is. It refuses a
pull request that is closed, comes from a fork, or goes into another
branch than the accepted policy's, and pushes nothing when the branch
moved while it ran. GitHub only: elsewhere, check the branch out and run
bunkhouse sign there.

When the change adds a second admin to a team of one and leaves changing
the admins to one signature, sign asks whether both admins must sign
changes to the admins, yes by default. Yes sets quorum.admins to 2 in
admins.yaml, in the same change. Then a lost key is replaced with your
backup key and the other admin's signature, so each admin should register
a backup key. --require-both answers for a script, and --yes takes the
default.

--trust-anchor replaces the tools' memory with an anchor that came from
outside the policy directory: the builder's, or another admin's. It is the
way out when the published policy is not built on what the tools remember.

Options:
`

// signFlags are the options of bunkhouse sign.
type signFlags struct {
	dir, base, baseRef, anchor, key, trust string
	earlier, reinstate                     multiFlag
	cosign, bump, yes, show, writeOnly     bool
	pr                                     int
	requireBoth                            optBool
}

// SignDefaults are what the sign command takes when its command line does
// not say: the policy directory, the Git ref of the accepted policy and the
// signing key. Any may be empty. Cleanup, when set, runs once sign is done.
type SignDefaults struct {
	Dir, BaseRef, Key string
	Cleanup           func()
}

// SignConfig is what a caller of the sign command supplies.
type SignConfig struct {
	// Finisher finishes the job once the signed files are written. Nil
	// prints what to commit.
	Finisher Finisher

	// Defaults fills in what the command line leaves out. dir is --dir,
	// or "" when it was not given. Nil leaves them all out.
	Defaults func(ctx context.Context, env *cli.Env, dir string) (SignDefaults, error)

	// Signer, when set, makes the signer in place of ssh-keygen: tests.
	Signer func(path string) (signer.Signer, error)

	// PullRequest, for --pr, makes a working copy of pull request number
	// to sign in, and returns it as Dir, the ref of the branch it goes
	// into as BaseRef, the signing key, and Cleanup, which removes the
	// copy. A UsageError ends sign with cli.ExitUsage. Nil refuses --pr.
	PullRequest func(ctx context.Context, env *cli.Env, number int) (SignDefaults, error)
}

// UsageError is an error that is the command line's: sign says it and exits
// with cli.ExitUsage.
type UsageError struct{ Err error }

func (e UsageError) Error() string { return e.Err.Error() }
func (e UsageError) Unwrap() error { return e.Err }

// SignCommand returns the bunkhouse sign command with c.
func SignCommand(c SignConfig) cli.Command {
	d := osDeps()
	if c.Finisher != nil {
		d.finisher = c.Finisher
	}
	if c.Signer != nil {
		d.newSigner = func(path string, _ *cli.Env) (signer.Signer, error) { return c.Signer(path) }
	}
	d.defaults = c.Defaults
	d.pullRequest = c.PullRequest
	return signCommand(d)
}

// SignRequest is a signing that another command asks for, on a change it
// has written: bunkhouse machine accept.
type SignRequest struct {
	// Dir is the policy directory with the change; BaseRef the Git ref of
	// the accepted policy.
	Dir, BaseRef string

	// Key is the signing key, as ssh-keygen -f takes it, and Signer, when
	// not nil, signs in place of ssh-keygen.
	Key    string
	Signer signer.Signer

	// Yes signs without asking.
	Yes bool

	// Finisher gets the files sign wrote.
	Finisher Finisher
}

// SignChange runs bunkhouse sign as r says, writing to env, and returns its
// exit code.
func SignChange(ctx context.Context, env *cli.Env, r SignRequest) int {
	d := osDeps()
	if r.Finisher != nil {
		d.finisher = r.Finisher
	}
	if r.Signer != nil {
		d.newSigner = func(string, *cli.Env) (signer.Signer, error) { return r.Signer, nil }
	}
	store, err := d.store()
	if err != nil {
		return failf(env, "%v", err)
	}
	return runSign(ctx, env, d, store, signFlags{dir: r.Dir, baseRef: r.BaseRef, key: r.Key, yes: r.Yes})
}

func signCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "sign",
		Summary: "Sign the privileged policy snapshot and admins changes.",
		Run: func(ctx context.Context, env *cli.Env, args []string) int {
			var f signFlags
			fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
			fs.SetOutput(env.Stderr)
			fs.Usage = func() {
				fmt.Fprint(env.Stderr, signUsage)
				fs.PrintDefaults()
			}
			fs.StringVar(&f.dir, "dir", "", "the policy directory with the proposed change, where the signed files are written (default: the current directory, or the one init set up)")
			fs.StringVar(&f.baseRef, "base-ref", "", "the Git ref of the accepted policy (default: the policy repository's default branch, as last fetched)")
			fs.StringVar(&f.base, "base", "", "the accepted policy as you last obtained it, as a directory, in place of Git")
			fs.Var(&f.earlier, "earlier", "with --base: an earlier accepted state (a directory), to find the snapshots between the anchor and the base; may be repeated")
			fs.StringVar(&f.anchor, "anchor", "", "the anchor to trust, in place of BUNKHOUSE_ANCHOR and the configuration file")
			fs.StringVar(&f.key, "key", "", "your signing key, as ssh-keygen -f takes it: a key file, or a .pub whose private half is in an agent or a security key (default: the one init used)")
			fs.BoolVar(&f.cosign, "cosign", false, "add your signature to what is already signed, and change nothing else")
			fs.BoolVar(&f.bump, "bump", false, "sign the next snapshot even though nothing changed, to put an abandoned signed change behind the accepted policy")
			fs.Var(&f.reinstate, "reinstate", "reinstate the admin account of this person (USER or USER-admin): its since becomes the new snapshot's number, which ends every hold on it; may be repeated")
			fs.BoolVar(&f.yes, "yes", false, "sign without asking")
			fs.Var(&f.requireBoth, "require-both", "when the change adds a second admin: require both to sign changes to the admins, quorum.admins 2 (true), or keep it at 1 (false) (default: ask, and true with --yes)")
			fs.BoolVar(&f.writeOnly, "write-only", false, "only write the signed files: commit nothing, push nothing")
			fs.StringVar(&f.trust, "trust-anchor", "", "replace the tools' memory with this anchor, and do nothing else")
			fs.BoolVar(&f.show, "show-anchors", false, "print the configured anchor and what the tools remember, and do nothing else")
			fs.Func("pr", "sign pull request `NUMBER` of the policy repository: fetch its branch into a temporary copy, sign there and push the signature to it (GitHub only)", func(s string) error {
				n, err := strconv.Atoi(s)
				if err != nil || n <= 0 {
					return errors.New("not a pull request's number")
				}
				f.pr = n
				return nil
			})
			if err := fs.Parse(args); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return cli.ExitOK
				}
				return cli.ExitUsage
			}
			if fs.NArg() > 0 {
				fmt.Fprintf(env.Stderr, "%s: unexpected argument %q\n", env.Prog, fs.Arg(0))
				return cli.ExitUsage
			}
			store, err := d.store()
			if err != nil {
				return failf(env, "%v", err)
			}
			switch {
			case f.pr != 0 && (f.dir != "" || f.base != "" || f.baseRef != "" || len(f.earlier) > 0 || f.writeOnly || f.trust != "" || f.show):
				fmt.Fprintf(env.Stderr, "%s: --pr signs the pull request's branch in a copy of its own, against the branch it goes into: it takes no --dir, --base, --base-ref, --earlier, --write-only, --trust-anchor or --show-anchors\n", env.Prog)
				return cli.ExitUsage
			case f.trust != "":
				return trustAnchor(env, store, f.trust)
			case f.show:
				return showAnchors(env, store, f.anchor, d.getenv(anchors.EnvAnchor))
			case f.cosign && f.bump:
				fmt.Fprintf(env.Stderr, "%s: --bump authors a snapshot and --cosign signs one that exists; give one\n", env.Prog)
				return cli.ExitUsage
			case f.cosign && len(f.reinstate) > 0:
				fmt.Fprintf(env.Stderr, "%s: --reinstate authors a snapshot and --cosign signs one that exists; give one\n", env.Prog)
				return cli.ExitUsage
			case f.base != "" && f.baseRef != "":
				fmt.Fprintf(env.Stderr, "%s: --base and --base-ref are two places for the accepted policy; give one\n", env.Prog)
				return cli.ExitUsage
			case len(f.earlier) > 0 && f.base == "":
				fmt.Fprintf(env.Stderr, "%s: --earlier goes with --base; Git holds the earlier states\n", env.Prog)
				return cli.ExitUsage
			}
			defaults := d.defaults
			if f.pr != 0 {
				if d.pullRequest == nil {
					fmt.Fprintf(env.Stderr, "%s: --pr needs the policy's host, and none is set up here: check the branch out and run bunkhouse sign there\n", env.Prog)
					return cli.ExitUsage
				}
				defaults = func(ctx context.Context, env *cli.Env, _ string) (SignDefaults, error) {
					return d.pullRequest(ctx, env, f.pr)
				}
			}
			if defaults != nil {
				def, err := defaults(ctx, env, f.dir)
				if def.Cleanup != nil {
					defer def.Cleanup()
				}
				if err != nil {
					if errors.As(err, new(UsageError)) {
						fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
						return cli.ExitUsage
					}
					return failf(env, "%v", err)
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
			return runSign(ctx, env, d, store, f)
		},
	}
}

// session is one run of sign, once the base is verified and the change
// loaded.
type session struct {
	env    *cli.Env
	d      deps
	f      signFlags
	signer signer.Signer
	base   *base
	change *proposed
	now    int64

	// emptyRevoked is set when sign writes a new admins record and
	// approvals/revoked has lines: it writes the file empty (C1).
	emptyRevoked bool

	// adminsYAML is admins.yaml as read, when the change adds a second
	// admin and leaves quorum.admins at 1 (secondAdmin); adminsFile is the
	// admins.yaml sign writes, with quorum.admins raised, or nil.
	adminsYAML, adminsFile []byte
}

func runSign(ctx context.Context, env *cli.Env, d deps, store anchors.Store, f signFlags) int {
	configured, err := store.Configured(f.anchor, d.getenv(anchors.EnvAnchor))
	if err != nil {
		return failf(env, "%v", err)
	}
	now := d.now()
	baseSrc, earlier, closeBase, err := openBase(ctx, env, f)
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
	change, err := loadProposed(dirSrc, now, !f.cosign)
	if err != nil {
		return failf(env, "%v", err)
	}
	if org := change.policy.Admins.OrgID.V; org != b.head.OrgID {
		return failf(env, "admins.yaml in %s is of %s, and the base is %s", f.dir, org, b.head.OrgID)
	}
	if err := change.againstBase(baseSrc); err != nil {
		return failf(env, "%v", err)
	}
	s, err := d.newSigner(f.key, env)
	if err != nil {
		return failf(env, "--key %s: %v", f.key, err)
	}
	sess := &session{env: env, d: d, f: f, signer: s, base: b, change: change, now: now.Unix()}
	var files signedFiles
	if f.cosign {
		if files, err = readSigned(dirSrc); err != nil {
			return failf(env, "the change: %v", err)
		}
	} else if secondAdmin(b, change.policy) {
		if sess.adminsYAML, err = dirSrc.ReadFile("admins.yaml", load.MaxFileSize); err != nil {
			return failf(env, "the change: %v", err)
		}
	}
	// The change is read. Let go of the directory before asking: on Windows
	// a directory held open can't be removed, and sign --pr removes its
	// copy as soon as it is interrupted at the question.
	closeDir()
	if f.cosign {
		return sess.cosign(ctx, files)
	}
	return sess.author(ctx)
}

// openBase opens the base and the earlier accepted states: the directories
// --base and --earlier name, or the commits of Git, from the ref and back
// along its first-parent line, as bunkhouse build reads them
// (githistory). C1: "The tool finds the snapshots in between in earlier
// accepted states of the policy directory".
func openBase(ctx context.Context, env *cli.Env, f signFlags) (source.Source, []source.Source, func(), error) {
	if f.base != "" {
		baseSrc, closeBase, err := openState(f.base)
		if err != nil {
			return nil, nil, nil, err
		}
		closers := []func(){closeBase}
		closeAll := func() {
			for _, c := range closers {
				c()
			}
		}
		var earlier []source.Source
		for _, spec := range f.earlier {
			src, closeIt, err := openState(spec)
			if err != nil {
				closeAll()
				return nil, nil, nil, fmt.Errorf("--earlier %s: %v", spec, err)
			}
			closers = append(closers, closeIt)
			earlier = append(earlier, src)
		}
		return baseSrc, earlier, closeAll, nil
	}
	ref := f.baseRef
	if ref == "" {
		var err error
		if ref, err = originHead(ctx, f.dir); err != nil {
			return nil, nil, nil, err
		}
	}
	repo, err := githistory.Open(ctx, f.dir, ref)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading %s from Git: %w (give --base-ref, or --base with a directory)", ref, err)
	}
	var states []source.Source
	for st, err := range repo.States(ctx) {
		if err != nil {
			return nil, nil, nil, err
		}
		states = append(states, st.Files)
	}
	if len(states) == 0 {
		return nil, nil, nil, fmt.Errorf("%s has no commits", ref)
	}
	fmt.Fprintf(env.Stdout, "The accepted policy: %s, commit %.12s.\n", ref, repo.Commit())
	return states[0], states[1:], func() {}, nil
}

// originHead is the default branch of the repository that holds dir, as
// its origin says: origin/HEAD.
func originHead(ctx context.Context, dir string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--abbrev-ref", "--verify", "--quiet", "refs/remotes/origin/HEAD")
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) == "" {
		return "", errors.New("no --base-ref, and the repository's origin names no default branch: give --base-ref, such as origin/main or main")
	}
	return strings.TrimSpace(string(out)), nil
}

// author derives the signed objects of the change from its files and the
// base, shows what changes, and signs what the key may sign. C2, Three
// modes: "It derives the snapshot, and a new admins record first if
// admins.yaml changed. If the derived content differs from the snapshot at
// the base it sets prev to that snapshot's hash, policy_serial to its number
// plus one and signed_at to the current time."
//
// It works from the base and nothing else, so signing again on a proposed
// change replaces the earlier attempt: "the new snapshot has the same prev
// and the same number."
func (s *session) author(ctx context.Context) int {
	env, b := s.env, s.base
	p := s.change.policy
	reinstate := make([]string, 0, len(s.f.reinstate))
	for _, name := range s.f.reinstate {
		if !strings.HasSuffix(name, adminSuffix) {
			name += adminSuffix
		}
		if !slices.Contains(reinstate, name) {
			reinstate = append(reinstate, name)
		}
	}
	if err := ownersActive(p, reinstate); err != nil {
		return failf(env, "%v", err)
	}
	if s.adminsYAML != nil && requireBoth(env, s.f) {
		// The change that adds the second admin raises quorum.admins,
		// in admins.yaml and in what is signed alike.
		edited, err := raiseAdminsQuorum(s.adminsYAML, p.Admins.Quorum.Admins.Pos)
		if err != nil {
			return failf(env, "%v", err)
		}
		raised, admins := *p, *p.Admins
		admins.Quorum.Admins.V = 2
		raised.Admins = &admins
		p, s.adminsFile = &raised, edited
		s.change.policy = p
	}
	content, err := derive.Record(p.Admins)
	if err != nil {
		return failf(env, "%v", err)
	}
	headHash := b.head.Hash
	var record *signing.SignedRecord
	if !derive.SameRecord(content, b.head.AdminsRecord) {
		// "When admins.yaml has changed, bunkhouse sign adds the new record
		// first."
		content.Version, content.Prev, content.CreatedAt = b.head.Version+1, b.head.Hash, s.now
		payload, err := content.Payload()
		if err != nil {
			return failf(env, "admins.yaml does not make an admins record: %v", err)
		}
		parsed, err := signing.ParseAdminsRecord(payload)
		if err != nil {
			return failf(env, "%v", err)
		}
		record = &signing.SignedRecord{AdminsRecord: parsed, Payload: payload}
		if err := checkNewRecord(b.records, record, s.now); err != nil {
			return failf(env, "the new admins record breaks a rule of the chain: %v", err)
		}
		headHash = record.Hash
		// C1, "approvals/": "bunkhouse sign empties the file when it
		// writes a new admins record." A revocation lasts as long as the
		// record its ticket names, and no ticket outlives this one.
		if len(p.Revoked) > 0 {
			emptied := *p
			emptied.Revoked = nil
			p, s.emptyRevoked = &emptied, true
		}
	}

	snap, err := derive.SnapshotWith(p, headHash, b.snapshot, derive.SinceRule{Reinstate: reinstate})
	if err != nil {
		return failf(env, "%v", err)
	}
	if record == nil && derive.SameContent(snap, b.snapshot) && !s.f.bump {
		return s.unchanged()
	}
	if err := compareSnapshots(b.snapshot, snap); err != nil {
		return failf(env, "%v", err)
	}
	snap.SignedAt = s.now
	payload, err := snap.Payload()
	if err != nil {
		return failf(env, "the files do not make a snapshot: %v", err)
	}
	if snap, err = signing.ParseSnapshot(payload); err != nil {
		return failf(env, "%v", err)
	}

	next := b.head
	if record != nil {
		next = record
	}
	c := change{baseRecord: b.head.AdminsRecord, baseSnapshot: b.snapshot, snapshot: snap, outstanding: s.change.outstanding}
	if record != nil {
		c.newRecord = record.AdminsRecord
	}
	c.tickets = affectedTickets(s.change.policy, b.head, record, b.snapshot, snap, s.now)
	c.emptiedRevoked = s.emptyRevoked
	s.change.files(&c)
	return s.signAndWrite(ctx, c, b.files.chain, record, next, signing.Envelope{Payload: payload})
}

// unchanged handles a change whose signed files give what the base has:
// there is nothing to sign, and the change carries the base's signed files.
// C1, check 9: if the derived content does not differ, "the signed bytes
// equal the base's and only signatures were added, or it is a bump".
func (s *session) unchanged() int {
	files, err := s.baseFiles()
	if err != nil {
		return failf(s.env, "%v", err)
	}
	if s.change.retired != nil {
		files[retiredFile] = s.change.retired
	}
	fmt.Fprintf(s.env.Stdout, "Nothing to sign: the signed files give what the base has (admins record %d, snapshot %d).\n",
		s.base.head.Version, s.base.snapshot.PolicySerial)
	fmt.Fprintf(s.env.Stdout, "To put an abandoned signed change behind the accepted policy, sign a bump with --bump.\n")
	return s.writeIfChanged(files, "carry the base's signed files")
}

func (s *session) baseFiles() (map[string][]byte, error) {
	chain, err := signed.WriteChain(s.base.files.chain)
	if err != nil {
		return nil, err
	}
	snap, err := signed.WriteSnapshot(s.base.files.snapshot)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{signed.ChainFile: chain, signed.SnapshotFile: snap}, nil
}

// writeIfChanged writes the files that differ from what the change holds.
func (s *session) writeIfChanged(files map[string][]byte, summary string) int {
	dirSrc, closeDir, err := openState(s.f.dir)
	if err != nil {
		return failf(s.env, "%v", err)
	}
	defer closeDir()
	for name, data := range files {
		if old, err := dirSrc.ReadFile(name, int64(len(data))+1); err == nil && bytes.Equal(old, data) {
			delete(files, name)
		}
	}
	if len(files) == 0 {
		return cli.ExitOK
	}
	written, err := writeFiles(s.f.dir, files)
	if err != nil {
		return failf(s.env, "writing the signed files: %v", err)
	}
	if err := s.d.finisher.Finish(context.Background(), s.env, s.f.dir, written, summary); err != nil {
		return failf(s.env, "%v", err)
	}
	return cli.ExitOK
}

// signAndWrite shows c, asks, signs record (when there is one) and the
// snapshot with the key where the key's admin may sign each, and writes the
// two files. chain is the base's chain, which the new record, if any,
// follows. next is the record that judges the snapshot.
//
// C1, the second case under "The signing protocol is not contract text":
// "the old set's quorum authorises the new record and the new set's quorum
// signs the snapshot, where no one admin may be able to sign both." So each
// object is signed only by an admin of the record that judges it, and an
// admin who can sign neither is refused.
func (s *session) signAndWrite(ctx context.Context, c change, chain []signing.Envelope, record *signing.SignedRecord, next *signing.SignedRecord, snap signing.Envelope) int {
	env, key := s.env, s.signer.Key()
	recordAdmin := ""
	if record != nil {
		recordAdmin = adminOf(s.base.head.AdminsRecord, key)
		if t, err := tally(record.Payload, signing.AdminsDomain, record.Signatures, s.base.head.AdminsRecord, s.base.head.Quorum.Admins); err == nil && slices.Contains(t.Signers, recordAdmin) {
			recordAdmin = ""
		}
	}
	snapAdmin := adminOf(next.AdminsRecord, key)
	if t, err := tally(snap.Payload, signing.SnapshotDomain, snap.Signatures, next.AdminsRecord, next.Quorum.Privileged); err == nil && slices.Contains(t.Signers, snapAdmin) {
		snapAdmin = ""
	}
	if recordAdmin == "" && snapAdmin == "" {
		if adminOf(next.AdminsRecord, key) != "" || record != nil && adminOf(s.base.head.AdminsRecord, key) != "" {
			fmt.Fprintf(env.Stdout, "You have signed everything your key may sign here.\n")
			return s.report(record, next, snap, chain)
		}
		return failf(env, "the key %s is not a signing key of any admin who may sign this change", keyName(key))
	}

	out := termfmt.ProseWriter(env.Stdout)
	describe(out, c)
	fmt.Fprintln(out)
	if recordAdmin != "" {
		fmt.Fprintf(out, "You sign admins record version %d as %s.\n", record.Version, recordAdmin)
	}
	if snapAdmin != "" {
		fmt.Fprintf(out, "You sign snapshot %d as %s.\n", c.snapshot.PolicySerial, snapAdmin)
	}
	if !confirm(env, s.f.yes) {
		return failf(env, "nothing was signed")
	}

	if recordAdmin != "" {
		sig, err := signAs(ctx, s.signer, recordAdmin, signing.AdminsDomain, record.Payload)
		if err != nil {
			return failf(env, "signing admins record version %d: %v", record.Version, err)
		}
		record.Signatures = withSignature(record.Signatures, sig)
	}
	if snapAdmin != "" {
		sig, err := signAs(ctx, s.signer, snapAdmin, signing.SnapshotDomain, snap.Payload)
		if err != nil {
			return failf(env, "signing snapshot %d: %v", c.snapshot.PolicySerial, err)
		}
		snap.Signatures = withSignature(snap.Signatures, sig)
	}

	newChain := chain
	if record != nil {
		newChain = append(append([]signing.Envelope(nil), chain...), signing.Envelope{Payload: record.Payload, Signatures: record.Signatures})
	}
	chainFile, err := signed.WriteChain(newChain)
	if err != nil {
		return failf(env, "%v", err)
	}
	snapFile, err := signed.WriteSnapshot(snap)
	if err != nil {
		return failf(env, "%v", err)
	}
	files := map[string][]byte{signed.ChainFile: chainFile, signed.SnapshotFile: snapFile}
	if s.change.retired != nil {
		files[retiredFile] = s.change.retired
	}
	if s.emptyRevoked {
		files[revokedFile] = []byte{}
	}
	if s.adminsFile != nil {
		files["admins.yaml"] = s.adminsFile
	}
	written, err := writeFiles(s.f.dir, files)
	if err != nil {
		return failf(env, "writing the signed files: %v", err)
	}
	code := s.report(record, next, snap, chain)
	summary := fmt.Sprintf("signed snapshot %d", c.snapshot.PolicySerial)
	if record != nil {
		summary = fmt.Sprintf("signed admins record version %d and snapshot %d", record.Version, c.snapshot.PolicySerial)
	}
	if err := s.d.finisher.Finish(ctx, env, s.f.dir, written, summary); err != nil {
		return failf(env, "%v", err)
	}
	return code
}

// report says where each signed object stands against its quorum, and
// prints the anchor once both have reached it. C2: "bunkhouse sign prints the
// current anchor after a signing"; C1: "Tools never print an anchor for a
// record that has not reached its quorum."
func (s *session) report(record, next *signing.SignedRecord, snap signing.Envelope, chain []signing.Envelope) int {
	env := s.env
	complete := true
	if record != nil {
		t, err := tally(record.Payload, signing.AdminsDomain, record.Signatures, s.base.head.AdminsRecord, s.base.head.Quorum.Admins)
		if err != nil {
			return failf(env, "admins record version %d: %v", record.Version, err)
		}
		fmt.Fprintf(env.Stdout, "Admins record version %d: %d of the %d admins it needs have signed.\n", record.Version, len(t.Signers), t.Quorum)
		if !t.Reached() {
			complete = false
			fmt.Fprintf(env.Stdout, "  It waits for a co-signer among: %s.\n", missing(t, s.base.head.AdminsRecord))
		}
	}
	t, err := tally(snap.Payload, signing.SnapshotDomain, snap.Signatures, next.AdminsRecord, next.Quorum.Privileged)
	if err != nil {
		return failf(env, "the snapshot: %v", err)
	}
	parsed, err := signing.ParseSnapshot(snap.Payload)
	if err != nil {
		return failf(env, "%v", err)
	}
	fmt.Fprintf(env.Stdout, "Snapshot %d: %d of the %d admins it needs have signed.\n", parsed.PolicySerial, len(t.Signers), t.Quorum)
	if !t.Reached() {
		complete = false
		fmt.Fprintf(env.Stdout, "  It waits for a co-signer among: %s.\n", missing(t, next.AdminsRecord))
	}
	if !complete {
		if s.f.pr != 0 {
			fmt.Fprintf(env.Stdout, "A co-signer runs: bunkhouse sign --cosign --pr %d\n", s.f.pr)
		} else {
			fmt.Fprintf(env.Stdout, "A co-signer runs, in a copy of this change: bunkhouse sign --cosign --key <their key>\n")
		}
		fmt.Fprintf(env.Stdout, "Until then the release check fails on this change, as it should.\n")
		return cli.ExitOK
	}
	a := signing.Anchor{OrgID: next.OrgID, Version: next.Version, RecordHash: next.Hash, PolicySerial: parsed.PolicySerial, SnapshotHash: parsed.Hash}
	fmt.Fprintf(env.Stdout, "The anchor of this change, once it is accepted:\n%s\n", a)
	return cli.ExitOK
}
