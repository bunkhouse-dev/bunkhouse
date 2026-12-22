package author

import (
	"bytes"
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
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/termfmt"
)

const initUsage = `usage: bunkhouse init --admin NAME=KEY [--admin NAME=KEY]... --bundle-key NAME=ED25519 [options]
       bunkhouse init --cosign --key KEY [--dir DIR]

Starts an organisation: writes admins.yaml with a new org_id, signs version 1
of the admins chain and the first snapshot, and prints the first anchor once
the first record has reached its quorum. With more than one admin and a
quorum above 1, each further admin co-signs with --cosign.

KEY is a public key file (.pub), or a key whose .pub sits beside it. Give
--admin once for each key; an admin may have up to 4. A team of one is one
admin; give that admin a second key, kept apart from the first, so that
losing one key does not end the organisation.

With two or more admins the quorums default to 2,1,1: two admins to change
the admins, one to sign a snapshot or a ticket. 2,2,2 asks for a second
admin on everything.

Options:
`

// initFlags are the options of bunkhouse init.
type initFlags struct {
	dir, key, bundleKey, expires, quorum, ttlLogin, ttlPrivileged string
	admins                                                        multiFlag
	requireSK, cosign, yes                                        bool
}

// initCommand is the genesis alone, from options: the form of init that
// author's tests drive. bunkhouse init itself is internal/setup, which
// calls Start and Cosign.
func initCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "init",
		Summary: "Start an organisation: the first admins, chain and snapshot.",
		Run: func(ctx context.Context, env *cli.Env, args []string) int {
			var f initFlags
			fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
			fs.SetOutput(env.Stderr)
			fs.Usage = func() {
				fmt.Fprint(env.Stderr, initUsage)
				fs.PrintDefaults()
			}
			fs.StringVar(&f.dir, "dir", ".", "the policy directory to start; it is made if it does not exist")
			fs.Var(&f.admins, "admin", "an admin and one of their signing keys, NAME=KEY; may be repeated")
			fs.StringVar(&f.key, "key", "", "the key you sign with here; by default the only key given")
			fs.StringVar(&f.bundleKey, "bundle-key", "", "the first bundle key's name and the base64 of its Ed25519 public key, NAME=KEY")
			fs.StringVar(&f.expires, "bundle-key-expires", "", "when the first bundle key expires, as 2027-03-17T09:30:00Z; at most and by default 90 days from now")
			fs.StringVar(&f.quorum, "quorum", "", "the quorums for admins, privileged and approval, as 2,1,1; 1,1,1 for one admin and 2,1,1 for more by default")
			fs.StringVar(&f.ttlLogin, "ttl-login", "7d", "how long a host trusts a bundle for ordinary logins")
			fs.StringVar(&f.ttlPrivileged, "ttl-privileged", "24h", "how long a host trusts a bundle for admin accounts and sudo")
			fs.BoolVar(&f.requireSK, "require-security-keys", false, "allow only security keys as signing keys")
			fs.BoolVar(&f.cosign, "cosign", false, "co-sign the first record and snapshot that another admin started")
			fs.BoolVar(&f.yes, "yes", false, "sign without asking")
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
			switch {
			case f.cosign && f.key == "":
				fmt.Fprintf(env.Stderr, "%s: --cosign needs --key\n", env.Prog)
				return cli.ExitUsage
			case !f.cosign && (len(f.admins) == 0 || f.bundleKey == ""):
				fmt.Fprintf(env.Stderr, "%s: --admin and --bundle-key are required\n", env.Prog)
				return cli.ExitUsage
			}
			if f.cosign {
				if _, err := cosignFirst(ctx, env, d, f.dir, f.key, f.yes); err != nil {
					return failf(env, "%v", err)
				}
				return cli.ExitOK
			}
			g, err := genesisFromFlags(f)
			if err != nil {
				return failf(env, "%v", err)
			}
			if _, err := start(ctx, env, d, g); err != nil {
				return failf(env, "%v", err)
			}
			return cli.ExitOK
		},
	}
}

// Genesis is what starts an organisation. C1, "Starting an organisation":
// init "asks for the first admins, each a name and signing keys, and for the
// public half of the first bundle key".
type Genesis struct {
	// Dir is the policy directory. It is made if it does not exist.
	Dir string

	// Admins are each admin's signing keys, by name: key lines as a .pub
	// file holds them, with or without a comment.
	Admins map[string][]string

	// SignWith is the key that signs here, as sshkeygen takes it: a .pub
	// file, or a key with its .pub beside it.
	SignWith string

	// Quorum is admins, privileged and approval. Nil means the C1
	// defaults: 1,1,1 for one admin and 2,1,1 for more.
	Quorum []int

	// TTLLogin and TTLPrivileged are durations such as 7d and 24h.
	TTLLogin, TTLPrivileged string

	// RequireSecurityKeys writes require_security_keys: true.
	RequireSecurityKeys bool

	// BundleKeyName and BundleKeyPublic are the first bundle key: its name
	// and the base64 of its Ed25519 public key.
	BundleKeyName, BundleKeyPublic string

	// BundleKeyExpires is the first bundle key's not_after. The zero time
	// means 90 days from now, the most C1 allows.
	BundleKeyExpires time.Time

	// Yes signs without asking.
	Yes bool

	// Signer signs here in place of ssh-keygen with SignWith, when not
	// nil.
	Signer signer.Signer

	// Finisher finishes the job once the files are written. Nil means one
	// that prints what to commit.
	Finisher Finisher
}

// Start starts an organisation as the init command does, with the user's
// configuration directory and ssh-keygen. It returns the first anchor, or
// nil when the first record or snapshot waits for co-signers. What it does
// is said on env, as the command says it.
func Start(ctx context.Context, env *cli.Env, g Genesis) (*signing.Anchor, error) {
	d := osDeps()
	if g.Finisher != nil {
		d.finisher = g.Finisher
	}
	return start(ctx, env, d, g)
}

// Cosign co-signs the first record and snapshot in dir with the key at key,
// as init --cosign does. It returns the first anchor once both have reached
// their quorum, and nil before. s, when not nil, signs in place of
// ssh-keygen with key.
func Cosign(ctx context.Context, env *cli.Env, dir, key string, s signer.Signer, yes bool, finisher Finisher) (*signing.Anchor, error) {
	d := osDeps()
	if finisher != nil {
		d.finisher = finisher
	}
	if s != nil {
		d.newSigner = func(string, *cli.Env) (signer.Signer, error) { return s, nil }
	}
	return cosignFirst(ctx, env, d, dir, key, yes)
}

// noAnchorConfigured refuses when an anchor is configured. C2, Genesis:
// init "refuses to run when an anchor is configured anywhere (the option,
// the environment or the configuration file)". init has no --anchor option.
func noAnchorConfigured(d deps) (anchors.Store, error) {
	store, err := d.store()
	if err != nil {
		return store, err
	}
	where, err := store.AnyConfigured("", d.getenv(anchors.EnvAnchor))
	if err != nil {
		return store, err
	}
	if where != "" {
		return store, fmt.Errorf("an anchor is configured in %s, so this is not a new organisation. To start another, use a separate configuration (another XDG_CONFIG_HOME, or %%APPDATA%% on Windows)", where)
	}
	return store, nil
}

// genesisFromFlags reads the options of init into a Genesis.
func genesisFromFlags(f initFlags) (Genesis, error) {
	admins, keyPaths, err := readAdmins(f.admins)
	if err != nil {
		return Genesis{}, err
	}
	signWith := f.key
	if signWith == "" {
		if len(keyPaths) != 1 {
			return Genesis{}, errors.New("more than one key was given: say which one signs here with --key")
		}
		signWith = keyPaths[0]
	}
	g := Genesis{Dir: f.dir, Admins: admins, SignWith: signWith, TTLLogin: f.ttlLogin, TTLPrivileged: f.ttlPrivileged,
		RequireSecurityKeys: f.requireSK, Yes: f.yes}
	if f.quorum != "" {
		if g.Quorum, err = ParseQuorum(f.quorum); err != nil {
			return Genesis{}, fmt.Errorf("--quorum: %v", err)
		}
	}
	var ok bool
	g.BundleKeyName, g.BundleKeyPublic, ok = strings.Cut(f.bundleKey, "=")
	if !ok {
		return Genesis{}, errors.New("--bundle-key is NAME=KEY: the name and the base64 of the Ed25519 public key")
	}
	if f.expires != "" {
		if g.BundleKeyExpires, err = time.Parse(time.RFC3339, f.expires); err != nil || g.BundleKeyExpires.Location() != time.UTC {
			return Genesis{}, errors.New("--bundle-key-expires is a time such as 2027-03-17T09:30:00Z, in UTC")
		}
	}
	return g, nil
}

// start writes admins.yaml, signs version 1 of the chain and the first
// snapshot, and writes them. C1, "Starting an organisation".
func start(ctx context.Context, env *cli.Env, d deps, g Genesis) (*signing.Anchor, error) {
	store, err := noAnchorConfigured(d)
	if err != nil {
		return nil, err
	}
	// "It runs only when no anchor is configured anywhere and the policy
	// directory has no admins.chain.json." admins.yaml is the people's
	// file, so init does not write over one either.
	for _, name := range []string{signed.ChainFile, "admins.yaml", signed.SnapshotFile} {
		if _, err := os.Lstat(filepath.Join(g.Dir, name)); !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s already has %s: init starts an organisation in a directory without one", g.Dir, name)
		}
	}
	now := d.now().UTC().Truncate(time.Second)

	if len(g.Admins) == 0 {
		return nil, errors.New("no admin was given")
	}
	admins := map[string][]string{}
	for name, lines := range g.Admins {
		if err := names.AdminName(name); err != nil {
			return nil, fmt.Errorf("the admin name %q: %w", name, err)
		}
		for _, line := range lines {
			key, comment, err := signer.ParseKeyLine(line)
			if err != nil {
				return nil, fmt.Errorf("a key of %s: %w", name, err)
			}
			admins[name] = append(admins[name], keyLine(key, comment))
		}
	}
	quorum := g.Quorum
	if quorum == nil {
		quorum = DefaultQuorum(len(admins))
	}
	if len(quorum) != 3 {
		return nil, errors.New("the quorums are three numbers: admins, privileged and approval")
	}
	// What goes into admins.yaml is checked for its form first, so that no
	// option can write a line of its own there.
	if err := names.BundleKey(g.BundleKeyName); err != nil {
		return nil, fmt.Errorf("--bundle-key: the name %q: %v", g.BundleKeyName, err)
	}
	if _, err := signing.ParseEd25519Key(g.BundleKeyPublic); err != nil {
		return nil, fmt.Errorf("--bundle-key: %v", err)
	}
	for _, ttl := range []string{g.TTLLogin, g.TTLPrivileged} {
		if !durationForm.MatchString(ttl) {
			return nil, fmt.Errorf("the ttl %q is not a duration such as 30m, 24h or 7d", ttl)
		}
	}
	expires := g.BundleKeyExpires
	if expires.IsZero() {
		expires = now.Add(signing.MaxBundleKeyLife * time.Second)
	}
	orgID, err := newOrgID(d.random)
	if err != nil {
		return nil, fmt.Errorf("making an org_id: %v", err)
	}
	yaml := adminsYAML(orgID, quorum, g.TTLLogin, g.TTLPrivileged, g.RequireSecurityKeys, admins, g.BundleKeyName, g.BundleKeyPublic, expires)

	// The file is loaded and checked as bunkhouse check would, before
	// anything is signed.
	tree := memsource.New()
	tree.WriteString("admins.yaml", yaml)
	tree.WriteString(signed.ChainFile, "{}\n")
	tree.WriteString(signed.SnapshotFile, "{}\n")
	p, findings := load.Load(tree)
	findings = append(findings, check.All(p, now)...)
	var problems []string
	for _, fd := range findings {
		if fd.Severity == load.Blocking {
			problems = append(problems, "  "+fd.String())
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("the admins.yaml these options give fails the checks:\n%s", strings.Join(problems, "\n"))
	}

	content, err := derive.Record(p.Admins)
	if err != nil {
		return nil, err
	}
	content.Version, content.CreatedAt = 1, now.Unix()
	payload, err := content.Payload()
	if err != nil {
		return nil, err
	}
	parsed, err := signing.ParseAdminsRecord(payload)
	if err != nil {
		return nil, err
	}
	record := &signing.SignedRecord{AdminsRecord: parsed, Payload: payload}
	snap, err := derive.Snapshot(p, record.Hash, nil)
	if err != nil {
		return nil, err
	}
	snap.SignedAt = now.Unix()
	snapPayload, err := snap.Payload()
	if err != nil {
		return nil, err
	}
	if snap, err = signing.ParseSnapshot(snapPayload); err != nil {
		return nil, err
	}

	s := g.Signer
	if s == nil {
		if s, err = d.newSigner(g.SignWith, env); err != nil {
			return nil, fmt.Errorf("--key %s: %v", g.SignWith, err)
		}
	}
	if err := os.MkdirAll(g.Dir, 0o755); err != nil {
		return nil, err
	}
	gen := genesis{env: env, d: d, store: store, dir: g.Dir, yes: g.Yes, signer: s,
		record: record, snapEnv: signing.Envelope{Payload: snapPayload}, snapshot: snap,
		extra: map[string][]byte{"admins.yaml": []byte(yaml)}}
	return gen.run(ctx)
}

// DefaultQuorum returns the quorums init writes for n admins. C1: "With one
// admin, every quorum is 1 ... With two or more admins the defaults are 2,
// 1, 1".
func DefaultQuorum(n int) []int {
	if n > 1 {
		return []int{2, 1, 1}
	}
	return []int{1, 1, 1}
}

// cosignFirst co-signs the first record and snapshot that another admin
// wrote with init. C1, case 1 under "The signing protocol is not contract
// text": "Genesis with two admins: Tim creates the first record and Priya
// must co-sign it. The record's own quorum is enforced even when the anchor
// names that record."
//
// There is no anchor yet, so what is trusted is what the co-signer sees:
// the record must be what admins.yaml gives, and the snapshot the first one
// with every list empty.
func cosignFirst(ctx context.Context, env *cli.Env, d deps, dir, keyPath string, yes bool) (*signing.Anchor, error) {
	store, err := noAnchorConfigured(d)
	if err != nil {
		return nil, err
	}
	src, closeDir, err := openState(dir)
	if err != nil {
		return nil, err
	}
	defer closeDir()
	now := d.now()
	files, err := readSigned(src)
	if err != nil {
		return nil, err
	}
	if len(files.chain) != 1 {
		return nil, fmt.Errorf("the admins chain in %s has %d records: init --cosign signs only the first record of a new organisation", dir, len(files.chain))
	}
	record, err := signing.ParseSignedRecord(files.chain[0])
	if err != nil {
		return nil, fmt.Errorf("the first record: %v", err)
	}
	if record.Version != 1 {
		return nil, fmt.Errorf("the first record is version %d", record.Version)
	}
	if err := signing.CheckNotAhead(record.AdminsRecord, now.Unix()); err != nil {
		return nil, err
	}
	change, err := loadProposed(src, now, false)
	if err != nil {
		return nil, err
	}
	content, err := derive.Record(change.policy.Admins)
	if err != nil {
		return nil, err
	}
	if !derive.SameRecord(content, record.AdminsRecord) {
		return nil, errors.New("admins.yaml does not say what the first record says")
	}
	snap, err := signing.ParseSnapshot(files.snapshot.Payload)
	if err != nil {
		return nil, fmt.Errorf("the first snapshot: %v", err)
	}
	derived, err := derive.Snapshot(change.policy, record.Hash, nil)
	if err != nil {
		return nil, err
	}
	derived.SignedAt = snap.SignedAt
	payload, err := derived.Payload()
	if err != nil {
		return nil, err
	}
	// C2: "The first snapshot of an organisation, written by bunkhouse
	// init, has policy_serial 1, a null prev and five empty lists."
	empty := len(snap.Hosts)+len(snap.Tags)+len(snap.AdminAccounts)+len(snap.Secrets)+len(snap.RevokedApprovals) == 0
	if !bytes.Equal(payload, files.snapshot.Payload) || !empty {
		return nil, errors.New("the first snapshot is not the one init writes for these files: policy_serial 1, a null prev, the first record in admins_head and five empty lists")
	}
	s, err := d.newSigner(keyPath, env)
	if err != nil {
		return nil, fmt.Errorf("--key %s: %v", keyPath, err)
	}
	g := genesis{env: env, d: d, store: store, dir: dir, yes: yes, signer: s,
		record: record, snapEnv: files.snapshot, snapshot: snap}
	return g.run(ctx)
}

// genesis signs the first record and snapshot of an organisation with one
// key, writes them, and prints the first anchor once both have reached
// their quorum.
type genesis struct {
	env    *cli.Env
	d      deps
	store  anchors.Store
	dir    string
	yes    bool
	signer signer.Signer

	record   *signing.SignedRecord
	snapEnv  signing.Envelope
	snapshot *signing.Snapshot

	// extra are files to write with the signed ones: admins.yaml, when
	// init writes it.
	extra map[string][]byte
}

// run returns the first anchor, or nil while the first record or snapshot
// waits for co-signers.
func (g *genesis) run(ctx context.Context) (*signing.Anchor, error) {
	env, r := g.env, g.record
	a := signing.Anchor{OrgID: r.OrgID, Version: 1, RecordHash: r.Hash, PolicySerial: 1, SnapshotHash: g.snapshot.Hash}
	// The tools' memory moves only forward, or by hand from an anchor from
	// outside the policy directory (C1, "Tools remember the accepted policy
	// only"). A memory of this org_id that is not its first anchor means the
	// organisation is not new here, whatever the files say. The lock is
	// held from this read to the write below.
	unlock, err := g.store.Lock(r.OrgID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if m, err := g.store.Remembered(r.OrgID); err != nil {
		return nil, err
	} else if m != nil && *m != a {
		return nil, fmt.Errorf("the tools remember %s at admins record %d and snapshot %d (%s), so this is not a new organisation: init signs only the first record and snapshot of one. To trust another anchor, use bunkhouse sign --trust-anchor with one from outside the policy directory",
			r.OrgID, m.Version, m.PolicySerial, g.store.MemoryFile(r.OrgID))
	}
	key := g.signer.Key()
	admin := adminOf(r.AdminsRecord, key)
	if admin == "" {
		return nil, fmt.Errorf("the key %s is not a signing key of any admin of the first record", keyName(key))
	}
	// Version 1 "is signed by quorum.admins of its own admins", and the
	// snapshot by quorum.privileged of the head, which is the same record.
	recordTally, err := tally(r.Payload, signing.AdminsDomain, r.Signatures, r.AdminsRecord, r.Quorum.Admins)
	if err != nil {
		return nil, fmt.Errorf("the first record: %v", err)
	}
	snapTally, err := tally(g.snapEnv.Payload, signing.SnapshotDomain, g.snapEnv.Signatures, r.AdminsRecord, r.Quorum.Privileged)
	if err != nil {
		return nil, fmt.Errorf("the first snapshot: %v", err)
	}
	signRecord := !slices.Contains(recordTally.Signers, admin)
	signSnap := !slices.Contains(snapTally.Signers, admin)

	out := termfmt.ProseWriter(env.Stdout)
	if signRecord || signSnap {
		describe(out, change{newRecord: r.AdminsRecord, snapshot: g.snapshot})
		teamOfOne(out, r.AdminsRecord)
		fmt.Fprintf(out, "\nYou sign as %s, with %s.\n", admin, keyName(key))
		if !confirm(env, g.yes) {
			return nil, errors.New("nothing was signed")
		}
		if signRecord {
			sig, err := signAs(ctx, g.signer, admin, signing.AdminsDomain, r.Payload)
			if err != nil {
				return nil, fmt.Errorf("signing the first record: %v", err)
			}
			r.Signatures = withSignature(r.Signatures, sig)
		}
		if signSnap {
			sig, err := signAs(ctx, g.signer, admin, signing.SnapshotDomain, g.snapEnv.Payload)
			if err != nil {
				return nil, fmt.Errorf("signing the first snapshot: %v", err)
			}
			g.snapEnv.Signatures = withSignature(g.snapEnv.Signatures, sig)
		}
		chainFile, err := signed.WriteChain([]signing.Envelope{{Payload: r.Payload, Signatures: r.Signatures}})
		if err != nil {
			return nil, err
		}
		snapFile, err := signed.WriteSnapshot(g.snapEnv)
		if err != nil {
			return nil, err
		}
		files := map[string][]byte{signed.ChainFile: chainFile, signed.SnapshotFile: snapFile}
		for name, data := range g.extra {
			files[name] = data
		}
		written, err := writeFiles(g.dir, files)
		if err != nil {
			return nil, fmt.Errorf("writing the files: %v", err)
		}
		if err := g.d.finisher.Finish(ctx, env, g.dir, written, "start the organisation "+r.OrgID); err != nil {
			if g.extra == nil {
				return nil, err
			}
			// A new organisation that could not be committed: no anchor
			// is configured and nothing else holds it, so its files go,
			// and init can start it again once the cause is fixed.
			for _, name := range written {
				os.Remove(filepath.Join(g.dir, filepath.FromSlash(name)))
			}
			return nil, fmt.Errorf("%w. Nothing was started, and the files it would have started are removed: fix that, then run init again", err)
		}
	} else {
		fmt.Fprintf(env.Stdout, "You have signed the first record and snapshot already.\n")
	}

	// Count again, and print the anchor only if both have reached their
	// quorum. C1: "It prints the first anchor, once the first record has
	// reached its quorum."
	if err := signing.CheckGenesis(r); err != nil {
		t, _ := tally(r.Payload, signing.AdminsDomain, r.Signatures, r.AdminsRecord, r.Quorum.Admins)
		fmt.Fprintf(out, "\nThe first record has %d of the %d signatures it needs. Each further admin runs:\n  bunkhouse init --cosign --dir <this directory> --key <their key>\n", len(t.Signers), r.Quorum.Admins)
		fmt.Fprintf(out, "No anchor is printed until then.\n")
		return nil, nil
	}
	if t, err := tally(g.snapEnv.Payload, signing.SnapshotDomain, g.snapEnv.Signatures, r.AdminsRecord, r.Quorum.Privileged); err != nil || !t.Reached() {
		fmt.Fprintf(out, "\nThe first snapshot has %d of the %d signatures it needs. Each further admin runs:\n  bunkhouse init --cosign --dir <this directory> --key <their key>\n", len(t.Signers), r.Quorum.Privileged)
		fmt.Fprintf(out, "No anchor is printed until then.\n")
		return nil, nil
	}
	if err := g.store.Configure(a); err != nil {
		return nil, err
	}
	if err := g.store.Remember(a); err != nil {
		return nil, err
	}
	if err := g.store.Keep(r.OrgID, g.snapEnv.Payload); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "\nThe first anchor of %s:\n%s\n", r.OrgID, a)
	fmt.Fprintf(out, "It is in %s now. Give it to the builder's configuration and to every host that enrolls.\n", g.store.ConfigFile())
	return &a, nil
}

// teamOfOne says what one admin means. C1, "Starting an organisation":
// "With one admin, every quorum is 1. init says what that means and asks for
// a second signing key ("A team of one")."
func teamOfOne(w io.Writer, r *signing.AdminsRecord) {
	if len(r.Admins) != 1 {
		return
	}
	a := r.Admins[0]
	fmt.Fprintf(w, "\nA team of one: %s is the only admin, so every quorum is 1. One signature changes the admins, signs policy and approves root; nothing ever waits for a co-signer, and nobody else looks.\n", a.Name)
	if len(a.Keys) == 1 {
		fmt.Fprintf(w, "Warning: %s has one signing key. If it is lost, nobody can sign a new admins record, no bundle key can be replaced, and the only way on is a new organisation with every host enrolled again. Give a second key with another --admin %s=KEY, kept apart from the first.\n", a.Name, a.Name)
	}
}

// readAdmins reads the --admin options: NAME=KEY, where KEY is a .pub file
// or a key with its .pub beside it. It returns each admin's key lines, with
// their comments, by name, and the paths in the order given.
func readAdmins(given []string) (map[string][]string, []string, error) {
	admins := map[string][]string{}
	var paths []string
	for _, a := range given {
		name, path, ok := strings.Cut(a, "=")
		if !ok || name == "" || path == "" {
			return nil, nil, fmt.Errorf("--admin %s: give NAME=KEY", a)
		}
		if err := names.AdminName(name); err != nil {
			return nil, nil, fmt.Errorf("--admin %s: the name: %w", a, err)
		}
		pub := path
		if !strings.HasSuffix(pub, ".pub") {
			pub += ".pub"
		}
		data, err := os.ReadFile(pub)
		if err != nil {
			return nil, nil, fmt.Errorf("--admin %s: %w", a, err)
		}
		var line string
		for l := range strings.SplitSeq(string(data), "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				if line != "" {
					return nil, nil, fmt.Errorf("--admin %s: %s holds more than one key", a, pub)
				}
				line = t
			}
		}
		key, comment, err := signer.ParseKeyLine(line)
		if err != nil {
			return nil, nil, fmt.Errorf("--admin %s: %w", a, err)
		}
		admins[name] = append(admins[name], keyLine(key, comment))
		paths = append(paths, path)
	}
	return admins, paths, nil
}

// durationForm is C1's form of a duration: "a whole number and one unit".
var durationForm = regexp.MustCompile(`^[1-9][0-9]{0,5}[mhd]$`)

// safeComment is a comment that can go in a double-quoted YAML string as it
// is: printable ASCII with no quote and no backslash.
var safeComment = regexp.MustCompile(`^[ !#-\[\]-~]{1,64}$`)

// keyLine writes a key with its comment, when the comment can be written
// safely, for admins.yaml. The comment is for people; the signed record
// leaves it out.
func keyLine(key *sshsig.PublicKey, comment string) string {
	if safeComment.MatchString(comment) {
		return key.String() + " " + comment
	}
	return key.String()
}

// adminsYAML writes admins.yaml as C1 shows it, with bundle_keys last, since
// tools append there.
func adminsYAML(orgID string, quorum []int, ttlLogin, ttlPrivileged string, requireSK bool, admins map[string][]string, bundleName, bundleKey string, expires time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "schema: 1\norg_id: %s\nepoch: 1\n", orgID)
	fmt.Fprintf(&b, "quorum:\n  admins: %d\n  privileged: %d\n  approval: %d\n", quorum[0], quorum[1], quorum[2])
	fmt.Fprintf(&b, "ttl:\n  login: %s\n  privileged: %s\n", ttlLogin, ttlPrivileged)
	if requireSK {
		b.WriteString("require_security_keys: true\n")
	}
	b.WriteString("admins:\n")
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for n := range admins {
			if !yield(n) {
				return
			}
		}
	}) {
		fmt.Fprintf(&b, "  %s:\n    keys:\n", name)
		for _, line := range admins[name] {
			fmt.Fprintf(&b, "      - %q\n", line)
		}
	}
	fmt.Fprintf(&b, "bundle_keys:\n  %s:\n    ed25519: %q\n    not_after: %s\n", bundleName, bundleKey, expires.UTC().Format(time.RFC3339))
	return b.String()
}

// ParseQuorum reads three quorums written A,P,T.
func ParseQuorum(s string) ([]int, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%q is not three numbers such as 2,1,1", s)
	}
	q := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > signing.MaxAdmins {
			return nil, fmt.Errorf("%q is not three numbers such as 2,1,1", s)
		}
		q[i] = n
	}
	return q, nil
}

// newOrgID returns a random org_id: org- and 10 lowercase letters or digits.
// C1: "org_id ... random, fixed forever".
func newOrgID(random io.Reader) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	id := []byte("org-")
	buf := make([]byte, 1)
	for len(id) < 14 {
		if _, err := io.ReadFull(random, buf); err != nil {
			return "", err
		}
		// 252 is the largest multiple of 36 below 256: the bytes above
		// it are dropped so that every character is as likely.
		if buf[0] < 252 {
			id = append(id, alphabet[buf[0]%36])
		}
	}
	return string(id), nil
}
