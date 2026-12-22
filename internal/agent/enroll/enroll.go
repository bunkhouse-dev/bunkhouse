package enroll

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/gitsshsource"
	"bunkhouse.io/internal/agent/sshdrop"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/osrelease"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/packaging"
)

// Host is the host that enrollment changes.
type Host interface {
	system.System
	system.Setup
}

// The paths enrollment writes, beside the ones of C4 and the agent's.
const (
	ConfigDir = "/etc/bunkhouse"
	VarDir    = "/var/lib/bunkhouse"

	UnitName = "bunkhoused.service"

	// UnitPath is where enrollment installs the unit, unless a package
	// has put it in PackagedUnitPath.
	UnitPath         = "/etc/systemd/system/" + UnitName
	PackagedUnitPath = "/usr/lib/systemd/system/" + UnitName

	AgentPath = "/usr/sbin/bunkhoused"
)

// ModulePath returns where the lookup module is on a host of family, for a
// Go architecture: the multiarch library directory on Debian and Ubuntu,
// /usr/lib64 on the RHEL family, which keeps every 64-bit library there.
func ModulePath(family osrelease.Family, goarch string) (string, error) {
	if family == osrelease.RHEL {
		switch goarch {
		case "amd64", "arm64", "ppc64le", "s390x", "riscv64":
			return "/usr/lib64/libnss_bunkhouse.so.2", nil
		}
		return "", fmt.Errorf("no library directory known for %s on the RHEL family", goarch)
	}
	triplet, ok := map[string]string{
		"amd64":   "x86_64-linux-gnu",
		"arm64":   "aarch64-linux-gnu",
		"386":     "i386-linux-gnu",
		"arm":     "arm-linux-gnueabihf",
		"riscv64": "riscv64-linux-gnu",
		"ppc64le": "powerpc64le-linux-gnu",
		"s390x":   "s390x-linux-gnu",
	}[goarch]
	if !ok {
		return "", fmt.Errorf("no multiarch directory known for %s", goarch)
	}
	return "/usr/lib/" + triplet + "/libnss_bunkhouse.so.2", nil
}

// Options are what the person enrolling gives.
type Options struct {
	// Anchor is the organisation's anchor (C2, "Where trust starts").
	Anchor string

	// Bundle is where the bundle is: an https URL, an absolute path, or
	// github:OWNER/REPO[/PATH][@BRANCH] for a file in a private GitHub
	// repository that the host reads over SSH with its own fetch key.
	Bundle string

	// Name and Tags are only for the entry printed for
	// machines/enrolled.yaml. Name defaults to the host name.
	Name string
	Tags []string

	// Kind is the host's kind, protected or delegated. It is recorded
	// before the first snapshot is committed, and the host never operates
	// under the other kind (C2, Enrollment, step 4; C3, R5).
	Kind verify.Kind

	// Wait is how long to wait for a bundle that lists the host, and
	// Retry how often to look.
	Wait, Retry time.Duration
}

// ErrNotAccepted is an enrollment from a GitHub repository that stopped
// because the repository does not let the host's fetch key read it yet.
// The host has made its identity and nothing else; once an admin has
// accepted it, which adds the fetch key to the repository, the same command
// enrolls it.
var ErrNotAccepted = errors.New("the bundle's repository does not let this host's fetch key read it yet")

// Outcome is how an enrollment that did not fail ended.
type Outcome int

// The outcomes.
const (
	// Serving: a bundle lists the host and the agent has applied it.
	Serving Outcome = iota + 1

	// Waiting: the host is set up and the service is running, and no
	// bundle lists the host yet. An admin adds it; the service picks the
	// bundle up when it is published.
	Waiting
)

// Enroller enrolls a host and unenrolls it.
type Enroller struct {
	Host Host

	// Out is what the person enrolling reads; Log is the agent's log.
	Out io.Writer
	Log *slog.Logger

	// Verifier verifies bundles, as the agent does.
	Verifier verify.Verifier

	// Rand makes the identity, Clock is the wall clock, and Sleep waits
	// between looks for a bundle that lists the host.
	Rand  io.Reader
	Clock func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error

	// Getenv reads the environment of the person enrolling: SSH_CLIENT.
	Getenv func(string) string

	// Hostname is the host's name, the default name of its entry.
	Hostname string

	// GOARCH says where the lookup module is (ModulePath).
	GOARCH string

	// ConfigPath and StateDir are the agent's configuration file and
	// records. StateDir is a path on the machine that runs this, not a
	// path under Host: the records are the agent's own, as in the daemon.
	ConfigPath string
	StateDir   string

	// Owner is the UID that files the agent trusts must be owned by: 0,
	// except in tests that run without root. StateOwner is the same for
	// the records in StateDir.
	Owner      uint32
	StateOwner uint32

	// OpenSource opens a configured source. Nil means Config.NewSource.
	OpenSource func(daemon.Config) (source.Source, error)

	// PAMAuthUpdate runs pam-auth-update with args and returns its exit
	// status, to enable and remove the session hook's profile.
	PAMAuthUpdate func(args ...string) (status int, err error)

	// Authselect runs authselect with args on the RHEL family and returns
	// what it printed, both streams, and its exit status.
	Authselect func(args ...string) (out []byte, status int, err error)

	// family is the host's family of systems, which checkOS finds.
	family osrelease.Family
}

func (e *Enroller) say(format string, args ...any) {
	fmt.Fprintf(e.Out, format+"\n", args...)
}

func (e *Enroller) now() time.Time {
	if e.Clock != nil {
		return e.Clock()
	}
	return time.Now()
}

func (e *Enroller) source(cfg daemon.Config) (source.Source, error) {
	if e.OpenSource != nil {
		return e.OpenSource(cfg)
	}
	return cfg.NewSource(e.Owner)
}

// sourceConfig returns the source as the configuration will hold it.
func sourceConfig(o Options) (daemon.SourceConfig, error) {
	switch {
	case strings.HasPrefix(o.Bundle, "github:"):
		repo, err := gitsshsource.ParseRepo(strings.TrimPrefix(o.Bundle, "github:"))
		if err != nil {
			return daemon.SourceConfig{}, err
		}
		return daemon.SourceConfig{Type: "github-ssh", Repo: repo.String(), KeyFile: IdentityPath}, nil
	case strings.HasPrefix(o.Bundle, "/"):
		return daemon.SourceConfig{Type: "file", Path: o.Bundle}, nil
	case strings.HasPrefix(o.Bundle, "https://"):
		return daemon.SourceConfig{Type: "https", URL: o.Bundle}, nil
	}
	return daemon.SourceConfig{}, fmt.Errorf("the bundle is %q, and it must be an https URL or an absolute path, or github:OWNER/REPO", o.Bundle)
}

// where names a source's bundle for a message.
func where(s daemon.SourceConfig) string {
	if s.Repo != "" {
		return "github:" + s.Repo
	}
	return cmpOr(s.URL, s.Path)
}

// plan is an enrollment once its inputs are checked.
type plan struct {
	opts   Options
	anchor signing.Anchor
	source daemon.SourceConfig

	// held is the state's checkpoint before enrollment, if any.
	held *state.Checkpoint

	// running says whether the service was running at the start.
	running bool

	local, logins []string
}

// Enroll enrolls the host. It checks everything it can before it changes
// anything; then it makes each change only if the host does not have it
// already, so that a second run changes nothing and a run after a crash
// finishes the first.
func (e *Enroller) Enroll(ctx context.Context, o Options) (Outcome, error) {
	p, err := e.check(o)
	if err != nil {
		return 0, err
	}
	// A source read with the fetch key cannot fetch before the key
	// exists, and an admin lets the key read the repository only once the
	// host has shown its public half. So for it the identity comes first,
	// and is the one change made before the bundle is verified.
	var id *Identity
	if p.source.Type == "github-ssh" {
		if err := e.ensureDir(ConfigDir, 0o755); err != nil {
			return 0, err
		}
		if id, err = e.identity(true); err != nil {
			return 0, err
		}
	}
	if p.held == nil {
		if err := e.preverify(ctx, p, id); err != nil {
			return 0, err
		}
	}
	if err := e.setUp(p); err != nil {
		return 0, err
	}
	e.reportLocalWays(p.logins)
	if id == nil {
		if id, err = e.identity(false); err != nil {
			return 0, err
		}
	}
	if err := e.writeConfig(p, id); err != nil {
		return 0, err
	}
	if !p.running {
		// The service is not running, so enrollment is the only writer of
		// the records: it records the kind, makes the first commit itself,
		// and reconciles.
		if err := e.recordKind(p); err != nil {
			return 0, err
		}
		if err := e.tick(ctx); err != nil {
			return 0, err
		}
	}
	if err := e.installUnit(); err != nil {
		return 0, err
	}
	e.printEntry(p, id)
	return e.wait(ctx, p, id)
}

// check reads the options and the host, and changes nothing.
func (e *Enroller) check(o Options) (*plan, error) {
	p := &plan{opts: o}
	var err error
	if p.anchor, err = signing.ParseAnchor(o.Anchor); err != nil {
		return nil, fmt.Errorf("the anchor: %w", err)
	}
	if p.source, err = sourceConfig(o); err != nil {
		return nil, err
	}
	if p.opts.Name == "" {
		p.opts.Name = strings.ToLower(strings.SplitN(e.Hostname, ".", 2)[0])
	}
	if names.TagHostSecret(p.opts.Name) != nil {
		return nil, fmt.Errorf("the host name %q is not a host name of C1 (^[a-z][a-z0-9-]{0,62}$); give one with -name", p.opts.Name)
	}
	for _, t := range o.Tags {
		if names.TagRef(t) != nil {
			return nil, fmt.Errorf("the tag %q is not tag: and a tag name", t)
		}
	}
	if len(o.Tags) > 16 {
		return nil, errors.New("a host has 1 to 16 tags")
	}
	if o.Kind != verify.Protected && o.Kind != verify.Delegated {
		return nil, errors.New("give the host's kind with -kind protected or -kind delegated: the kind of its tags in the policy, which bunkhouse machine add prints")
	}

	// Already enrolled: with the same anchor and source, enrolling again
	// changes nothing; with others, it is refused.
	if b, err := e.Host.ReadFile(e.ConfigPath); err == nil {
		cfg, err := daemon.ParseConfig(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.ConfigPath, err)
		}
		if cfg.Anchor != o.Anchor || cfg.Source != p.source {
			return nil, fmt.Errorf("this host is enrolled already, with the anchor %s and the bundle at %s; run bunkhoused unenroll first to enroll it with others",
				cfg.Anchor, where(cfg.Source))
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	if err := e.checkOS(); err != nil {
		return nil, err
	}
	if err := e.checkInstalled(); err != nil {
		return nil, err
	}
	if e.family == osrelease.RHEL {
		if err := e.checkSELinux(); err != nil {
			return nil, err
		}
		if err := e.checkAuthselect(); err != nil {
			return nil, err
		}
	}
	if err := e.checkDirectory(); err != nil {
		return nil, err
	}
	if o.Kind == verify.Protected {
		if err := e.checkTailscaleSSH(); err != nil {
			return nil, err
		}
	}
	if p.local, p.logins, err = e.localAccounts(); err != nil {
		return nil, err
	}
	if slices.Contains(p.local, sshdrop.ProbeName) {
		return nil, fmt.Errorf("a local account is named %s, which enrollment uses to check sshd", sshdrop.ProbeName)
	}

	// The service may be running and writing the records, so they are
	// only read here.
	st, err := state.Read(e.StateDir, e.StateOwner)
	if err != nil {
		return nil, err
	}
	if err := e.checkSubIDs(st.InPlace.SubIDs); err != nil {
		return nil, err
	}
	p.held = st.Checkpoint
	if p.held != nil && p.held.OrgID != p.anchor.OrgID {
		return nil, fmt.Errorf("the agent's records are of %s and the anchor of %s; run bunkhoused unenroll first", p.held.OrgID, p.anchor.OrgID)
	}
	// R5: a machine keeps its kind. A host enrolled already keeps the kind
	// it recorded.
	if had := cmpOr(string(st.Kind), string(st.EnrolledKind)); had != "" && verify.Kind(had) != o.Kind {
		return nil, fmt.Errorf("this host is %s, and a machine keeps its kind; to make it %s, reinstall it and enroll it with new keys", had, o.Kind)
	}

	// systemd runs the agent, so a host without it is not enrolled.
	status, err := e.Host.Systemctl("is-active", UnitName)
	if err != nil {
		return nil, err
	}
	p.running = status == 0
	return p, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// checkOS refuses a system that v1.0 does not support (osrelease.Family),
// and keeps the family of one it does, which says how the host is set up.
func (e *Enroller) checkOS() error {
	b, err := e.Host.ReadFile(osrelease.Path)
	if err != nil {
		return fmt.Errorf("cannot tell which system this is: %w", err)
	}
	if e.family, err = osrelease.Detect(b); err != nil {
		return err
	}
	return nil
}

// hostFamily finds the host's family for unenrolling, which goes on even
// on a host checkOS would refuse: Debian's ways, unless os-release says
// the RHEL family.
func (e *Enroller) hostFamily() {
	if b, err := e.Host.ReadFile(osrelease.Path); err == nil {
		if f, err := osrelease.Detect(b); err == nil {
			e.family = f
			return
		}
	}
	e.family = osrelease.Debian
}

// checkInstalled checks that the three programs of the login path are
// where C4 puts them. sshd runs the key lookup only if it and every
// directory above it belong to root and nobody else may write them; `sshd
// -t` does not check that, so enrollment does.
func (e *Enroller) checkInstalled() error {
	module, err := ModulePath(e.family, e.GOARCH)
	if err != nil {
		return err
	}
	for _, p := range []string{AgentPath, KeyLookup, module} {
		info, err := e.Host.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s is not installed; install Bunkhouse first", p)
		}
		if err != nil {
			return err
		}
		if !info.Mode.IsRegular() || info.UID != e.Owner || info.Mode.Perm()&0o022 != 0 {
			return fmt.Errorf("%s must be a regular file owned by root that no one else may write", p)
		}
	}
	for dir := filepath.Dir(KeyLookup); ; dir = filepath.Dir(dir) {
		info, err := e.Host.Stat(dir)
		if err != nil {
			return err
		}
		if !info.Mode.IsDir() || info.UID != e.Owner || info.Mode.Perm()&0o022 != 0 {
			return fmt.Errorf("%s must be a directory owned by root that no one else may write, or sshd will not run the key lookup", dir)
		}
		if dir == "/" {
			return nil
		}
	}
}

// checkTailscaleSSH checks C3, condition 8, on a host enrolled as
// protected: "Tailscale's own SSH server is off". Tailscale itself may run;
// its SSH server logs in to accounts by Tailscale's own rules, with no key,
// which would put admin accounts within reach of anyone those rules name.
func (e *Enroller) checkTailscaleSSH() error {
	on, err := e.Host.TailscaleSSH()
	if err != nil {
		return fmt.Errorf("cannot tell whether Tailscale SSH is on (C3, Host safety conditions, condition 8): %w. A protected host enrolls only with it off: run tailscale set --ssh=false, then enroll again", err)
	}
	if on {
		return errors.New("the SSH server of Tailscale is on, and a protected host enrolls only with it off (C3, Host safety conditions, condition 8): it logs in to accounts by Tailscale's rules, with no security key. Run tailscale set --ssh=false, then enroll again. Tailscale itself can stay")
	}
	return nil
}

// checkDirectory refuses a host that takes accounts from a directory. C3,
// condition 7: the sshd drop-in excepts only "the accounts in the host's
// local files" and holds every other name to the key lookup, so each
// account from sssd, LDAP, winbind or a cloud login service would lose its
// SSH logins the moment the drop-in is installed.
func (e *Enroller) checkDirectory() error {
	sources, err := sshdrop.DirectorySources(e.Host)
	if err != nil {
		return fmt.Errorf("cannot tell where this host's accounts come from: %w", err)
	}
	if len(sources) == 0 {
		return nil
	}
	return fmt.Errorf("this host takes accounts from a directory: the passwd line of %s lists %s. Bunkhouse lets only the host's local accounts and the accounts it manages log in over SSH (C3, Host safety conditions, condition 7), so every account from the directory would be locked out. Enroll a host whose accounts are in its local files, or take the directory off it first",
		sshdrop.NsswitchPath, strings.Join(sources, " and "))
}

// The ranges a local sub-ID range must stay out of. C3, condition 1: "No
// local sub-ID range in /etc/subuid or /etc/subgid covers any ID in
// 10000-59999 or any part of the sub-ID pool." C1, Names and IDs: the pool
// is 1879048192-2147352575.
var managedRanges = [][2]uint64{{10000, 59999}, {1879048192, 2147352575}}

// checkSubIDs checks condition 1. The lines that the agent's records name
// as its own, on a host enrolled already, are not local ranges.
func (e *Enroller) checkSubIDs(own map[string]state.SubIDRecord) error {
	for _, file := range []string{"/etc/subuid", "/etc/subgid"} {
		b, err := e.Host.ReadFile(file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for n, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Split(line, ":")
			if len(fields) != 3 {
				return fmt.Errorf("%s, line %d: not name:start:count", file, n+1)
			}
			start, err1 := strconv.ParseUint(fields[1], 10, 32)
			count, err2 := strconv.ParseUint(fields[2], 10, 32)
			if err1 != nil || err2 != nil {
				return fmt.Errorf("%s, line %d: not name:start:count", file, n+1)
			}
			if count == 0 {
				continue
			}
			if rec, ok := own[fields[0]]; ok && uint64(rec.Start) == start && count == core.SubIDBlock {
				continue
			}
			end := start + count - 1
			for _, r := range managedRanges {
				if start <= r[1] && end >= r[0] {
					return fmt.Errorf("%s, line %d: the sub-ID range of %s, %d-%d, overlaps %d-%d, which Bunkhouse manages (C3, Host safety conditions, condition 1)",
						file, n+1, fields[0], start, end, r[0], r[1])
				}
			}
		}
	}
	return nil
}

// localAccounts returns the accounts of the host's own files, and those of
// them that can log in (sshdrop.LocalAccounts).
func (e *Enroller) localAccounts() (local, logins []string, err error) {
	return sshdrop.LocalAccounts(e.Host)
}

// preverify fetches the bundle and verifies it from the anchor, as the
// first commit will, before anything on the host is changed: C2,
// Enrollment, steps 1 and 2. A wrong anchor, a source that does not answer
// or an old bundle stops enrollment here. id is the identity when it is
// made already, for a source read with the fetch key.
func (e *Enroller) preverify(ctx context.Context, p *plan, id *Identity) error {
	src, err := e.source(daemon.Config{Source: p.source})
	if err != nil {
		return err
	}
	r, err := src.Fetch(ctx, source.Version{})
	if errors.Is(err, gitsshsource.ErrNoAccess) && id != nil {
		r, err = e.awaitAccess(ctx, p, id, src)
	}
	if err != nil {
		return fmt.Errorf("fetch the bundle: %w", err)
	}
	if r.NotModified {
		return errors.New("fetch the bundle: the source answered \"not modified\" to a first fetch")
	}
	wall := e.now().Unix()
	vs := verify.State{
		Pin:  p.anchor.Pin(),
		Held: verify.Held{Hash: p.anchor.SnapshotHash, PolicySerial: p.anchor.PolicySerial},
	}
	cand, err := e.Verifier.Verify(r.Bundle, vs, wall, wall)
	if err != nil {
		return fmt.Errorf("the bundle does not verify from the anchor: %w", err)
	}
	if end := cand.Payload.IssuedAt + cand.Head.TTL.Privileged; end <= wall {
		return fmt.Errorf("the bundle's privileged window ended at %s, before this host's clock, %s: publish a fresh bundle, or set the clock, and enroll again",
			stamp(end), stamp(wall))
	}
	// C3, condition 3: no sudo rule of the host's own names a group that
	// Bunkhouse manages, which would give root to whoever the unsigned
	// layer puts in it.
	named, _ := apply.SudoersGroups(e.Host)
	managed := map[string]string{core.PeopleGroup: core.PeopleGroup, "#" + strconv.Itoa(core.PeopleGID): core.PeopleGroup}
	for _, g := range cand.Payload.Groups {
		managed[strings.ToLower(g.Name)], managed["#"+strconv.FormatInt(g.GID, 10)] = g.Name, g.Name
	}
	for _, a := range cand.Payload.Accounts {
		managed[strings.ToLower(a.Username)], managed["#"+strconv.FormatInt(a.UID, 10)] = a.Username, a.Username
	}
	for _, n := range named {
		if g, ok := managed[n]; ok {
			return fmt.Errorf("the host's sudo rules name %%%s, and %s is a group that Bunkhouse manages (C3, Host safety conditions, condition 3): remove that rule from the host's sudo rules, then enroll", strings.TrimPrefix(n, "#"), g)
		}
	}
	// A tag that the signed snapshot has already must be of the kind
	// given. One that it does not have yet takes the kind when admins
	// sign it, and the host serves only under the kind given.
	for _, t := range p.opts.Tags {
		if tag, ok := cand.Snapshot.Tag(strings.TrimPrefix(t, "tag:")); ok && tag.Kind != p.opts.Kind {
			return fmt.Errorf("the signed policy has %s as %s, and -kind is %s: give the kind of the host's tags", t, tag.Kind, p.opts.Kind)
		}
	}
	e.say("The bundle verifies from the anchor: serial %d, signed policy %d, issued %s.", cand.Payload.Serial, cand.Snapshot.PolicySerial, stamp(cand.Payload.IssuedAt))
	return nil
}

// recordKind records the kind given at enrollment, before any snapshot is
// committed, unless the records hold a kind already: C2, Enrollment, step
// 4. The service is not running, so enrollment is the records' only writer.
func (e *Enroller) recordKind(p *plan) error {
	store, err := state.Create(e.StateDir, e.StateOwner)
	if err != nil {
		return err
	}
	defer store.Close()
	if st := store.State(); st.Kind != "" || st.EnrolledKind != "" {
		return nil
	}
	if err := store.Update(func(s *state.State) error { s.EnrolledKind = p.opts.Kind; return nil }); err != nil {
		return err
	}
	e.say("Recorded this host's kind: %s. It never operates under the other kind.", p.opts.Kind)
	return nil
}

// awaitAccess is the first fetch from a repository that does not let the
// fetch key read it yet. It prints the host's entry, whose fetch_key an
// admin adds to the repository by accepting the host, and fetches again
// until that is done or the wait is over.
func (e *Enroller) awaitAccess(ctx context.Context, p *plan, id *Identity, src source.Source) (source.Result, error) {
	e.printEntry(p, id)
	e.say("The bundle's repository, %s, does not let this host's fetch key read it yet. An admin accepts the host from this entry, which adds its fetch_key to the repository as a read-only deploy key.", where(p.source))
	if p.opts.Wait > 0 {
		e.say("Waiting up to %s for that. Nothing on this host is changed but %s until it is done.", p.opts.Wait, IdentityPath)
		deadline := e.now().Add(p.opts.Wait)
		for e.now().Before(deadline) {
			if err := e.Sleep(ctx, min(p.opts.Retry, deadline.Sub(e.now()))); err != nil {
				break
			}
			r, err := src.Fetch(ctx, source.Version{})
			if err == nil {
				e.say("The repository lets this host's fetch key read it.")
				return r, nil
			}
			if !errors.Is(err, gitsshsource.ErrNoAccess) {
				return source.Result{}, err
			}
		}
	}
	return source.Result{}, fmt.Errorf("%w; once an admin has accepted the host, run this command again", ErrNotAccepted)
}

func stamp(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// setUp makes the changes to the host that the login path needs, each
// only if it is not there: the key lookup's account, the directories, the
// sshd drop-in, the lookup module in nsswitch.conf, the session hook, and
// classic sudo as the command sudo. On the RHEL family the module and the
// session hook's PAM lines go in through authselect (setUpAuthselect). The
// drop-in comes before the module, so that no managed name resolves before
// sshd holds managed logins to their policy keys.
func (e *Enroller) setUp(p *plan) error {
	if err := e.keysUser(); err != nil {
		return err
	}
	var err error
	if p.local, p.logins, err = e.localAccounts(); err != nil {
		return err
	}
	for _, d := range []struct {
		path string
		mode fs.FileMode
	}{
		{ConfigDir, 0o755},
		// C4: "The two directories are owned by root with mode 0755".
		{VarDir, 0o755},
		{filepath.Dir(table.Path), 0o755},
		{keyfile.Dir, 0o755},
	} {
		if err := e.ensureDir(d.path, d.mode); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return err
	}
	if e.family == osrelease.RHEL {
		// Made here, they have the label of their parent; the
		// package's policy module gives the table and the keys their
		// own.
		if err := e.Host.Relabel(VarDir, true); err != nil {
			return err
		}
	}

	c := e.sshdCheck(p.local, p.logins)
	if p.held != nil {
		st, err := state.Read(e.StateDir, e.StateOwner)
		if err != nil {
			return err
		}
		if t := st.InPlace.Table; t != nil {
			for _, a := range t.Accounts {
				if len(c.Managed) < 20 {
					c.Managed = append(c.Managed, a.Name)
				}
			}
		}
	}
	if err := e.installDropIn(c); err != nil {
		return fmt.Errorf("sshd: %w", err)
	}
	if e.family == osrelease.RHEL {
		if err := e.setUpAuthselect(); err != nil {
			return err
		}
	} else if err := e.addModule(); err != nil {
		return err
	}
	if err := e.installSessionHook(); err != nil {
		return err
	}
	return e.classicSudo(p)
}

// keysUser creates the key lookup's account, or checks the one there. C4:
// "a local system account that the package creates for nothing else. The
// account has no password, no keys and a nologin shell."
func (e *Enroller) keysUser() error {
	lines, err := e.Host.Getent("passwd", "files", KeysUser)
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		if err := e.Host.AddSystemUser(KeysUser); err != nil {
			return err
		}
		if lines, err = e.Host.Getent("passwd", "files", KeysUser); err != nil {
			return err
		}
		e.say("Created the system account %s, which the key lookup runs as.", KeysUser)
	}
	if len(lines) != 1 {
		return fmt.Errorf("the account %s is not in the host's files", KeysUser)
	}
	fields := strings.Split(lines[0], ":")
	uid, err := strconv.ParseUint(fields[2], 10, 32)
	if len(fields) != 7 || err != nil || uid == 0 || uid >= 1000 || !slices.Contains(sshdrop.NoLogin[1:], fields[6]) {
		return fmt.Errorf("the account %s is there already, and is not a system account with a nologin shell: %s", KeysUser, lines[0])
	}
	return nil
}

// ensureDir makes a directory owned by root with mode, unless it is so
// already.
func (e *Enroller) ensureDir(path string, mode fs.FileMode) error {
	info, err := e.Host.Stat(path)
	if err == nil && info.Mode.IsDir() && info.UID == e.Owner && info.Mode.Perm() == mode {
		return nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return e.Host.MakeDir(path, mode)
}

// addModule lists the lookup module in nsswitch.conf, keeping the file as
// it was before the first change in NsswitchBackup.
func (e *Enroller) addModule() error {
	b, err := e.Host.ReadFile(NsswitchPath)
	if err != nil {
		return err
	}
	next, changed, err := AddModule(b)
	if err != nil || !changed {
		return err
	}
	if _, err := e.Host.Stat(NsswitchBackup); errors.Is(err, fs.ErrNotExist) {
		if err := e.Host.WriteFile(NsswitchBackup, b, 0o644); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := e.Host.WriteFile(NsswitchPath, next, 0o644); err != nil {
		return err
	}
	e.say("Listed the lookup module in %s; the file as it was is in %s.", NsswitchPath, NsswitchBackup)
	return nil
}

// identity reads the host's identity, or makes it the first time. With
// fetch set, an identity made before there were fetch keys gets one.
func (e *Enroller) identity(fetch bool) (*Identity, error) {
	b, err := e.Host.ReadFile(IdentityPath)
	if err == nil {
		info, err := e.Host.Stat(IdentityPath)
		if err != nil {
			return nil, err
		}
		if !info.Mode.IsRegular() || info.UID != e.Owner || info.Mode.Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s must be a regular file owned by root that only root may read", IdentityPath)
		}
		id, err := ParseIdentity(b)
		if err != nil || !fetch || id.FetchKey() != "" {
			return id, err
		}
		if err := id.AddFetchKey(e.Rand); err != nil {
			return nil, err
		}
		if err := e.Host.WriteFile(IdentityPath, id.Encode(), 0o600); err != nil {
			return nil, err
		}
		e.say("Made this host's fetch key, in %s.", IdentityPath)
		return id, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	id, err := NewIdentity(e.Rand, e.now())
	if err != nil {
		return nil, err
	}
	if err := e.Host.WriteFile(IdentityPath, id.Encode(), 0o600); err != nil {
		return nil, err
	}
	e.say("Made this host's identity key, age key and fetch key, in %s.", IdentityPath)
	return id, nil
}

// writeConfig writes the agent's configuration, unless it is there
// already. The tick, the jitter and the ttl of a configuration there
// already are kept.
func (e *Enroller) writeConfig(p *plan, id *Identity) error {
	// The host's own settings in a configuration there already, a shorter
	// ttl among them, are kept: the file is read as written, without the
	// defaults ParseConfig fills in. check has refused one with another
	// anchor or source, and one that does not parse.
	var cfg daemon.Config
	if old, err := e.Host.ReadFile(e.ConfigPath); err == nil {
		if err := json.Unmarshal(old, &cfg); err != nil {
			return fmt.Errorf("%s: %w", e.ConfigPath, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	cfg.Anchor, cfg.HostKey, cfg.Source, cfg.StateDir = p.opts.Anchor, id.HostKey(), p.source, ""
	if e.StateDir != daemon.DefaultStateDir {
		cfg.StateDir = e.StateDir
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := daemon.ParseConfig(b); err != nil {
		return err
	}
	return e.writeIfChanged(e.ConfigPath, b, 0o600)
}

// writeIfChanged writes a file unless it has that content and mode already.
func (e *Enroller) writeIfChanged(path string, content []byte, mode fs.FileMode) error {
	old, err := e.Host.ReadFile(path)
	if err == nil && bytes.Equal(old, content) {
		if info, err := e.Host.Stat(path); err == nil && info.Mode.IsRegular() && info.UID == e.Owner && info.Mode.Perm() == mode {
			return nil
		}
	}
	return e.Host.WriteFile(path, content, mode)
}

// configured returns the configuration written and its source.
func (e *Enroller) configured() (daemon.Config, source.Source, error) {
	b, err := e.Host.ReadFile(e.ConfigPath)
	if err != nil {
		return daemon.Config{}, nil, err
	}
	cfg, err := daemon.ParseConfig(b)
	if err != nil {
		return daemon.Config{}, nil, err
	}
	src, err := e.source(cfg)
	if err != nil {
		return daemon.Config{}, nil, err
	}
	return cfg, src, nil
}

// agent returns the agent of the configuration written, on this host. It
// holds the records' lock, so the service must not be running, and the
// caller closes its store. With create it makes the records if they are
// missing, as only enrollment does.
func (e *Enroller) agent(create bool) (*daemon.Agent, error) {
	cfg, src, err := e.configured()
	if err != nil {
		return nil, err
	}
	open := state.Open
	if create {
		open = state.Create
	}
	store, err := open(cfg.StateDir, e.StateOwner)
	if err != nil {
		return nil, err
	}
	return &daemon.Agent{Config: cfg, Source: src, Verifier: e.Verifier, Sys: e.Host, SSHD: e.Host, Store: store, Log: e.Log, Clock: e.Clock}, nil
}

// tick is the agent's tick, run once by enrollment: C2, Enrollment, steps 1
// to 3, and a reconcile. Enrollment fails if no checkpoint comes of it.
func (e *Enroller) tick(ctx context.Context) error {
	a, err := e.agent(true)
	if err != nil {
		return err
	}
	defer a.Store.Close()
	err = a.Tick(ctx)
	if a.Store.State().Checkpoint == nil {
		return fmt.Errorf("the first bundle: %w", err)
	}
	if err != nil {
		e.Log.Warn("the first tick", "error", err)
	}
	return nil
}

// installUnit installs the agent's systemd unit unless a package has, then
// enables and starts it, each unless it is so already.
func (e *Enroller) installUnit() error {
	if _, err := e.Host.Stat(PackagedUnitPath); errors.Is(err, fs.ErrNotExist) {
		old, err := e.Host.ReadFile(UnitPath)
		if err != nil || !bytes.Equal(old, packaging.Unit) {
			if err := e.Host.WriteFile(UnitPath, packaging.Unit, 0o644); err != nil {
				return err
			}
			if status, err := e.Host.Systemctl("daemon-reload", ""); err != nil {
				return err
			} else if status != 0 {
				return fmt.Errorf("systemctl daemon-reload exited with status %d", status)
			}
		}
	} else if err != nil {
		return err
	}
	for _, step := range [][2]string{{"is-enabled", "enable"}, {"is-active", "start"}} {
		status, err := e.Host.Systemctl(step[0], UnitName)
		if err != nil {
			return err
		}
		if status == 0 {
			continue
		}
		if status, err := e.Host.Systemctl(step[1], UnitName); err != nil {
			return err
		} else if status != 0 {
			return fmt.Errorf("systemctl %s %s exited with status %d", step[1], UnitName, status)
		}
	}
	return nil
}

// printEntry prints the host's entry for machines/enrolled.yaml, as C1 has
// it, and C2, Enrollment, step 4: "It prints its entry for
// machines/enrolled.yaml."
func (e *Enroller) printEntry(p *plan, id *Identity) {
	tags := "[" + strings.Join(p.opts.Tags, ", ") + "]"
	if len(p.opts.Tags) == 0 {
		tags = "[]  # 1 to 16 tags, such as tag:dev"
	}
	e.say("")
	e.say("This host's entry for machines/enrolled.yaml, under hosts:")
	e.say("")
	e.say("  %s:", p.opts.Name)
	e.say("    host_key: %q", id.HostKey())
	e.say("    age_recipient: %s", id.AgeRecipient())
	e.say("    tags: %s", tags)
	e.say("    enrolled_at: %s", id.CreatedAt.UTC().Format(time.RFC3339))
	if p.source.Type == "github-ssh" {
		// The comment names the host on the repository's list of deploy
		// keys.
		e.say("    fetch_key: %q", id.FetchKey()+" bunkhouse "+p.opts.Name)
	}
	e.say("")
}

// serving reports whether the agent's checkpoint lists the host under its
// own kind and a reconcile has completed under it: one has written the table since, or the
// agent's last tick, in which any commit is followed by its reconcile, ended
// without an error. A host that serves no account has no table to write: an
// admin-only host whose snapshot has no admin account yet, or a host whose
// tags let nobody log in.
func (e *Enroller) serving(id *Identity) (bool, error) {
	st, err := state.Read(e.StateDir, e.StateOwner)
	if err != nil {
		return false, err
	}
	// The last completed reconcile is of the checkpoint: one that completed
	// before the commit can have a now later than its issued_at.
	if st.Checkpoint == nil || st.LastReconcile < st.Checkpoint.IssuedAt || st.ReconciledPayload != st.Checkpoint.PayloadHash {
		return false, nil
	}
	if st.InPlace.Table == nil && (st.LastTick == nil || st.LastTick.Error != "") {
		return false, nil
	}
	h, ok := st.Checkpoint.Snapshot.HostByKey(id.HostKey())
	if !ok {
		return false, nil
	}
	// A host listed under the other kind serves nothing (R5).
	own := cmpOr(string(st.Kind), string(st.EnrolledKind))
	for _, name := range h.Tags {
		if t, ok := st.Checkpoint.Snapshot.Tag(name); !ok || (own != "" && string(t.Kind) != own) {
			return false, nil
		}
	}
	return true, nil
}

// wait waits until the agent serves a bundle that lists the host. While
// the service runs it is the only writer of the records, so waiting only
// reads: it fetches the bundle and looks, without trusting it, for the
// host. When the host is there it stops the service, runs one tick of the
// agent, which verifies the bundle, commits it and reconciles, and starts
// the service again.
func (e *Enroller) wait(ctx context.Context, p *plan, id *Identity) (Outcome, error) {
	if ok, err := e.serving(id); err != nil || ok {
		if ok {
			e.say("A bundle lists this host, and the agent serves it.")
			return Serving, nil
		}
		return 0, err
	}
	if p.opts.Wait <= 0 {
		e.say("Waiting for an admin to add this entry and publish a bundle that lists it. The agent's service checks for it every few minutes and applies it.")
		return Waiting, nil
	}
	e.say("Waiting up to %s for a bundle that lists this host. Stopping the wait is safe: the agent's service keeps checking.", p.opts.Wait)

	_, src, err := e.configured()
	if err != nil {
		return 0, err
	}
	deadline := e.now().Add(p.opts.Wait)
	var version source.Version
	// applied is the bundle last applied. The same bundle is applied only
	// once: a source that has no "not modified" answer gives it again at
	// each fetch, and an agent that did not come to serve it would not
	// serve it at a second try either.
	var applied [sha256.Size]byte
	for {
		if ok, err := e.serving(id); err != nil {
			return 0, err
		} else if ok {
			e.say("A bundle lists this host, and the agent serves it.")
			return Serving, nil
		}
		// The fetch ends at the deadline too.
		fetchCtx, cancel := context.WithTimeout(ctx, max(deadline.Sub(e.now()), time.Second))
		r, err := src.Fetch(fetchCtx, version)
		cancel()
		if err == nil && !r.NotModified {
			version = r.Version
			if sum := sha256.Sum256(r.Bundle); sum != applied && lists(r.Bundle, id.HostKey()) {
				applied = sum
				e.say("A bundle that lists this host is published; applying it.")
				if err := e.applyNow(ctx); err != nil {
					return 0, err
				}
				if ok, err := e.serving(id); err != nil {
					return 0, err
				} else if ok {
					e.say("A bundle lists this host, and the agent serves it.")
					return Serving, nil
				}
				e.say("The agent applied it and does not serve this host; journalctl -u %s shows why.", UnitName)
			}
		}
		if !e.now().Before(deadline) {
			break
		}
		if err := e.Sleep(ctx, min(p.opts.Retry, deadline.Sub(e.now()))); err != nil {
			break
		}
	}
	e.say("No bundle lists this host yet. The agent's service keeps checking, and applies the first one that does; journalctl -u %s shows what it does.", UnitName)
	return Waiting, nil
}

// applyNow stops the service, runs one tick of the agent and starts the
// service again, whatever the tick came to.
func (e *Enroller) applyNow(ctx context.Context) error {
	if status, err := e.Host.Systemctl("stop", UnitName); err != nil || status != 0 {
		return errors.Join(err, fmt.Errorf("systemctl stop %s exited with status %d", UnitName, status))
	}
	tickErr := e.tick(ctx)
	if status, err := e.Host.Systemctl("start", UnitName); err != nil || status != 0 {
		return errors.Join(tickErr, err, fmt.Errorf("systemctl start %s exited with status %d", UnitName, status))
	}
	return tickErr
}

// lists reports whether a bundle's snapshot names hostKey, read without
// verifying anything: it decides only whether to restart the agent, which
// verifies the bundle before it uses it.
func lists(bundle []byte, hostKey string) bool {
	env, err := signing.ParseOuterEnvelope(bundle)
	if err != nil {
		return false
	}
	p, err := outer.Parse(env.Payload)
	if err != nil {
		return false
	}
	s, err := signing.ParseSnapshot(p.Privileged.Payload)
	if err != nil {
		return false
	}
	for _, h := range s.Hosts {
		if "ed25519:"+signing.EncodeBase64(h.HostKey) == hostKey {
			return true
		}
	}
	return false
}
