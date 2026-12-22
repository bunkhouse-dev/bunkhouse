package build

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/build/accepted"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/build/location/dirloc"
	"bunkhouse.io/internal/build/location/githubssh"
	"bunkhouse.io/internal/build/publish"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing"
)

// The environment variables the command reads.
const (
	// AnchorEnv holds the builder's anchor when --anchor is not given. C2,
	// Where trust starts: the tools "take the anchor from a command-line
	// option, the BUNKHOUSE_ANCHOR environment variable, or the user's own
	// configuration file."
	AnchorEnv = anchors.EnvAnchor

	// PublishKeyEnv holds the deploy key for a github-ssh: location: an
	// OpenSSH private key with write access to the repository.
	PublishKeyEnv = "BUNKHOUSE_PUBLISH_KEY"
)

// now is the clock of the command. Tests replace it.
var now = time.Now

// Commands returns the bunkhouse commands this package owns.
func Commands() []cli.Command {
	return []cli.Command{{
		Name:    "build",
		Summary: "Compile the policy repo into a signed bundle and publish it.",
		Run:     run,
	}}
}

const usage = `usage: %s [options]

Runs the release check on the accepted policy, builds bundle.json from it,
signs it with the bundle key and publishes it, replacing the published bundle
only if nothing else was published since it was read.

Options:
  --policy DIR           the policy directory (default: the current directory)
  --history KIND         where the accepted states are: git, dir or auto
                         (default auto: git when DIR is in a Git work tree)
  --rev REV              the commit to build, with git history (default: the
                         branch origin/HEAD names, the accepted policy, or
                         HEAD in a repository with no origin)
  --anchor ANCHOR        the builder's anchor (default: $BUNKHOUSE_ANCHOR, then
                         the anchor file in the user's configuration directory)
  --publish LOCATION     dir:PATH, where PATH is the bundle file or a directory
                         for bundle.json in it, or
                         github-ssh:OWNER/REPO[/PATH][@BRANCH], pushed over SSH
                         with the deploy key in $BUNKHOUSE_PUBLISH_KEY (PATH
                         defaults to bundle.json, BRANCH to main)
  --bundle-key-file FILE the bundle key, the base64 of the 32-byte Ed25519
                         seed (default: $BUNKHOUSE_BUNDLE_KEY; the file wins
                         when both are given)
  --first-publish        publish serial 1 where nothing is published yet
  --recover-above N      recovery: publish serial N+1 over a published bundle
                         that is missing, does not verify, or went backwards.
                         N is the highest serial any host shows. Never in a
                         scheduled job.
  --print-public-key     print the bundle key's public half, as admins.yaml
                         lists it, and exit
`

// options are the parsed command line.
type options struct {
	policy, historyKind, rev, anchor, publishTo, keyFile string
	firstPublish, printPublic                            bool
	recoverAbove                                         string
}

func parse(env *cli.Env, args []string) (*options, int) {
	o := &options{}
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.policy, "policy", ".", "")
	fs.StringVar(&o.historyKind, "history", "auto", "")
	fs.StringVar(&o.rev, "rev", "", "")
	fs.StringVar(&o.anchor, "anchor", "", "")
	fs.StringVar(&o.publishTo, "publish", "", "")
	fs.StringVar(&o.keyFile, "bundle-key-file", "", "")
	fs.BoolVar(&o.firstPublish, "first-publish", false, "")
	fs.StringVar(&o.recoverAbove, "recover-above", "", "")
	fs.BoolVar(&o.printPublic, "print-public-key", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(env.Stdout, usage, env.Prog)
			return nil, cli.ExitOK
		}
		return nil, usageError(env, err.Error())
	}
	if fs.NArg() > 0 {
		return nil, usageError(env, fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	}
	return o, -1
}

func usageError(env *cli.Env, msg string) int {
	fmt.Fprintf(env.Stderr, "%s: %s\nRun '%s -h' for the options.\n", env.Prog, msg, env.Prog)
	return cli.ExitUsage
}

func fail(env *cli.Env, err error) int {
	fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
	return cli.ExitFailure
}

func run(ctx context.Context, env *cli.Env, args []string) int {
	o, code := parse(env, args)
	if o == nil {
		return code
	}

	key, err := bundlekey.Load(o.keyFile, os.Getenv)
	if err != nil {
		return fail(env, err)
	}
	if o.printPublic {
		fmt.Fprintln(env.Stdout, bundlekey.Public(key))
		return cli.ExitOK
	}

	mode := publish.Normal
	var above int64
	switch {
	case o.firstPublish && o.recoverAbove != "":
		return usageError(env, "--first-publish and --recover-above are two modes; give one")
	case o.firstPublish:
		mode = publish.FirstPublish
	case o.recoverAbove != "":
		mode = publish.Recovery
		above, err = strconv.ParseInt(o.recoverAbove, 10, 64)
		if err != nil || above < 0 || above >= signing.MaxInt {
			return usageError(env, fmt.Sprintf("--recover-above %q is not a serial from 0 to 2^53 - 2", o.recoverAbove))
		}
	}

	anchor, err := configuredAnchor(o.anchor)
	if err != nil {
		return usageError(env, err.Error())
	}

	if o.publishTo == "" {
		return usageError(env, "no publishing location: give --publish")
	}
	loc, err := OpenLocation(o.publishTo)
	if err != nil {
		return usageError(env, err.Error())
	}

	h, closeHistory, err := accepted.Open(ctx, o.policy, o.historyKind, o.rev)
	if errors.Is(err, accepted.ErrNoRev) && !hasOrigin(ctx, o.policy) {
		// A repository with no origin has nowhere a change is proposed
		// and reviewed: what is checked out is what its admins committed.
		h, closeHistory, err = accepted.Open(ctx, o.policy, o.historyKind, "HEAD")
	}
	if errors.Is(err, accepted.ErrNoRev) {
		return usageError(env, err.Error())
	}
	if err != nil {
		return fail(env, err)
	}
	defer closeHistory()

	r, err := publish.Publish(ctx, publish.Options{
		History:      h,
		Anchor:       anchor,
		Location:     loc,
		Key:          key,
		Mode:         mode,
		RecoverAbove: above,
		Clock:        now,
	})
	if err != nil {
		return fail(env, err)
	}
	for _, f := range r.FollowUps {
		fmt.Fprintf(env.Stderr, "follow-up: %s\n", f)
	}
	if w := expiryWarning(r); w != "" {
		fmt.Fprintln(env.Stderr, w)
	}
	report(env.Stdout, r)
	return cli.ExitOK
}

// expiryWarning is the warning a build gives from 14 days before the
// bundle key that signed expires, or "". A key lives at most 90 days and
// replacing it takes the admins' signatures, so the job that runs every few
// hours says so in its output while there is time.
func expiryWarning(r *publish.Result) string {
	const ahead = 14 * 24 * 60 * 60
	left := r.KeyNotAfter - r.IssuedAt
	if r.KeyNotAfter == 0 || left > ahead {
		return ""
	}
	days := left / (24 * 60 * 60)
	return fmt.Sprintf("warning: the bundle key %s expires at %s, in %d days. After that no bundle is published: admins add a new key to admins.yaml and sign, then the build job gets the new key.",
		r.KeyID, time.Unix(r.KeyNotAfter, 0).UTC().Format(time.RFC3339), days)
}

// report writes what was published.
func report(w io.Writer, r *publish.Result) {
	fmt.Fprintf(w, "published %s: serial %d of epoch %d, %d bytes\n", r.Location, r.Serial, r.Epoch, r.Size)
	if r.Previous != nil {
		fmt.Fprintf(w, "  replaced serial %d of epoch %d\n", r.Previous.Serial, r.Previous.Epoch)
	}
	if r.Mode != publish.Normal {
		fmt.Fprintf(w, "  mode: %s\n", r.Mode)
	}
	fmt.Fprintf(w, "  built from %s, snapshot %d, signed with %s\n", r.SourceID, r.PolicySerial, r.KeyID)
	fmt.Fprintf(w, "  tickets: %d live, in approvals\n", r.Tickets)
	fmt.Fprintf(w, "  lineage: %d snapshots; hosts holding snapshot %d or later can follow it\n", r.Lineage, r.Reaches)
	if r.Cut {
		fmt.Fprintf(w, "  lineage was cut short to fit the limits\n")
	}
	if r.Attempts > 1 {
		fmt.Fprintf(w, "  the published bundle changed during the build; published on attempt %d\n", r.Attempts)
	}
}

// configuredAnchor returns the builder's anchor: the option, then
// BUNKHOUSE_ANCHOR, then the user's configuration file, as for every tool
// (anchors.Store.Configured). CI sets the variable; a person running the
// build on their own machine may rely on the file.
func configuredAnchor(option string) (signing.Anchor, error) {
	store, err := anchors.DefaultStore()
	if err != nil && option == "" && os.Getenv(AnchorEnv) == "" {
		return signing.Anchor{}, err
	}
	c, err := store.Configured(strings.TrimSpace(option), strings.TrimSpace(os.Getenv(AnchorEnv)))
	if err != nil {
		return signing.Anchor{}, err
	}
	return c.Anchor, nil
}

// hasOrigin reports whether the Git repository at dir has a remote called
// origin.
func hasOrigin(ctx context.Context, dir string) bool {
	return exec.CommandContext(ctx, "git", "-C", dir, "remote", "get-url", "origin").Run() == nil
}

// OpenLocation opens a publishing location as --publish names it:
// dir:PATH, or github-ssh:OWNER/REPO[/PATH][@BRANCH] with the deploy key in
// $BUNKHOUSE_PUBLISH_KEY.
func OpenLocation(spec string) (location.Location, error) {
	switch {
	case strings.HasPrefix(spec, "dir:"):
		return dirloc.New(strings.TrimPrefix(spec, "dir:"))
	case strings.HasPrefix(spec, "github-ssh:"):
		key := os.Getenv(PublishKeyEnv)
		if strings.TrimSpace(key) == "" {
			return nil, errors.New("a github-ssh: location needs the deploy key in " + PublishKeyEnv)
		}
		return githubssh.New(githubssh.Config{Spec: strings.TrimPrefix(spec, "github-ssh:"), Key: []byte(key)})
	}
	return nil, fmt.Errorf("--publish %q is not dir:PATH or github-ssh:OWNER/REPO[/PATH][@BRANCH]", spec)
}
