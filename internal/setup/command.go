// Package setup is `bunkhouse init`: it starts an organisation and sets up
// where its policy lives, from the practical guide's "Before the first
// machine", so that nothing there is left to do by hand but what a host's
// API does not allow.
//
// On a terminal and with no options, init asks each question with a
// default and a one-line reason; every question has an option, so a script
// runs init with --yes and no questions. It shows a summary and asks once
// before it creates anything. Then it:
//
//  1. makes the local Git repository (policyhost/localgit);
//  2. has the host make the repositories first, then the protections and
//     the build job, and store the bundle key and the build job's deploy
//     key, which it makes here and never writes to disk (policyhost/github,
//     or nothing more for local Git);
//  3. writes the tree and starts the organisation: admins.yaml, version 1
//     of the admins chain and the first snapshot (internal/author), and
//     commits them;
//  4. pushes, and has the host protect the branch, take the anchor and
//     start the first build;
//  5. keeps its settings in the admin's configuration directory, readable
//     by the admin only.
//
// `bunkhouse init --check` reads everything init set up and says, in plain
// words, how it has drifted; `--repair` fixes what it can after asking.
//
// It is CLI-only: the host agent must not link it (internal/fence).
package setup

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/termfmt"
	"bunkhouse.io/internal/version"
	"bunkhouse.io/packaging"
)

// deps are the parts of the world init uses, so that tests can stand in
// for them.
type deps struct {
	now       func() time.Time
	getenv    func(string) string
	configDir func() (string, error)
	home      func() (string, error)
	lookPath  func(string) (string, error)
	run       func(ctx context.Context, program string, args ...string) (string, error)

	// terminal says whether standard input is a terminal: init asks
	// questions only then.
	terminal func(env *cli.Env) bool

	// signer signs in place of ssh-keygen when not nil: tests.
	signer func(path string) (signer.Signer, error)

	// githubAPI is GitHub's API when --github-api is not given; empty
	// means api.github.com. http sends GitHub's requests; gitURL, when
	// set, is where the first commit goes in place of GitHub: tests.
	githubAPI string
	http      *http.Client
	gitURL    func(owner, repo string) string

	// gitEnv is added to every git command: tests.
	gitEnv []string

	// wait is how long the GitHub backend waits between tries.
	wait time.Duration

	// version is this bunkhouse's version: version.Version, or the
	// tests'.
	version string

	// remote runs a command on a machine over ssh, with stdin, for
	// machine add --ssh: runRemote, or the tests' machine.
	remote remoteRun

	// releaseSigners is the release key, as packaging.ReleaseSigners
	// holds it, or the tests'. releaseBase is where anyone can download
	// the latest release's files, as packaging.ReleaseBase returns it, or
	// the tests'.
	releaseSigners []byte
	releaseBase    string

	// browser opens a page in the person's browser: the GitHub pages that
	// make the sync job's GitHub App. The host also prints the address.
	browser func(url string) error

	// tailscaleAPI is Tailscale's API for init --tailscale; empty means
	// api.tailscale.com.
	tailscaleAPI string

	// random is where approval and request ids are drawn from: nil for
	// crypto/rand, or the tests'.
	random io.Reader

	// approveNow is the clock approve issues tickets by: nil for the
	// system's, or a test's that compares two tickets.
	approveNow func() time.Time
}

func osDeps() deps {
	return deps{
		now:       time.Now,
		getenv:    os.Getenv,
		configDir: os.UserConfigDir,
		home:      os.UserHomeDir,
		lookPath:  exec.LookPath,
		run:       github.RunProgram,
		version:   version.Version,
		remote:    runRemote,
		// The pinned release key and public release address.
		releaseSigners: packaging.ReleaseSigners,
		releaseBase:    packaging.ReleaseBase(),
		browser:        openBrowser,
		terminal: func(env *cli.Env) bool {
			return terminalFD(env.Stdin) >= 0
		},
	}
}

// Init returns the bunkhouse init command.
func Init() cli.Command { return initCommand(osDeps()) }

const usage = `usage: bunkhouse init [options]
       bunkhouse init --check | --repair [--org ORG_ID]
       bunkhouse init --cosign --key KEY [--dir DIR]
       bunkhouse init --tailscale [--org ORG_ID]

Starts an organisation and sets up where its policy lives. On a terminal,
init asks for whatever the options do not give, each with a default; with
--yes it asks nothing. It shows a summary and asks once before it creates
anything.

  --host github (the default) makes two private GitHub repositories, one
  for the policy and one that holds only the published bundle, protects the
  policy's default branch, sets up the build job with its own deploy key on
  the bundle's repository and its secrets, pushes the first commit and
  starts the first build. Each machine reads the bundle with a read-only
  deploy key of its own, added when the machine is accepted. init works
  with your GitHub login: the token of "gh auth token", or GITHUB_TOKEN.

  GitHub Free refuses a ruleset for a private repository, and may refuse
  an environment. Where GitHub refuses one, init says what going on without
  it leaves open and asks; with --yes it needs --allow-unprotected. --check
  reports each protection that is missing, every time, and --repair adds it
  once GitHub allows it.

  A development build of bunkhouse has no release for the jobs to install,
  and its source may be private: init gives both jobs a read-only deploy
  key on the source (--dev-source), as a repository secret, to install it
  with.

  --host git keeps the policy in a local Git repository only.

  --host dir writes the files into a directory and commits nothing.

Once the organisation is started, init offers a first kind of machine, so
that the first machine needs no YAML: the delegated tag dev, where the
group team logs in and has sudo. It makes the group team too, with you in
it when it added you as a person, and signs the tag with your key. With
--yes it makes them unless --no-starter-tag is given.

Without an identity provider, init adds you as a person, with your signing
keys as your login keys. When the key you sign with is a hardware key, init
asks whether you log in with a normal SSH key instead, so that a login
needs no touch; the hardware key stays your admin key. --login-key gives
that key.

--check reads back everything init set up and says how it has drifted;
--repair fixes what it can, after asking, and finishes every step an init
that stopped part way did not reach. Running init again after such a stop
does the same. --cosign adds a further admin's signature to the first
record and snapshot.

--tailscale stores a Tailscale OAuth client, from
BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID and BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET
(and the tailnet from BUNKHOUSE_TAILSCALE_TAILNET, if set), as the build
job's secrets, after checking that it reads the tailnet policy file. From
then on the build job keeps Bunkhouse's block of Tailscale SSH rules in
the policy file in step after each publish. The client can change every
rule of the tailnet.

Options:
`

// options are the command line.
type options struct {
	team, domain, host, owner, repo, publishRepo, branch, dir string
	directory, tenant                                         string
	devSource                                                 string
	admins, adminGitHub, mergers                              multiFlag
	key, loginKey                                             string
	requireSK                                                 bool
	quorum                                                    string
	approvals                                                 int
	ttlLogin, ttlPrivileged                                   string
	bundleKey, bundleKeyExpires                               string
	bunkhouseVersion, githubAPI                               string
	yes, check, repair, cosign, allowUnprotected, tailscale   bool
	noStarterTag                                              bool
	org                                                       string
	name                                                      string

	// set are the options given on the command line, by name.
	set map[string]bool
}

func (o *options) given(name string) bool { return o.set[name] }

func initCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "init",
		Summary: "Start an organisation and set up where its policy lives.",
		Run: func(ctx context.Context, env *cli.Env, args []string) int {
			o, code := parse(env, args)
			if o == nil {
				return code
			}
			if o.githubAPI == "" {
				o.githubAPI = d.githubAPI
			}
			var err error
			switch {
			case o.check || o.repair:
				return checkCommand(ctx, env, d, o)
			case o.cosign:
				err = cosign(ctx, env, d, o)
			case o.tailscale:
				return tailscaleCommand(ctx, env, d, o)
			default:
				if s := unfinished(d); s != nil {
					// init stopped part way here: running it again
					// finishes every step it did not reach.
					fmt.Fprintf(env.Stdout, "init set up %s here and stopped before it finished: finishing it, as bunkhouse init --repair does.\n", s.OrgID)
					// With no anchor yet, nothing outside these
					// settings and the directory holds it.
					if a, err := configuredAnchor(d, s.OrgID); err == nil && a == "" {
						fmt.Fprintf(env.Stdout, "Its first record waits for co-signers. To give it up and start another organisation instead, remove %s first.\n", settingsPath(d, s.OrgID))
					}
					o.repair, o.org = true, s.OrgID
					return checkCommand(ctx, env, d, o)
				}
				err = start(ctx, env, d, o)
			}
			if err != nil {
				fmt.Fprintln(env.Stderr, termfmt.For(env.Stderr).Error(env.Prog, err.Error()))
				return cli.ExitFailure
			}
			return cli.ExitOK
		},
	}
}

func parse(env *cli.Env, args []string) (*options, int) {
	o := &options{set: map[string]bool{}}
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprint(env.Stderr, usage)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.team, "team", "", "the team's name, for the README and the repositories' descriptions")
	fs.StringVar(&o.domain, "domain", "", "the team's e-mail domain; with --directory google, the Google Workspace domain the sync job reads")
	fs.StringVar(&o.directory, "directory", "none", "where people come from: none (added by hand), google (Google Workspace) or microsoft (Microsoft Entra ID), which a sync job mirrors")
	fs.StringVar(&o.tenant, "tenant", "", "with --directory microsoft: the Entra tenant ID, a GUID")
	fs.StringVar(&o.host, "host", "github", "where the policy lives: github, git or dir")
	fs.StringVar(&o.owner, "owner", "", "the GitHub account or organisation that owns the repositories (default: yours)")
	fs.StringVar(&o.repo, "repo", "bunkhouse-policy", "the policy repository's name")
	fs.StringVar(&o.publishRepo, "publish-repo", "bunkhouse-bundles", "the repository that holds only the published bundle")
	fs.StringVar(&o.branch, "branch", "main", "the default branch: the accepted policy")
	fs.StringVar(&o.dir, "dir", "", "the working copy to make (default: ./REPO, or . with --host dir)")
	fs.Var(&o.admins, "admin", "an admin and one of their signing keys, NAME=KEY, where KEY is a .pub file, a key with its .pub beside it, or a key line; may be repeated; the first admin is you")
	fs.StringVar(&o.name, "name", "", "your display name as a person, such as \"Ana Okafor\" (default: your admin name)")
	fs.Var(&o.adminGitHub, "admin-github", "an admin's GitHub account, NAME=HANDLE: they review the signed files, and their keys are read from GitHub when no --admin gives one; may be repeated")
	fs.StringVar(&o.key, "key", "", "the key you sign with here (default: your only key)")
	fs.StringVar(&o.loginKey, "login-key", "", "a .pub file of a normal SSH key you log in to machines with, in place of your signing keys: for a hardware signing key, so that a login needs no touch")
	fs.BoolVar(&o.requireSK, "require-security-keys", false, "allow only security keys as admins' signing keys")
	fs.StringVar(&o.quorum, "quorum", "", "the quorums for admins, privileged and approval, as 2,1,1 (default: 1,1,1 for one admin, 2,1,1 for more)")
	fs.Var(&o.mergers, "merger", "a GitHub account that may merge to the policy repository; may be repeated (default: the admins' accounts)")
	fs.IntVar(&o.approvals, "approvals", -1, "approvals a merge needs (default: 1, or 0 when nobody but you can merge)")
	fs.StringVar(&o.ttlLogin, "ttl-login", "7d", "how long a host trusts a bundle for ordinary logins")
	fs.StringVar(&o.ttlPrivileged, "ttl-privileged", "24h", "how long a host trusts a bundle for admin accounts and sudo")
	fs.StringVar(&o.bundleKey, "bundle-key", "", "with --host git or dir: the first bundle key, NAME=ED25519, when you made it elsewhere (default: init makes one)")
	fs.StringVar(&o.bundleKeyExpires, "bundle-key-expires", "", "when the first bundle key expires, as 2027-03-17T09:30:00Z (default and most: 90 days from now)")
	fs.StringVar(&o.bunkhouseVersion, "bunkhouse-version", "", "the bunkhouse release the jobs install (default: this one's)")
	fs.StringVar(&o.githubAPI, "github-api", "", "GitHub's API, for GitHub Enterprise Server (default: https://api.github.com)")
	fs.StringVar(&o.devSource, "dev-source", "", "with a development build of bunkhouse: the Bunkhouse source, OWNER/REPO, that the jobs install it from, with a read-only deploy key there that init adds (default: "+github.ModuleSource()+")")
	fs.BoolVar(&o.allowUnprotected, "allow-unprotected", false, "where GitHub refuses a ruleset or an environment for a private repository, as GitHub Free does, go on without it (init says what that leaves open); with init or --repair")
	fs.BoolVar(&o.yes, "yes", false, "ask nothing: take the options and the defaults, and create without asking")
	fs.BoolVar(&o.noStarterTag, "no-starter-tag", false, "make no starter kind of machine: no tag dev and no group team")
	fs.BoolVar(&o.check, "check", false, "read back what init set up and say how it has drifted")
	fs.BoolVar(&o.repair, "repair", false, "like --check, then fix what can be fixed, after asking")
	fs.StringVar(&o.org, "org", "", "with --check or --repair: the organisation, when init set up more than one here")
	fs.BoolVar(&o.cosign, "cosign", false, "co-sign the first record and snapshot that another admin started")
	fs.BoolVar(&o.tailscale, "tailscale", false, "store the Tailscale OAuth client in BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID and _SECRET as the build job's secrets, which keep the tailnet's SSH rules in step")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, cli.ExitOK
		}
		return nil, cli.ExitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "%s: unexpected argument %q\n", env.Prog, fs.Arg(0))
		return nil, cli.ExitUsage
	}
	fs.Visit(func(f *flag.Flag) { o.set[f.Name] = true })
	modes := 0
	for _, m := range []bool{o.check, o.repair, o.cosign, o.tailscale} {
		if m {
			modes++
		}
	}
	switch {
	case modes > 1:
		fmt.Fprintf(env.Stderr, "%s: --check, --repair, --cosign and --tailscale are four modes; give one\n", env.Prog)
		return nil, cli.ExitUsage
	case o.cosign && o.key == "":
		fmt.Fprintf(env.Stderr, "%s: --cosign needs --key\n", env.Prog)
		return nil, cli.ExitUsage
	}
	switch o.host {
	case "github", "git", "dir":
	default:
		fmt.Fprintf(env.Stderr, "%s: --host is github, git or dir, not %q\n", env.Prog, o.host)
		return nil, cli.ExitUsage
	}
	return o, -1
}

// defaultVersion is the bunkhouse the jobs install: this release, v. A
// development build has no release to point at, so the jobs follow main
// until one is chosen with --bunkhouse-version.
func defaultVersion(v string) (string, bool) {
	if development(v) {
		return "main", false
	}
	return "v" + strings.TrimPrefix(v, "v"), true
}

// development reports whether v is the version of a development build.
func development(v string) bool { return strings.Contains(v, "-dev") || v == "" }

// anchorText is the anchor's text, or "" for none.
func anchorText(a *signing.Anchor) string {
	if a == nil {
		return ""
	}
	return a.String()
}

// startOrganisation calls author.Start, with the tests' signer when there
// is one.
func startOrganisation(ctx context.Context, env *cli.Env, d deps, g author.Genesis) (*signing.Anchor, error) {
	if d.signer != nil {
		s, err := d.signer(g.SignWith)
		if err != nil {
			return nil, err
		}
		g.Signer = s
	}
	return author.Start(ctx, env, g)
}

// multiFlag is a flag that may be given more than once.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// openBrowser opens url with xdg-open, or open on macOS, when either is on
// PATH, or on Windows with the handler for the address's scheme, and does
// not wait for the browser.
func openBrowser(url string) error {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
		if err := cmd.Start(); err != nil {
			return err
		}
		go cmd.Wait()
		return nil
	}
	for _, name := range []string{"xdg-open", "open"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		cmd := exec.Command(path, url)
		if err := cmd.Start(); err != nil {
			return err
		}
		go cmd.Wait()
		return nil
	}
	return errors.New("neither xdg-open nor open is on PATH")
}
