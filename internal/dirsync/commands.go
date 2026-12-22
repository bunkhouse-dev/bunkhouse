package dirsync

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/dirsync/githubwrite"
	"bunkhouse.io/internal/dirsync/google"
	"bunkhouse.io/internal/dirsync/idp"
	"bunkhouse.io/internal/dirsync/microsoft"
	"bunkhouse.io/internal/githubapp"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
)

// Commands returns the bunkhouse commands this package owns.
func Commands() []cli.Command {
	return []cli.Command{command(osDeps())}
}

// The variables that configure the job's credential. None is policy: they
// say how the job reads, not what it mirrors.
const (
	EnvGoogleSubject          = "BUNKHOUSE_GOOGLE_SUBJECT"
	EnvGoogleKeyFile          = "BUNKHOUSE_GOOGLE_KEY_FILE"
	EnvGoogleWorkloadProvider = "BUNKHOUSE_GOOGLE_WORKLOAD_PROVIDER"
	EnvGoogleServiceAccount   = "BUNKHOUSE_GOOGLE_SERVICE_ACCOUNT"
	EnvMicrosoftClientID      = "BUNKHOUSE_MICROSOFT_CLIENT_ID"
	EnvMicrosoftClientSecret  = "BUNKHOUSE_MICROSOFT_CLIENT_SECRET"

	// The sync job's GitHub App, for --writer github-app: its ID and its
	// private key, PEM.
	EnvSyncAppID  = "BUNKHOUSE_SYNC_APP_ID"
	EnvSyncAppKey = "BUNKHOUSE_SYNC_APP_KEY"
)

const usage = `usage: bunkhouse sync [--policy DIR] [--dry-run] [--confirm-removals NAMES]
                      [--push [--writer github-token|github-app]] [--wait COMMAND]
       bunkhouse sync [--policy DIR] --verify BASE [--all]

Mirrors the people and groups of the identity provider that sync.yaml names
into people/people.yaml and people/idp-groups.yaml (C1, "sync.yaml").

A run reads everything first and changes nothing unless the listing is
complete. Phase one takes the removals: people suspended or deleted at the
identity provider, groups that are gone, members who left. If it would
remove, or take out of a group, more people than max_removals_per_run, the
run stops and names them; run again with --confirm-removals and exactly
those usernames. Phase two
adds and updates, once the removals are published. One bad entry in phase
two is skipped and reported, and the run then exits 1.

  --policy DIR   the policy directory, a Git working copy (default: .)
  --dry-run      say what both phases would change, and change nothing
  --confirm-removals NAMES
                 the exact usernames, comma-separated, the run may remove
                 or take out of a group
  --push         pull before each phase, and push each commit to the
                 branch checked out: that is what makes it accepted
  --wait COMMAND after phase one is pushed, run COMMAND with sh -c and
                 BUNKHOUSE_SYNC_COMMIT set; phase two runs once it succeeds.
                 Without it, a run that removes stops after phase one, and
                 the next run does phase two.
  --writer WAY   with --push, in GitHub Actions: how the job writes to the
                 policy repository. github-token: the job's own GITHUB_TOKEN
                 (GH_TOKEN), and a dispatch of the build workflow after each
                 push. github-app: a token of the sync job's GitHub App, from
                 BUNKHOUSE_SYNC_APP_ID and BUNKHOUSE_SYNC_APP_KEY.
  --verify BASE  check 13 on the commits after BASE up to HEAD that the
                 sync job made, each against its parent, and nothing else;
                 the build job runs it
  --all          with --verify: check every commit after BASE, as when the
                 sync job's own credential pushed them

Each phase is a commit by "bunkhouse sync". The credential for the
identity provider comes from the environment, and is read-only:

  google:    BUNKHOUSE_GOOGLE_SUBJECT, an admin of the domain to act as, and
             either BUNKHOUSE_GOOGLE_KEY_FILE, a service-account key file
             with domain-wide delegation, or, in GitHub Actions with
             id-token: write, BUNKHOUSE_GOOGLE_WORKLOAD_PROVIDER
             (projects/N/locations/global/workloadIdentityPools/P/providers/X)
             and BUNKHOUSE_GOOGLE_SERVICE_ACCOUNT
  microsoft: BUNKHOUSE_MICROSOFT_CLIENT_ID, and BUNKHOUSE_MICROSOFT_CLIENT_SECRET,
             or, in GitHub Actions with id-token: write, nothing more: the
             job's OIDC token is the app's federated credential
`

// deps are the parts of the world the command uses, so that tests can
// stand in for them.
type deps struct {
	getenv    func(string) string
	now       func() time.Time
	directory func(s *load.Sync, getenv func(string) string) (idp.Directory, error)
	namer     func() (Namer, error)
	writer    func(way string, getenv func(string) string) (Writer, error)
}

func osDeps() deps {
	return deps{
		getenv:    os.Getenv,
		now:       time.Now,
		directory: Backend,
		writer:    GitHubWriter,
		namer: func() (Namer, error) {
			exe, err := os.Executable()
			if err != nil {
				return nil, err
			}
			return ProcessNamer{Path: exe, Args: []string{"sync", ChildFlag}}, nil
		},
	}
}

func command(d deps) cli.Command {
	return cli.Command{
		Name:    "sync",
		Summary: "Sync people and groups from Google Workspace or Microsoft Entra ID.",
		Run: func(ctx context.Context, env *cli.Env, args []string) int {
			if IsChild(args) {
				return ChildMain(os.Args, env.Stdin, env.Stdout)
			}
			return run(ctx, env, d, args)
		},
	}
}

func run(ctx context.Context, env *cli.Env, d deps, args []string) int {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() { fmt.Fprint(env.Stderr, usage) }
	dir := fs.String("policy", ".", "")
	dry := fs.Bool("dry-run", false, "")
	confirm := fs.String("confirm-removals", "", "")
	push := fs.Bool("push", false, "")
	wait := fs.String("wait", "", "")
	writer := fs.String("writer", "", "")
	verify := fs.String("verify", "", "")
	all := fs.Bool("all", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cli.ExitOK
		}
		return cli.ExitUsage
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["verify"] {
		for _, other := range []string{"dry-run", "confirm-removals", "push", "wait", "writer"} {
			if set[other] {
				return usageError(env, "--verify checks commits and runs no sync: leave out --"+other)
			}
		}
		ok, err := Verify(ctx, *dir, *verify, *all, env.Stdout)
		if err != nil {
			fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
			return cli.ExitFailure
		}
		if !ok {
			fmt.Fprintf(env.Stderr, "%s: a commit of the sync job changed what it may not (C1, check 13)\n", env.Prog)
			return cli.ExitFailure
		}
		return cli.ExitOK
	}
	if *all {
		return usageError(env, "--all goes with --verify")
	}
	if *writer != "" && !*push {
		return usageError(env, "--writer says how the job pushes: give --push too")
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "%s: unexpected argument %q\n", env.Prog, fs.Arg(0))
		return cli.ExitUsage
	}
	o := Options{DryRun: *dry, Now: d.now}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "confirm-removals" {
			o.Confirmed = true
		}
	})
	for name := range strings.SplitSeq(*confirm, ",") {
		if name = strings.TrimSpace(name); name != "" {
			o.Confirm = append(o.Confirm, name)
		}
	}
	if *wait != "" {
		o.Wait = WaitCommand(*wait, *dir, env.Stdout, env.Stderr)
	}

	// sync.yaml says which identity provider to read.
	src, err := dirsource.Open(*dir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
		return cli.ExitFailure
	}
	p, _ := load.Load(src)
	src.Close()
	if p.Sync == nil {
		fmt.Fprintf(env.Stderr, "%s: %s has no sync.yaml that loads: run bunkhouse check, or set the identity provider up with bunkhouse init\n", env.Prog, *dir)
		return cli.ExitFailure
	}
	directory, err := d.directory(p.Sync, d.getenv)
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
		return cli.ExitFailure
	}
	namer, err := d.namer()
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
		return cli.ExitFailure
	}
	store := &GitStore{Dir: *dir, Push: *push}
	if *writer != "" {
		if store.Writer, err = d.writer(*writer, d.getenv); err != nil {
			fmt.Fprintf(env.Stderr, "%s: --writer: %v\n", env.Prog, err)
			return cli.ExitFailure
		}
	}
	return Run(ctx, env.Stdout, directory, store, namer, o)
}

// Backend returns the identity provider sync.yaml names, with the
// credential the environment configures.
func Backend(s *load.Sync, getenv func(string) string) (idp.Directory, error) {
	oidc := func(ctx context.Context, audience string) (string, error) {
		return idp.GitHubOIDC{
			RequestURL:   getenv("ACTIONS_ID_TOKEN_REQUEST_URL"),
			RequestToken: getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
			Audience:     audience,
			HTTP:         http.DefaultClient,
		}.IDToken(ctx)
	}
	switch s.Provider {
	case "google":
		subject := getenv(EnvGoogleSubject)
		if subject == "" {
			return nil, fmt.Errorf("%s is not set: the job reads the directory as an admin of %s, through domain-wide delegation", EnvGoogleSubject, s.Domain.V)
		}
		var cred idp.Credential
		switch keyFile, provider := getenv(EnvGoogleKeyFile), getenv(EnvGoogleWorkloadProvider); {
		case keyFile != "":
			data, err := os.ReadFile(keyFile)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", EnvGoogleKeyFile, err)
			}
			k, err := google.NewServiceAccountKey(data, subject)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", EnvGoogleKeyFile, err)
			}
			cred = k
		case provider != "":
			sa := getenv(EnvGoogleServiceAccount)
			if sa == "" {
				return nil, fmt.Errorf("%s is set and %s is not: workload identity federation acts as a service account", EnvGoogleWorkloadProvider, EnvGoogleServiceAccount)
			}
			cred = &google.WorkloadIdentity{Provider: provider, ServiceAccount: sa, Subject: subject, IDToken: oidc}
		default:
			return nil, fmt.Errorf("no Google credential: set %s, or %s and %s in GitHub Actions", EnvGoogleKeyFile, EnvGoogleWorkloadProvider, EnvGoogleServiceAccount)
		}
		return google.New(google.Config{Domain: s.Domain.V, Credential: cred}), nil
	case "microsoft":
		clientID := getenv(EnvMicrosoftClientID)
		if clientID == "" {
			return nil, fmt.Errorf("%s is not set: the job reads the directory as an app registration of the tenant", EnvMicrosoftClientID)
		}
		var cred idp.Credential
		if secret := getenv(EnvMicrosoftClientSecret); secret != "" {
			cred = &microsoft.ClientSecret{Tenant: s.Tenant.V, ClientID: clientID, Secret: secret}
		} else {
			if getenv("ACTIONS_ID_TOKEN_REQUEST_URL") == "" {
				return nil, fmt.Errorf("no Microsoft credential: set %s, or run in GitHub Actions with id-token: write and a federated credential on the app", EnvMicrosoftClientSecret)
			}
			cred = &microsoft.FederatedOIDC{Tenant: s.Tenant.V, ClientID: clientID, IDToken: oidc}
		}
		return microsoft.New(microsoft.Config{Credential: cred}), nil
	}
	return nil, fmt.Errorf("sync.yaml names the provider %q, which this bunkhouse does not know", s.Provider)
}

func usageError(env *cli.Env, msg string) int {
	fmt.Fprintf(env.Stderr, "%s: %s\n", env.Prog, msg)
	return cli.ExitUsage
}

// GitHubWriter returns the way the job writes to its policy repository on
// GitHub, from the variables GitHub Actions sets and the job's own.
func GitHubWriter(way string, getenv func(string) string) (Writer, error) {
	repo := getenv("GITHUB_REPOSITORY")
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" {
		return nil, errors.New("GITHUB_REPOSITORY is not OWNER/NAME: --writer is for GitHub Actions")
	}
	api := getenv("GITHUB_API_URL")
	switch way {
	case "github-token":
		token := getenv("GH_TOKEN")
		if token == "" {
			token = getenv("GITHUB_TOKEN")
		}
		if token == "" {
			return nil, errors.New("github-token needs the job's token in GH_TOKEN")
		}
		branch := getenv("GITHUB_REF_NAME")
		if branch == "" {
			return nil, errors.New("GITHUB_REF_NAME is not set: --writer is for GitHub Actions")
		}
		return &githubwrite.Token{API: api, Repo: repo, Branch: branch, Token: token}, nil
	case "github-app":
		id, err := strconv.ParseInt(getenv(EnvSyncAppID), 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("github-app needs the app's ID in %s; bunkhouse init --repair sets it", EnvSyncAppID)
		}
		key, err := githubapp.ParseKey([]byte(getenv(EnvSyncAppKey)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w; bunkhouse init --repair sets it", EnvSyncAppKey, err)
		}
		return &githubwrite.App{App: &githubapp.App{ID: id, Key: key, API: api}, Owner: owner, Repo: name, Server: getenv("GITHUB_SERVER_URL")}, nil
	}
	return nil, fmt.Errorf("%q: the ways are github-token and github-app", way)
}
