package tailscale

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"bunkhouse.io/internal/build/accepted"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/tailscale/sshrules"
	"bunkhouse.io/internal/tailscale/sshrules/paste"
	"bunkhouse.io/internal/tailscale/tailnet"
	"bunkhouse.io/internal/tailscale/tailnet/tsapi"
)

// now is the command's clock. Tests replace it.
var now = time.Now

// maxPolicyFile is the most of a tailnet policy file --check reads.
const maxPolicyFile = 4 << 20

// Commands returns the bunkhouse commands this package owns.
func Commands() []cli.Command {
	return []cli.Command{{
		Name:    "tailscale",
		Summary: "Tailscale SSH rules that log people in to their own accounts.",
		Subcommands: []cli.Command{{
			Name:    "ssh-rules",
			Summary: "Print the tailnet policy file's ssh section, or check a policy file against it.",
			Run:     sshRules,
		}, {
			Name:    "sync",
			Summary: "Keep Bunkhouse's block of SSH rules in the tailnet policy file in step, through Tailscale's API.",
			Run:     syncRules,
		}},
	}}
}

// The environment variables bunkhouse tailscale sync reads its credential
// from: an OAuth client's ID and secret, or an API access token, and the
// tailnet (default "-", the credential's own).
const (
	EnvOAuthClientID     = "BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID"
	EnvOAuthClientSecret = "BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET"
	EnvAPIToken          = "BUNKHOUSE_TAILSCALE_API_TOKEN"
	EnvTailnet           = "BUNKHOUSE_TAILSCALE_TAILNET"
)

// apiBase is Tailscale's API. Tests replace it with their fake's.
var apiBase = tsapi.DefaultBaseURL

const usage = `usage: %s [options]

Prints the "ssh" section of the tailnet policy file, made from the accepted
policy: one rule for each person and delegated tag where they may log in,
from their email in people/people.yaml to their own account. Paste it over
the policy file's "ssh" section.

Never generated: rules for protected tags, admin accounts, root,
autogroup:nonroot or localpart:. Protected machines keep OpenSSH, with the
security key and tickets. A person whose email is missing, is not a plain
address a rule can name, or is shared with another active person is left
out, and the output lists them and why.

With --check FILE, reads a tailnet policy file instead and warns about any
rule that reaches a protected tag, grants root, autogroup:nonroot or a
localpart: mapping on a Bunkhouse tag, or lets anything but one person log
in on one; machines whose tags are not in tagOwners; and rules that are
missing or stale against the accepted policy. It exits 1 if it warns.

The accepted policy is read and checked as bunkhouse build reads it.

Options:
  --policy DIR     the policy directory (default: the current directory)
  --history KIND   where the accepted states are: git, dir or auto
                   (default auto: git when DIR is in a Git work tree)
  --rev REV        the accepted policy, with git history (default: the
                   branch origin/HEAD names, such as origin/main; fetch
                   first)
  --anchor ANCHOR  the anchor (default: $BUNKHOUSE_ANCHOR, then the anchor
                   file in the user's configuration directory)
  --check FILE     check the tailnet policy file FILE (HuJSON) instead of
                   printing the rules
`

const syncUsage = `usage: %s [options]

Puts the rules that bunkhouse tailscale ssh-rules prints into the tailnet
policy file through Tailscale's API: it replaces only Bunkhouse's own
block in the file's "ssh" section, between the comments
"// bunkhouse: begin" and "// bunkhouse: end", and keeps every other byte.
It shows the difference, has Tailscale validate the result, and writes it
only over the version it read: if someone else wrote the file meanwhile,
it reads it again, up to three times, and never overwrites their edit.

A file with no block gets one at the end of its "ssh" section, after
asking on a terminal, or with --yes. It refuses, and changes nothing, a
file with two blocks, a marker out of place, or text it cannot change
safely. Afterwards it warns, as ssh-rules --check does, about rules
outside the block that reach a protected tag, grant root, or let someone
log in as another account, and exits 1 if it warns.

The build job runs it after each publish when it has the credential
(bunkhouse init --tailscale stores it there).

The credential, from the environment: an OAuth client with the
policy_file scope in ` + EnvOAuthClientID + ` and
` + EnvOAuthClientSecret + `, or an API access token in
` + EnvAPIToken + `. ` + EnvTailnet + ` names the tailnet
(default: -, the credential's own). The credential can change every
network rule of the tailnet, not only these.

Options:
  --policy DIR     the policy directory (default: the current directory)
  --history KIND   where the accepted states are: git, dir or auto
                   (default auto: git when DIR is in a Git work tree)
  --rev REV        the accepted policy, with git history (default: the
                   branch origin/HEAD names, such as origin/main; fetch
                   first)
  --anchor ANCHOR  the anchor (default: $BUNKHOUSE_ANCHOR, then the anchor
                   file in the user's configuration directory)
  --dry-run        show the difference and have it validated; write nothing
  --yes            add Bunkhouse's block to a file that has none without
                   asking
`

type options struct {
	policy, historyKind, rev, anchor, check string
	dryRun, yes                             bool
}

// parse reads the options of ssh-rules, or with sync, of sync.
func parse(env *cli.Env, args []string, sync bool) (*options, int) {
	o := &options{}
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.policy, "policy", ".", "")
	fs.StringVar(&o.historyKind, "history", "auto", "")
	fs.StringVar(&o.rev, "rev", "", "")
	fs.StringVar(&o.anchor, "anchor", "", "")
	text := usage
	if sync {
		fs.BoolVar(&o.dryRun, "dry-run", false, "")
		fs.BoolVar(&o.yes, "yes", false, "")
		text = syncUsage
	} else {
		fs.StringVar(&o.check, "check", "", "")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(env.Stdout, text, env.Prog)
			return nil, cli.ExitOK
		}
		return nil, usageError(env, err.Error())
	}
	if fs.NArg() > 0 {
		return nil, usageError(env, fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	}
	if err := accepted.CheckKind(o.historyKind); err != nil {
		return nil, usageError(env, err.Error())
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

func sshRules(ctx context.Context, env *cli.Env, args []string) int {
	o, code := parse(env, args, false)
	if o == nil {
		return code
	}

	// Read the file first, so that a wrong path fails before the policy
	// is checked.
	var file []byte
	if o.check != "" {
		var err error
		if file, err = readFile(o.check); err != nil {
			return fail(env, err)
		}
	}

	in, code := acceptedInput(ctx, env, o)
	if code >= 0 {
		return code
	}

	if o.check == "" {
		if err := paste.New(env.Stdout).Put(ctx, sshrules.Generate(in)); err != nil {
			return fail(env, err)
		}
		return cli.ExitOK
	}
	warnings, err := sshrules.Check(file, in)
	if err != nil {
		return fail(env, fmt.Errorf("%s: %w", o.check, err))
	}
	if len(warnings) == 0 {
		fmt.Fprintln(env.Stdout, "no warnings: the ssh rules match the accepted policy")
		return cli.ExitOK
	}
	return warn(env, warnings)
}

// warn prints warnings and their count, and returns the exit code of a
// command that warned.
func warn(env *cli.Env, warnings []string) int {
	for _, w := range warnings {
		fmt.Fprintf(env.Stdout, "warning: %s\n", w)
	}
	if len(warnings) == 1 {
		fmt.Fprintln(env.Stdout, "1 warning")
	} else {
		fmt.Fprintf(env.Stdout, "%d warnings\n", len(warnings))
	}
	return cli.ExitFailure
}

// acceptedInput reads the accepted policy the options name, checked as the
// build checks it, or returns the exit code of a failure (else -1).
func acceptedInput(ctx context.Context, env *cli.Env, o *options) (sshrules.Input, int) {
	anchor, err := accepted.Anchor(o.anchor)
	if err != nil {
		return sshrules.Input{}, usageError(env, err.Error())
	}
	h, closeHistory, err := accepted.Open(ctx, o.policy, o.historyKind, o.rev)
	if err != nil {
		if errors.Is(err, accepted.ErrNoRev) {
			return sshrules.Input{}, usageError(env, err.Error())
		}
		return sshrules.Input{}, fail(env, err)
	}
	defer closeHistory()
	in, err := readAccepted(ctx, h, anchor)
	if err != nil {
		return sshrules.Input{}, fail(env, err)
	}
	return in, -1
}

func syncRules(ctx context.Context, env *cli.Env, args []string) int {
	o, code := parse(env, args, true)
	if o == nil {
		return code
	}
	// The credential first, so that a job without one fails before the
	// policy is read.
	pf, err := PolicyFile(os.Getenv)
	if err != nil {
		return usageError(env, err.Error())
	}
	in, code := acceptedInput(ctx, env, o)
	if code >= 0 {
		return code
	}
	opts := tailnet.Options{DryRun: o.dryRun, Yes: o.yes, Out: env.Stdout}
	if terminal(env.Stdin) {
		opts.Ask = asker(env)
	}
	out, err := tailnet.Sync(ctx, pf, in, opts)
	if out != nil {
		for _, w := range out.Validation {
			fmt.Fprintf(env.Stdout, "Tailscale warns: %s\n", w)
		}
	}
	if err != nil {
		return fail(env, err)
	}
	rules := fmt.Sprintf("%d rules for the delegated tags (%s)", len(out.Section.Rules), names(out.Section.Delegated))
	if len(out.Section.Rules) == 1 {
		rules = fmt.Sprintf("1 rule for the delegated tags (%s)", names(out.Section.Delegated))
	}
	switch {
	case !out.Changed:
		fmt.Fprintf(env.Stdout, "The tailnet policy file already holds Bunkhouse's %s: nothing to write.\n", rules)
	case o.dryRun:
		fmt.Fprintf(env.Stdout, "Dry run: the change above, %s, would be written; nothing was.\n", rules)
	case out.Added:
		fmt.Fprintf(env.Stdout, "Added Bunkhouse's block to the tailnet policy file: %s.\n", rules)
	default:
		fmt.Fprintf(env.Stdout, "Wrote Bunkhouse's block in the tailnet policy file: %s.\n", rules)
	}
	for _, l := range out.Section.LeftOut {
		fmt.Fprintf(env.Stdout, "Left out: %s: %s\n", l.Username, l.Reason)
	}
	if len(out.Warnings) > 0 {
		return warn(env, out.Warnings)
	}
	return cli.ExitOK
}

// PolicyFile returns the tailnet policy file in Tailscale's API, with the
// credential that getenv gives: an OAuth client, or an API access token.
func PolicyFile(getenv func(string) string) (tailnet.PolicyFile, error) {
	id, secret, token := getenv(EnvOAuthClientID), getenv(EnvOAuthClientSecret), getenv(EnvAPIToken)
	c := &tsapi.Client{BaseURL: apiBase, Tailnet: getenv(EnvTailnet)}
	switch {
	case (id != "" || secret != "") && token != "":
		return nil, fmt.Errorf("both an OAuth client (%s) and an API access token (%s) are set: give one", EnvOAuthClientID, EnvAPIToken)
	case id != "" && secret != "":
		c.Credential = &tsapi.OAuthClient{ID: id, Secret: secret, BaseURL: apiBase}
	case id != "" || secret != "":
		return nil, fmt.Errorf("an OAuth client needs both %s and %s", EnvOAuthClientID, EnvOAuthClientSecret)
	case token != "":
		c.Credential = tsapi.APIToken(token)
	default:
		return nil, fmt.Errorf("no Tailscale credential: set %s and %s to an OAuth client with the policy_file scope, or %s to an API access token", EnvOAuthClientID, EnvOAuthClientSecret, EnvAPIToken)
	}
	return c, nil
}

// terminal reports whether r is a terminal, where a person can answer.
func terminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// asker asks yes or no on the command's terminal; anything but y or yes
// is no.
func asker(env *cli.Env) func(string) (bool, error) {
	in := bufio.NewReader(env.Stdin)
	return func(q string) (bool, error) {
		fmt.Fprintf(env.Stderr, "%s [y/N] ", q)
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return false, err
		}
		a := strings.ToLower(strings.TrimSpace(line))
		return a == "y" || a == "yes", nil
	}
}

// names joins tag names with commas, or says none.
func names(n []string) string {
	if len(n) == 0 {
		return "none"
	}
	return strings.Join(n, ", ")
}

// readAccepted runs the release check on the accepted policy of h, as the build
// does, and reduces it to the input of the rules: the people, and the tags
// and their logins as the bundle built from it carries them. The kind of
// each tag and the machines come from the signed snapshot.
func readAccepted(ctx context.Context, h history.History, anchor signing.Anchor) (sshrules.Input, error) {
	v, err := release.Check(ctx, h, anchor, now())
	if err != nil {
		return sshrules.Input{}, err
	}
	defer v.Close()
	payload, err := derive.Outer(v.Policy, v.Snapshot)
	if err != nil {
		return sshrules.Input{}, err
	}

	in := sshrules.Input{Source: fmt.Sprintf("snapshot %d, state %s", v.Snapshot.PolicySerial, v.State.ID)}
	for _, p := range v.Policy.People {
		in.People = append(in.People, sshrules.Person{Username: p.Username, Email: p.Email.V, Active: p.Active()})
	}
	login := map[string][]string{}
	for _, t := range payload.Tags {
		login[t.Name] = t.Login
	}
	for _, t := range v.Snapshot.Tags {
		kind := sshrules.Protected
		if t.Kind == signing.Delegated {
			kind = sshrules.Delegated
		}
		in.Tags = append(in.Tags, sshrules.Tag{Name: t.Name, Kind: kind, Login: login[t.Name]})
	}
	for _, host := range v.Snapshot.Hosts {
		in.Hosts = append(in.Hosts, sshrules.Host{Name: host.Name, Tags: host.Tags})
	}
	return in, nil
}

// readFile reads a tailnet policy file of at most maxPolicyFile bytes.
func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPolicyFile {
		return nil, fmt.Errorf("%s is larger than %d bytes, which no tailnet policy file is", path, maxPolicyFile)
	}
	return data, nil
}
