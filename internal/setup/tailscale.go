package setup

import (
	"context"
	"errors"
	"fmt"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/tailscale"
	"bunkhouse.io/internal/tailscale/sshrules/block"
	"bunkhouse.io/internal/tailscale/tailnet/tsapi"
)

// tailscaleCommand is init --tailscale: it checks the Tailscale OAuth
// client in the environment by reading the tailnet policy file with it,
// and stores it as the build job's secrets, so that the build job's
// tailscale job keeps Bunkhouse's block of SSH rules in step.
func tailscaleCommand(ctx context.Context, env *cli.Env, d deps, o *options) int {
	ui := newPrompter(env, d)
	if err := setUpTailscale(ctx, env, d, o, ui); err != nil {
		fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
		return cli.ExitFailure
	}
	return cli.ExitOK
}

func setUpTailscale(ctx context.Context, env *cli.Env, d deps, o *options, ui *prompter) error {
	s, err := findSettings(d, o.org)
	if err != nil {
		return err
	}
	if s.Host != "github" {
		return fmt.Errorf("--tailscale stores the OAuth client as the build job's secrets on GitHub, and this organisation's policy is on --host %s: set %s and %s where bunkhouse build runs, and run bunkhouse tailscale sync after it", s.Host, tailscale.EnvOAuthClientID, tailscale.EnvOAuthClientSecret)
	}
	id, secret, tn := d.getenv(tailscale.EnvOAuthClientID), d.getenv(tailscale.EnvOAuthClientSecret), d.getenv(tailscale.EnvTailnet)
	if id == "" || secret == "" {
		return fmt.Errorf("set %s and %s to the Tailscale OAuth client, made in Tailscale's admin console under Settings, Trust credentials, with Policy File: Write (the practical guide, \"Tailscale\"). They are read from the environment, never from the command line", tailscale.EnvOAuthClientID, tailscale.EnvOAuthClientSecret)
	}

	// The client works if it reads the policy file: a token, and the
	// read the job does first.
	pf := &tsapi.Client{BaseURL: d.tailscaleAPI, Tailnet: tn, HTTP: d.http,
		Credential: &tsapi.OAuthClient{ID: id, Secret: secret, BaseURL: d.tailscaleAPI, HTTP: d.http, Now: d.now}}
	body, _, err := pf.Read(ctx)
	if err != nil {
		return fmt.Errorf("the OAuth client does not read the tailnet policy file, so nothing was stored: %w", err)
	}
	where := "its own tailnet"
	if tn != "" {
		where = "the tailnet " + tn
	}
	ui.Say("The OAuth client reads the policy file of %s.", where)
	hasBlock := ""
	switch found, err := block.Find(body); {
	case err != nil:
		hasBlock = fmt.Sprintf("Fix the tailnet policy file by hand before any sync: %v", err)
	case !found:
		hasBlock = "The policy file has no Bunkhouse block yet, and the build job does not add one: run bunkhouse tailscale sync once by hand, with the same variables set, which shows the block and asks."
	default:
		hasBlock = "The policy file has Bunkhouse's block: the build job keeps it in step after each publish."
	}

	host, err := hostFor(ctx, d, s, ui, hostAsk{})
	if err != nil {
		return err
	}
	gh, ok := host.(*github.Host)
	if !ok {
		return errors.New("the settings say GitHub and the host is not")
	}
	where = fmt.Sprintf("the %s environment's secrets", github.Environment)
	if gh.NoEnvironment() {
		where = "REPOSITORY SECRETS, since GitHub refused an environment: a workflow on any branch could read them"
	}
	ui.Say("This stores the OAuth client as %s, %s and %s. Whoever holds it can change every rule of the tailnet, network access included, not only SSH.", where, github.TailscaleClientIDSecret, github.TailscaleClientSecretSecret)
	if !o.yes {
		if !d.terminal(env) {
			return errors.New("give --yes to store the client without asking")
		}
		ok, err := ui.Confirm("Store it?", false)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("nothing stored")
		}
	}
	if err := gh.SetTailscaleClient(ctx, id, secret, tn); err != nil {
		return err
	}
	ui.Say("Stored.")
	current, err := gh.BuildWorkflowCurrent(ctx)
	if err != nil {
		return err
	}
	if !current {
		ui.Say("The build workflow on %s is not this bunkhouse's, which has the tailscale job: run bunkhouse init --repair to bring it up to date.", s.Branch)
	}
	ui.Say("%s", hasBlock)
	return nil
}
