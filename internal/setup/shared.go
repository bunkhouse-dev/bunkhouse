package setup

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strings"

	"bunkhouse.io/internal/cli"
	policysource "bunkhouse.io/internal/policy/source"
)

// What other commands of the bunkhouse command reuse from here: reading the
// accepted policy as access reads it, and running a script on a machine as
// root over ssh as machine add --ssh does.

// AcceptedPolicy opens the accepted policy as bunkhouse access reads it:
// the accepted branch, as just fetched, of the working copy dir, the
// current directory or the one init set up for org; outside Git, the
// directory itself. It returns the policy's files and what was read. What
// the backends say as they work goes to env.Stderr.
func AcceptedPolicy(ctx context.Context, env *cli.Env, dir, org string) (policysource.Source, string, error) {
	return openAccepted(ctx, env, osDeps(), dir, org)
}

// openAccepted is AcceptedPolicy with d.
func openAccepted(ctx context.Context, env *cli.Env, d deps, dir, org string) (policysource.Source, string, error) {
	_, src, from, err := openAcceptedIn(ctx, env, d, dir, org)
	return src, from, err
}

// openAcceptedIn is openAccepted that also returns the working copy it
// read the accepted policy of.
func openAcceptedIn(ctx context.Context, env *cli.Env, d deps, dir, org string) (*workspace, policysource.Source, string, error) {
	ui := &prompter{in: bufio.NewReader(env.Stdin), out: env.Stderr, errOut: env.Stderr}
	w, err := openWorkspace(ctx, d, ui, dir, org, true)
	if err != nil {
		return nil, nil, "", err
	}
	if w.s != nil {
		// The host's credentials fetch the accepted policy, as status
		// fetches it; without them git's own are used.
		if host, err := hostFor(ctx, d, w.s, ui, hostAsk{}); err == nil {
			w.host = host
		}
	}
	src, from, err := acceptedFiles(ctx, w)
	return w, src, from, err
}

// CheckSSHTarget refuses a --ssh value that ssh could read as an option or
// that holds anything but a user, a host and a port.
func CheckSSHTarget(target string) error { return checkSSHTarget(target) }

// RunAsRoot runs script on target over ssh with sh -c, as root: through
// sudo -n unless the target logs in as root. It returns what the script
// wrote to its standard output; what it wrote to its standard error is in
// the error, when it fails.
func RunAsRoot(ctx context.Context, target, script string) ([]byte, error) {
	return runAsRoot(ctx, runRemote, target, script, nil)
}

// runAsRoot is RunAsRoot through remote, with stdin when it is not nil.
func runAsRoot(ctx context.Context, remote remoteRun, target, script string, stdin []byte) ([]byte, error) {
	cmd := "sh -c " + shellQuote(script)
	if !strings.HasPrefix(target, "root@") {
		cmd = "sudo -n " + cmd
	}
	var in io.Reader
	if stdin != nil {
		in = bytes.NewReader(stdin)
	}
	return remote(ctx, target, cmd, in)
}
