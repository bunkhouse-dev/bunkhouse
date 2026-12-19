package policy

import (
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/checkcmd"
	"bunkhouse.io/internal/setup"
)

// Commands returns the bunkhouse commands that work on the policy
// directory: init, check, sign, person, group, service-account, tag,
// folder, machine, nfs, bundle-key, approve, request, access and
// ssh-config, in the order help lists them.
//
// init is in internal/setup, which sets up where the policy lives and has
// internal/author start the organisation. sign and approve are in
// internal/author, and internal/setup completes them with what init set
// up: the key, the working copy, and how a change is committed and
// proposed. person, group, tag, folder, machine, nfs and request, the
// day-to-day commands, bundle-key, and access and ssh-config, which read
// the accepted policy as status does, are in internal/setup for the same
// reason. sign and approve are listed here and not by internal/signing,
// because the host agent links internal/signing and both need the policy
// loader, which imports internal/signing: the import would be a cycle and
// would put the loader in the agent. check is in internal/policy/checkcmd: it runs the build's
// release check, which imports the checks of internal/policy/check.
func Commands() []cli.Command {
	return []cli.Command{
		setup.Init(),
		checkcmd.Command(),
		setup.Sign(),
		setup.Person(),
		setup.Group(),
		setup.ServiceAccount(),
		setup.Tag(),
		setup.Folder(),
		setup.Machine(),
		setup.NFS(),
		setup.BundleKey(),
		setup.Approve(),
		setup.Request(),
		setup.Access(),
		setup.SSHConfig(),
	}
}

// SecretAndDotfiles returns bunkhouse secret and bunkhouse dotfiles, which
// work on secrets/, dotfiles/ and the people/ trees of the policy
// directory. Both are in internal/setup, for the same reason as person and
// machine; help lists them after enroll.
func SecretAndDotfiles() []cli.Command {
	return []cli.Command{setup.Secret(), setup.Dotfiles()}
}

// Status returns host, the commands of the host agent's package, with its
// status command taking the policy's view in: bunkhouse status shows the
// policy at a glance where there is one (internal/setup), and the host
// agent's report anywhere else, as C3 has it.
func Status(host []cli.Command) []cli.Command {
	out := make([]cli.Command, len(host))
	for i, c := range host {
		if c.Name == "status" {
			c = setup.Status(c)
		}
		out[i] = c
	}
	return out
}
