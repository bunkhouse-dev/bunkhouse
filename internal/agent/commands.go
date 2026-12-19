package agent

import "bunkhouse.io/internal/cli"

// Commands returns the bunkhouse commands this package owns: status on a
// host, which bunkhouse status runs where there is no policy to show, or
// with --host.
func Commands() []cli.Command {
	return []cli.Command{statusCommand(hostDeps())}
}
