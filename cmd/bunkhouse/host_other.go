//go:build !linux

package main

import (
	"context"
	"fmt"

	"bunkhouse.io/internal/cli"
)

// hostCommands stands in for the host's bunkhouse status where the agent
// does not run. Enrolled hosts run Linux, and the agent's code is not built
// for anything else (internal/fence, fence 3), so here the command says
// where to run it.
func hostCommands() []cli.Command {
	return []cli.Command{{
		Name:    "status",
		Summary: "Show what the agent on this host last applied.",
		Run: func(_ context.Context, env *cli.Env, _ []string) int {
			fmt.Fprintf(env.Stderr, "%s: there is no policy here, and the report of a host's agent runs on an enrolled machine: run sudo %s status --host there\n", env.Prog, env.Prog)
			return cli.ExitFailure
		},
	}}
}
