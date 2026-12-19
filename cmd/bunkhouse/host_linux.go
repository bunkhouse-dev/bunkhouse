//go:build linux

package main

import (
	"bunkhouse.io/internal/agent"
	"bunkhouse.io/internal/cli"
)

// hostCommands are the commands of the agent on an enrolled host: the
// host's bunkhouse status. Enrolled hosts run Linux, and so does the agent's
// code, so only the Linux build links it (internal/fence, fence 3).
func hostCommands() []cli.Command { return agent.Commands() }
