package setup_test

import (
	"slices"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
	"bunkhouse.io/internal/setup"
)

// bunkhouse secret and bunkhouse dotfiles list their subcommands; stubs
// marks a command whose subcommands are still stubs.
func TestSecretAndDotfilesStubs(t *testing.T) {
	for _, c := range []struct {
		command cli.Command
		subs    []string
		stubs   bool
	}{
		{setup.Secret(), []string{"add", "set", "edit", "get", "rotate", "grant", "revoke", "list", "sync", "key", "remove", "rotation-checklist"}, false},
		{setup.Dotfiles(), []string{"status", "diff", "push", "pull", "rm"}, false},
	} {
		commands := []cli.Command{c.command}
		for _, name := range c.subs {
			if c.stubs {
				clitest.CheckStub(t, commands, c.command.Name, name)
			}
		}
		got := clitest.Run(t, commands, c.command.Name, "--help")
		if listed := clitest.Listed(got.Stdout); got.Code != 0 || !slices.Equal(listed, c.subs) {
			t.Errorf("bunkhouse %s --help lists %q, want %q", c.command.Name, listed, c.subs)
		}
	}
}
