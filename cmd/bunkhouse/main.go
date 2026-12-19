// Command bunkhouse is the Bunkhouse command-line tool.
//
// This file only joins the command lists that each workstream's package
// returns. A workstream adds and changes commands in its own package and does
// not edit this file. A new package gets its line here in a dedicated PR.
package main

import (
	"context"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"bunkhouse.io/internal/ansible"
	"bunkhouse.io/internal/build"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/dirsync"
	"bunkhouse.io/internal/migrate"
	"bunkhouse.io/internal/policy"
	"bunkhouse.io/internal/tailscale"
	"bunkhouse.io/internal/version"
)

// program returns the bunkhouse command with every workstream's commands, in
// the order that help lists them.
func program() *cli.Program {
	return &cli.Program{
		Name:    "bunkhouse",
		Summary: "Real Linux accounts, homes and secrets for shared machines.",
		Version: version.Version,
		Commands: slices.Concat(
			policy.Commands(),          // init, check, sign, person, machine, bundle-key, approve, access, ssh-config
			build.Commands(),           // build
			dirsync.Commands(),         // sync
			policy.SecretAndDotfiles(), // secret, dotfiles
			migrate.Commands(),         // migrate
			tailscale.Commands(),       // tailscale
			ansible.Commands(),         // ansible
			// status: the policy's at a glance where there is one, and the
			// host agent's report anywhere else (host_linux.go, host_other.go).
			policy.Status(hostCommands()),
		),
	}
}

func main() {
	// The first interrupt cancels the context, so a command can stop cleanly.
	// After it the signals act as usual again, so a second one ends a command
	// that did not stop.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		stop()
	}()

	env := &cli.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	os.Exit(program().Run(ctx, env, os.Args[1:]))
}
