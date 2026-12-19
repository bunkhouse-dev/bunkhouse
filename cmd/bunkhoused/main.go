// Command bunkhoused is the host agent. It runs as root on every enrolled
// host, fetches the signed bundle, verifies it and applies it.
//
//	bunkhoused [-config /etc/bunkhouse/agent.json] [-once]
//	bunkhoused enroll -anchor <anchor> -bundle <url, path or github:OWNER/REPO> [options]
//	bunkhoused unenroll
//	bunkhoused tick [-wait 1m]
//	bunkhoused session-open
//	bunkhoused secret reseal NAME --snapshot HASH
//	bunkhoused clear-binding account NAME | group NAME | subid UID
//
// It reconciles at start, then fetches, verifies, commits and reconciles at
// every tick until it is stopped. With -once it does one tick and exits,
// with status 1 if anything failed. It logs to standard error. SIGUSR1
// makes the running agent tick at once; bunkhoused tick sends it and waits
// for the reconcile, so that a removal is applied now and not within the
// next few minutes.
//
// enroll makes this host a delegated Bunkhouse host and prints its entry for
// machines/enrolled.yaml; unenroll takes it back out. See package
// internal/agent/enroll. enroll exits with status 0 when a bundle lists the
// host and the agent serves it, and with status 3 when the host is set up
// and waits for an admin to list it; the service then picks the bundle up.
// With a bundle on GitHub it exits with status 4 when the repository does
// not let the host's fetch key read it yet: the host has made its identity
// and printed its entry, and the same command enrolls it once an admin has
// accepted it.
//
// session-open is the session hook, which pam_exec runs as root at the
// start of a managed account's session; it runs itself again as the account
// and never fails. session-open --homes, from pam_exec before pam_systemd,
// holds a shared homes mount back when its server does not answer, and
// wakes the agent. /etc/profile.d/bunkhouse.sh runs session-open --notices
// as the account in an interactive login. secret reseal, run by root, writes
// a new file for a root-only secret this host delivers, for the expected
// recipients of the checkpoint's snapshot (C3, "Resealing a root-only
// secret"), so that bunkhouse secret sync needs nobody to type its value.
// clear-binding, run by root while the service is stopped, removes one
// binding from the agent's records (C3, What the host remembers: "An
// operator clears one").
//
// It must not link CLI-only packages. The test in internal/fence lists them
// and fails if one is linked.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/enroll"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	wake = make(chan struct{}, 1)
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	go func() {
		for range usr1 {
			select {
			case wake <- struct{}{}:
			default: // a wake is pending already
			}
		}
	}()
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, uint32(os.Geteuid()))
	stop()
	os.Exit(code)
}

// wake receives when the agent is sent SIGUSR1. It is nil in tests.
var wake chan struct{}

// run is the daemon. euid is the user it runs as, which must be root: the
// configuration it trusts must be root's, and it writes system files. Help
// is shown to anyone; everything else needs root.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, euid uint32) int {
	if len(args) > 0 && args[0] == "session-open" {
		return sessionOpenCommand(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "enroll" || args[0] == "unenroll" || args[0] == "tick" || args[0] == "secret" || args[0] == "clear-binding") {
		root := func() bool {
			if euid != 0 {
				fmt.Fprintf(stderr, "bunkhoused %s: must run as root\n", args[0])
				return false
			}
			return true
		}
		newE := func() *enroll.Enroller { return newEnroller(stdout, stderr) }
		switch args[0] {
		case "enroll":
			return enrollCommand(ctx, newE, args[1:], stderr, root)
		case "unenroll":
			return unenrollCommand(newE, args[1:], stderr, root)
		case "secret":
			return secretCommand(args[1:], stdout, stderr, root)
		case "clear-binding":
			return clearBindingCommand(args[1:], stdout, stderr, root)
		}
		return tickCommand(ctx, args[1:], stdout, stderr, root, systemctl)
	}
	fs := flag.NewFlagSet("bunkhoused", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", daemon.DefaultConfigPath, "the agent's configuration `file`")
	once := fs.Bool("once", false, "do one tick and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "bunkhoused: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if euid != 0 {
		fmt.Fprintln(stderr, "bunkhoused: must run as root")
		return 1
	}
	return serve(ctx, *configPath, *once, stderr, 0)
}

// serve loads the configuration, which owner must own, and runs the agent.
func serve(ctx context.Context, configPath string, once bool, stderr io.Writer, owner uint32) int {
	log := newLog(stderr)
	cfg, err := daemon.LoadConfig(configPath, owner)
	if err != nil {
		log.Error("configuration", "error", err)
		return 1
	}
	agent, err := daemon.New(cfg, owner, log)
	if err != nil {
		log.Error("start", "error", err)
		return 1
	}
	defer agent.Store.Close()
	agent.Wake = wake
	if once {
		if err := agent.Tick(ctx); err != nil {
			log.Error("tick", "error", err)
			return 1
		}
		return 0
	}
	if err := agent.Run(ctx); err != nil {
		log.Error("run", "error", err)
		return 1
	}
	return 0
}
