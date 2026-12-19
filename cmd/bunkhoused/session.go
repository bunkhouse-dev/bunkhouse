package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/agent/session"
)

// sessionOpenCommand is bunkhoused session-open: the session hook
// (internal/agent/session). pam_exec runs it as root; it runs itself again
// as the account. It never fails a session.
func sessionOpenCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return session.Main(ctx, args, session.Env{Stdout: stdout, Stderr: stderr, Getenv: os.Getenv, Agent: enroll.UnitName})
}

// identityPath is the host's identity file, which secret reseal reads the
// age key from. Tests change it.
var identityPath = identity.Path

// secretCommand is bunkhoused secret reseal NAME --snapshot HASH: C3,
// "Resealing a root-only secret". Only root runs it. It writes the new file
// to stdout and nothing else there; a refusal writes no file, names the
// check that failed on stderr and exits with status 1.
func secretCommand(args []string, stdout, stderr io.Writer, root func() bool) int {
	if len(args) == 0 || args[0] != "reseal" {
		fmt.Fprintln(stderr, "usage: bunkhoused secret reseal NAME --snapshot HASH")
		return 2
	}
	fs := flag.NewFlagSet("bunkhoused secret reseal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: bunkhoused secret reseal NAME --snapshot HASH")
		fs.PrintDefaults()
	}
	configPath := fs.String("config", daemon.DefaultConfigPath, "the agent's configuration `file`")
	snapshot := fs.String("snapshot", "", "the `hash` of the snapshot the new file is for: the checkpoint's")
	// NAME may come before the options or after them.
	rest := args[1:]
	var name string
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		name, rest = rest[0], rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return 2
		}
	}
	if name == "" || *snapshot == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if !root() {
		return 1
	}
	cfg, err := daemon.LoadConfig(*configPath, configOwner)
	if err != nil {
		fmt.Fprintf(stderr, "bunkhoused secret reseal: %v\n", err)
		return 1
	}
	file, err := daemon.Reseal(cfg, configOwner, identityPath, name, *snapshot, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "bunkhoused secret reseal %s: refused: %v\n", name, err)
		return 1
	}
	if _, err := stdout.Write(file); err != nil {
		fmt.Fprintf(stderr, "bunkhoused secret reseal %s: %v\n", name, err)
		return 1
	}
	return 0
}
