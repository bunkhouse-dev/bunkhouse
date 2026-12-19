package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
)

// systemctl runs systemctl with args and returns its exit status.
func systemctl(args ...string) (int, error) {
	_, status, err := system.Exec("systemctl", args...)
	return status, err
}

// tickPoll is how often tick looks at the agent's records while it waits,
// and configOwner the owner the configuration and the records must have.
// Tests change both.
var (
	tickPoll           = 500 * time.Millisecond
	configOwner uint32 = 0
)

// tickCommand is bunkhoused tick: it sends the running agent SIGUSR1, which
// makes it fetch, verify, commit and reconcile at once, and waits until a
// tick that started after the signal has ended, so that whoever runs it
// knows a removal is applied. A tick that was running when the signal came
// may have fetched before the removal was published, so it does not count;
// one that ends with a failed fetch or reconcile is reported as failed. It
// never runs a tick itself: the service is the one writer of the agent's
// records while it runs.
func tickCommand(ctx context.Context, args []string, stdout, stderr io.Writer, root func() bool, systemctl func(args ...string) (int, error)) int {
	fs := flag.NewFlagSet("bunkhoused tick", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", daemon.DefaultConfigPath, "the agent's configuration `file`")
	wait := fs.Duration("wait", time.Minute, "how long to wait for the reconcile; 0 does not wait")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "bunkhoused tick: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if !root() {
		return 1
	}
	cfg, err := daemon.LoadConfig(*configPath, configOwner)
	if err != nil {
		fmt.Fprintf(stderr, "bunkhoused tick: %v\n", err)
		return 1
	}
	if status, err := systemctl("is-active", "--quiet", enroll.UnitName); err != nil || status != 0 {
		fmt.Fprintf(stderr, "bunkhoused tick: %s is not running: start it, or run bunkhoused -once\n", enroll.UnitName)
		return 1
	}
	asked := time.Now().UnixNano()
	if status, err := systemctl("kill", "--kill-whom=main", "--signal=SIGUSR1", enroll.UnitName); err != nil || status != 0 {
		fmt.Fprintf(stderr, "bunkhoused tick: could not signal %s (status %d): %v\n", enroll.UnitName, status, err)
		return 1
	}
	if *wait <= 0 {
		fmt.Fprintf(stdout, "Asked the agent to fetch and reconcile now; journalctl -u %s shows what it did.\n", enroll.UnitName)
		return 0
	}
	deadline := time.Now().Add(*wait)
	for time.Now().Before(deadline) {
		if t := lastTick(cfg.StateDir); t != nil && t.Started >= asked {
			at := time.Unix(0, t.Started).UTC().Format(time.RFC3339)
			if t.Error != "" {
				fmt.Fprintf(stderr, "bunkhoused tick: the agent's tick at %s failed: %s\n", at, t.Error)
				return 1
			}
			fmt.Fprintf(stdout, "The agent fetched and reconciled at %s.\n", at)
			return 0
		}
		select {
		case <-ctx.Done():
			return 1
		case <-time.After(tickPoll):
		}
	}
	fmt.Fprintf(stderr, "bunkhoused tick: no tick ended within %s; journalctl -u %s says why\n", *wait, enroll.UnitName)
	return 1
}

// lastTick reads how the agent's last tick ended from its records, or nil.
// It only reads, so it never competes with the agent.
func lastTick(stateDir string) *state.Tick {
	st, err := state.Read(stateDir, configOwner)
	if err != nil {
		return nil
	}
	return st.LastTick
}
