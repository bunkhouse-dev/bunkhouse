package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/paths"
)

// enroll's exit statuses beside 0, 1 and 2.
const (
	// waitingStatus: the host is set up and no bundle lists it yet.
	waitingStatus = 3

	// notAcceptedStatus: the bundle's repository does not let the host's
	// fetch key read it yet, and nothing but the identity is made.
	notAcceptedStatus = 4
)

// newEnroller returns the enroller of the real host, with the verification
// the agent has.
func newEnroller(stdout, stderr io.Writer) *enroll.Enroller {
	host, _ := os.Hostname()
	return &enroll.Enroller{
		Host:       system.Host{Root: paths.SystemRoot(), Run: system.Exec, Install: system.ExecFor(system.InstallLimit)},
		Out:        stdout,
		Log:        newLog(stderr),
		Verifier:   verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}},
		Rand:       rand.Reader,
		Sleep:      sleep,
		Getenv:     os.Getenv,
		Hostname:   host,
		GOARCH:     runtime.GOARCH,
		ConfigPath: daemon.DefaultConfigPath,
		StateDir:   daemon.DefaultStateDir,
		PAMAuthUpdate: func(args ...string) (int, error) {
			_, status, err := system.Exec("pam-auth-update", args...)
			return status, err
		},
		Authselect: enroll.ExecAuthselect,
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// enrollTags splits -tags at its commas into tag references, each tag:NAME
// whether it was given as NAME or as tag:NAME.
func enrollTags(s string) []string {
	var out []string
	for t := range strings.SplitSeq(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, "tag:"+strings.TrimPrefix(t, "tag:"))
		}
	}
	return out
}

// enrollCommand and unenrollCommand make the enroller with newE once the
// command line is read and root() allows it, so that help needs nothing of
// the host.
func enrollCommand(ctx context.Context, newE func() *enroll.Enroller, args []string, stderr io.Writer, root func() bool) int {
	fs := flag.NewFlagSet("bunkhoused enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o enroll.Options
	var tags, kind string
	fs.StringVar(&o.Anchor, "anchor", "", "the organisation's `anchor`, bha1:...")
	fs.StringVar(&o.Bundle, "bundle", "", "where the bundle is: an https `URL`, an absolute path, or github:OWNER/REPO[/PATH][@BRANCH], read over SSH with this host's own fetch key")
	fs.StringVar(&o.Name, "name", "", "the host's `name` in machines/enrolled.yaml (default: its host name)")
	fs.StringVar(&tags, "tags", "", "the host's tags in machines/enrolled.yaml, such as `dev` or tag:dev, separated by commas")
	fs.StringVar(&kind, "kind", "", "the host's `kind`, protected or delegated: the kind of its tags, which it keeps for good (required)")
	fs.DurationVar(&o.Wait, "wait", 15*time.Minute, "how long to wait for a bundle that lists the host; 0 does not wait")
	fs.DurationVar(&o.Retry, "retry", 15*time.Second, "how often to look for that bundle while waiting")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "bunkhoused enroll: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if o.Anchor == "" || o.Bundle == "" {
		fmt.Fprintln(stderr, "bunkhoused enroll: -anchor and -bundle are required")
		return 2
	}
	if kind != string(verify.Protected) && kind != string(verify.Delegated) {
		fmt.Fprintln(stderr, "bunkhoused enroll: -kind is required: protected or delegated, the kind of the host's tags, which bunkhouse machine add prints")
		return 2
	}
	o.Kind = verify.Kind(kind)
	if o.Retry <= 0 {
		fmt.Fprintln(stderr, "bunkhoused enroll: -retry must be positive")
		return 2
	}
	o.Tags = enrollTags(tags)
	if !root() {
		return 1
	}
	outcome, err := newE().Enroll(ctx, o)
	if err != nil {
		fmt.Fprintf(stderr, "bunkhoused enroll: %v\n", err)
	}
	return enrollStatus(outcome, err)
}

// enrollStatus is enroll's exit status.
func enrollStatus(outcome enroll.Outcome, err error) int {
	switch {
	case errors.Is(err, enroll.ErrNotAccepted):
		return notAcceptedStatus
	case err != nil:
		return 1
	case outcome == enroll.Waiting:
		return waitingStatus
	}
	return 0
}

func unenrollCommand(newE func() *enroll.Enroller, args []string, stderr io.Writer, root func() bool) int {
	fs := flag.NewFlagSet("bunkhoused unenroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "bunkhoused unenroll: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if !root() {
		return 1
	}
	if err := newE().Unenroll(); err != nil {
		fmt.Fprintf(stderr, "bunkhoused unenroll: %v\n", err)
		return 1
	}
	return 0
}

// newLog is the agent's log: text on standard error, without times, since
// systemd's journal stamps each line.
func newLog(stderr io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
}
