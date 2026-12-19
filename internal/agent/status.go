package agent

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/paths"
)

// statusDeps is what the host's status reads: who runs it, the agent's
// records, and systemd.
type statusDeps struct {
	euid  func() int
	state func() (state.State, error)
	sys   system.Systemd

	// tailscaleSSH asks whether Tailscale's own SSH server is on, as the
	// agent asks at every run (C3, condition 8).
	tailscaleSSH func() (bool, error)
}

// hostDeps reads the records the configuration names, without their lock,
// and asks the host's own systemd.
func hostDeps() statusDeps {
	return statusDeps{
		euid: os.Geteuid,
		state: func() (state.State, error) {
			cfg, err := daemon.LoadConfig(daemon.DefaultConfigPath, 0)
			if errors.Is(err, os.ErrNotExist) {
				return state.State{}, errors.New("this host is not enrolled: " + daemon.DefaultConfigPath + " is missing")
			}
			if err != nil {
				return state.State{}, err
			}
			return state.Read(cfg.StateDir, 0)
		},
		sys:          system.Host{Root: paths.SystemRoot(), Run: system.Exec},
		tailscaleSSH: system.Host{Root: paths.SystemRoot(), Run: system.Exec}.TailscaleSSH,
	}
}

const statusUsage = `usage: bunkhouse status --host [--json]

Shows what the agent on this host last applied: the bundle it holds, when it
last reconciled, and why its last run failed, if it did. Then what it refused
or held back, each with why and what to do: accounts and groups it does not
serve because they clash with local ones or with what the host has bound,
host safety checks that fail, admin dotfiles it did not write, and copies it
kept of admin accounts' edits. Then whether Tailscale SSH keeps the admin
accounts locked on a protected host, the NFS exports and mounts it keeps with
what is wrong with them, each secret it hands to services, with how each unit
stands, and the per-person limits it keeps. A unit that is stale runs on an
older value of its secret, or none: restart it with the command shown. Run it
as root, with sudo: the agent's records are root's.

Options:
`

// statusReport is what the host's status shows. It is also the --json
// output.
type statusReport struct {
	PolicySerial  int64  `json:"policy_serial,omitempty"`
	Serial        int64  `json:"serial,omitempty"`
	IssuedAt      string `json:"issued_at,omitempty"`
	LastReconcile string `json:"last_completed_reconcile,omitempty"`

	// LastRunError is why the agent's last run failed: its fetch, its
	// commit or its reconcile. Absent when it did not.
	LastRunError string `json:"last_run_error,omitempty"`

	// Refused is what the last reconcile refused or held back, each with
	// why and what to do (C3, R9, "Replaced edits are kept", "A local
	// account that collides" and "Host safety conditions").
	Refused []state.Refusal `json:"refused"`

	// TailscaleSSH says, on a protected host, why no admin account is
	// active there because Tailscale SSH is or may be on (C3, condition
	// 8), and Fix what turns it off. Both are absent otherwise.
	TailscaleSSH string `json:"tailscale_ssh,omitempty"`
	Fix          string `json:"tailscale_ssh_fix,omitempty"`

	// Services are the secrets handed to services (C3, "Services").
	Services []apply.SecretServices `json:"services"`

	// NFS is what the host exports and mounts, and what is wrong with it
	// (C3, "NFS exports and mounts"), when it has any.
	NFS *nfsStatus `json:"nfs,omitempty"`

	// Limits are the per-person limits on the host (C3, "Per-person
	// limits").
	Limits []apply.AccountLimits `json:"user_limits"`
}

// nfsStatus is the NFS part of the host's status.
type nfsStatus struct {
	Exports  []state.NFSExportRecord `json:"exports"`
	Mounts   []nfsMountStatus        `json:"mounts"`
	Problems []string                `json:"problems"`
}

type nfsMountStatus struct {
	Path   string       `json:"path"`
	What   string       `json:"what"`
	Status state.Status `json:"status"`
}

// nfsOf is the NFS part of the status, or nil.
func nfsOf(rec *state.NFSRecord) *nfsStatus {
	if rec == nil {
		return nil
	}
	n := &nfsStatus{Exports: rec.Exports, Mounts: []nfsMountStatus{}, Problems: rec.Problems}
	if n.Exports == nil {
		n.Exports = []state.NFSExportRecord{}
	}
	if n.Problems == nil {
		n.Problems = []string{}
	}
	for _, p := range slices.Sorted(maps.Keys(rec.Mounts)) {
		m := rec.Mounts[p]
		n.Mounts = append(n.Mounts, nfsMountStatus{Path: p, What: m.What, Status: m.Status})
	}
	return n
}

func statusCommand(d statusDeps) cli.Command {
	return cli.Command{
		Name:    "status",
		Summary: "Show what the agent on this host last applied.",
		Run: func(_ context.Context, env *cli.Env, args []string) int {
			fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
			fs.SetOutput(env.Stderr)
			asJSON := fs.Bool("json", false, "write the report as JSON")
			fs.Usage = func() {
				fmt.Fprint(env.Stderr, statusUsage)
				fs.PrintDefaults()
			}
			if err := fs.Parse(args); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return cli.ExitOK
				}
				return cli.ExitUsage
			}
			if fs.NArg() > 0 {
				fmt.Fprintf(env.Stderr, "%s: unexpected argument %q\n", env.Prog, fs.Arg(0))
				return cli.ExitUsage
			}
			if d.euid() != 0 {
				fmt.Fprintf(env.Stderr, "%s: the agent's records are root's: run sudo %s\n", env.Prog, env.Prog)
				return cli.ExitFailure
			}
			st, err := d.state()
			if err != nil {
				fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
				return cli.ExitFailure
			}
			r := statusReport{Services: []apply.SecretServices{}, Limits: []apply.AccountLimits{}, Refused: []state.Refusal{}}
			var snap *verify.Snapshot
			if cp := st.Checkpoint; cp != nil {
				r.PolicySerial, r.Serial, r.IssuedAt = cp.PolicySerial, cp.Serial, stamp(cp.IssuedAt)
				snap = &cp.Snapshot
			}
			if st.LastReconcile != 0 {
				r.LastReconcile = stamp(st.LastReconcile)
			}
			if st.LastTick != nil {
				r.LastRunError = st.LastTick.Error
			}
			if st.Refused != nil {
				r.Refused = st.Refused
			}
			if cmpOr(st.Kind, st.EnrolledKind) == verify.Protected && d.tailscaleSSH != nil {
				switch on, err := d.tailscaleSSH(); {
				case err != nil:
					r.TailscaleSSH = "cannot tell whether it is on: " + err.Error()
				case on:
					r.TailscaleSSH = "on"
				}
				if r.TailscaleSSH != "" {
					r.Fix = "tailscale set --ssh=false"
				}
			}
			svc, err := apply.ServicesReport(st, snap, d.sys)
			if err != nil {
				fmt.Fprintf(env.Stderr, "%s: the units of secrets for services: %v\n", env.Prog, err)
				return cli.ExitFailure
			}
			if svc != nil {
				r.Services = svc
			}
			r.NFS = nfsOf(st.InPlace.NFS)
			limits, err := apply.LimitsReport(st, d.sys)
			if err != nil {
				fmt.Fprintf(env.Stderr, "%s: the per-person limits: %v\n", env.Prog, err)
				return cli.ExitFailure
			}
			if limits != nil {
				r.Limits = limits
			}
			if *asJSON {
				b, _ := json.MarshalIndent(r, "", "  ")
				fmt.Fprintf(env.Stdout, "%s\n", b)
				return cli.ExitOK
			}
			writeStatus(env.Stdout, r)
			return cli.ExitOK
		},
	}
}

func stamp(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

func cmpOr(a, b verify.Kind) verify.Kind {
	if a != "" {
		return a
	}
	return b
}

// writeStatus writes the report for a person.
func writeStatus(w io.Writer, r statusReport) {
	if r.IssuedAt == "" {
		fmt.Fprintln(w, "The agent holds no bundle yet.")
	} else {
		fmt.Fprintf(w, "Bundle: policy serial %d, serial %d, issued %s.\n", r.PolicySerial, r.Serial, r.IssuedAt)
	}
	if r.LastReconcile != "" {
		fmt.Fprintf(w, "Last reconcile that completed: %s.\n", r.LastReconcile)
	}
	if r.LastRunError != "" {
		fmt.Fprintf(w, "\nThe last run failed: %s\n", r.LastRunError)
		fmt.Fprintln(w, "  The agent tries again at its next run. More in: sudo journalctl -u bunkhoused")
	}
	writeRefused(w, r.Refused)
	if r.TailscaleSSH != "" {
		fmt.Fprintf(w, "\nTailscale SSH: %s. No admin account is active on this protected\n", r.TailscaleSSH)
		fmt.Fprintf(w, "host while it may be on (C3, condition 8).\n  run: sudo %s\n", r.Fix)
	}
	writeNFS(w, r.NFS)
	writeServices(w, r.Services)
	writeLimits(w, r.Limits)
}

// writeRefused writes what the agent refused or held back: what, why, and
// what to do.
func writeRefused(w io.Writer, refused []state.Refusal) {
	if len(refused) == 0 {
		fmt.Fprintln(w, "The agent refused nothing at its last reconcile.")
		return
	}
	fmt.Fprintln(w, "\nRefused or held back at the last reconcile:")
	for _, x := range refused {
		line := x.Why
		if x.What != "" {
			line = x.What + ": " + line
		}
		fmt.Fprintf(w, "  %s.\n", strings.TrimSuffix(line, "."))
		if x.Fix != "" {
			fmt.Fprintf(w, "    To fix: %s\n", x.Fix)
		}
	}
}

// writeServices writes each secret handed to services, with its units.
func writeServices(w io.Writer, services []apply.SecretServices) {
	if len(services) == 0 {
		fmt.Fprintln(w, "No secret is handed to a service on this host.")
		return
	}
	fmt.Fprintln(w, "\nSecrets for services:")
	for _, s := range services {
		fmt.Fprintf(w, "  %s (restart: %s)\n", s.Secret, s.Restart)
		width := 0
		for _, u := range s.Units {
			width = max(width, len(u.Unit))
		}
		for _, u := range s.Units {
			line := u.State
			if u.Detail != "" {
				line += ": " + u.Detail
			}
			fmt.Fprintf(w, "    %-*s  %s\n", width, u.Unit, line)
			if u.Fix != "" {
				fmt.Fprintf(w, "    %s  run: sudo %s\n", strings.Repeat(" ", width), u.Fix)
			}
		}
	}
}

// writeNFS writes the NFS part of the report, when there is one.
func writeNFS(w io.Writer, n *nfsStatus) {
	if n == nil {
		return
	}
	fmt.Fprintln(w, "\nNFS:")
	for _, e := range n.Exports {
		fmt.Fprintf(w, "  exports %s (%s) to %s\n", e.Path, e.Name, strings.Join(e.Network, ", "))
	}
	for _, m := range n.Mounts {
		line := fmt.Sprintf("  mounts %s at %s", m.What, m.Path)
		if m.Status != state.Done {
			line += " (" + string(m.Status) + ")"
		}
		fmt.Fprintln(w, line)
	}
	for _, p := range n.Problems {
		fmt.Fprintf(w, "  problem: %s\n", p)
	}
}

// writeLimits writes the per-person limits, one account to a line.
func writeLimits(w io.Writer, limits []apply.AccountLimits) {
	if len(limits) == 0 {
		fmt.Fprintln(w, "No per-person limit is set on this host.")
		return
	}
	fmt.Fprintln(w, "\nPer-person limits:")
	width := 0
	who := make([]string, len(limits))
	for i, l := range limits {
		who[i] = fmt.Sprintf("%s (%d)", l.Account, l.UID)
		if l.Account == "" {
			who[i] = fmt.Sprintf("UID %d", l.UID)
		}
		width = max(width, len(who[i]))
	}
	for i, l := range limits {
		var parts []string
		if l.MemoryMax != 0 {
			parts = append(parts, "memory "+names.FormatSize(l.MemoryMax))
		}
		if l.CPUQuota != 0 {
			parts = append(parts, names.FormatCPUs(l.CPUQuota)+" CPUs")
		}
		if l.TasksMax != 0 {
			parts = append(parts, fmt.Sprintf("%d tasks", l.TasksMax))
		}
		fmt.Fprintf(w, "  %-*s  %s\n", width, who[i], strings.Join(parts, ", "))
	}
}
