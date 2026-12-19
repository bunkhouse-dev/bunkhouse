package migrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/cli"
	policysource "bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/setup"
)

// Commands returns the bunkhouse commands this package owns.
func Commands() []cli.Command { return commands(osDeps()) }

func commands(d deps) []cli.Command {
	return []cli.Command{{
		Name:    "migrate",
		Summary: "Move a machine's existing local accounts over to Bunkhouse.",
		Subcommands: []cli.Command{{
			Name:    "scan",
			Summary: "Report local accounts, file ownership and ID collisions. Changes nothing.",
			Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return scan(ctx, env, d, args)
			},
		}},
	}}
}

// deps are the parts of the world the scan uses, so that tests can stand in
// for them.
type deps struct {
	// remote runs a script on a machine as root over ssh, as machine add
	// --ssh does.
	remote func(ctx context.Context, target, script string) ([]byte, error)
	// local runs a script here with sh -c.
	local func(ctx context.Context, script string) ([]byte, error)
	// policy opens the accepted policy as bunkhouse access does.
	policy func(ctx context.Context, env *cli.Env, dir, org string) (policysource.Source, string, error)
	// root reports whether this process runs as root on Linux.
	root func() bool
}

func osDeps() deps {
	return deps{
		remote: setup.RunAsRoot,
		local:  runLocal,
		policy: setup.AcceptedPolicy,
		root:   func() bool { return runtime.GOOS == "linux" && os.Geteuid() == 0 },
	}
}

// runLocal runs script with sh -c and returns its standard output; its
// standard error is in the error, when it fails.
func runLocal(ctx context.Context, script string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return out, fmt.Errorf("%w: %s", err, msg)
		}
	}
	return out, err
}

// movingOffDocs is the page on moving people off local and shared
// accounts, which the report ends by pointing to.
const movingOffDocs = "https://bunkhouse.io/docs/moving-in-and-out/moving-off-a-shared-account/"

// defaultPaths are where the file count looks without --path, each where
// it exists.
var defaultPaths = []string{"/home", "/data", "/srv", "/scratch", "/shared", "/mnt"}

// connectTime is how long the scan of a machine may take beyond the file
// count's time limit: connecting, and reading the accounts.
const connectTime = 2 * time.Minute

const scanUsage = `usage: bunkhouse migrate scan --ssh root@HOST [--ssh root@HOST]... [options]
       bunkhouse migrate scan --local [options]

Reads machines that people already use and reports what Bunkhouse will
meet when they are enrolled, compared with the accepted policy. It changes
nothing: it installs nothing, writes no file and changes no account or
permission, and it runs at the lowest CPU and I/O priority.

--ssh scans a machine from here over ssh, as root, as bunkhouse machine add
--ssh reaches it: give it once for each machine. --local scans this
machine; run it as root. Each machine is read from its own files only,
never from LDAP or another directory: /etc/passwd, /etc/group, whether
each account has a password in /etc/shadow (never the password itself),
the sudoers files, /etc/subuid and /etc/subgid, the number of keys in each
account's ~/.ssh/authorized_keys, the system, and whether Bunkhouse is
installed or enrolled. Then it counts files and bytes by owner and group,
for IDs of 1000 and up, under the paths (default: /home, /data, /srv,
/scratch, /shared and /mnt, where they exist), without crossing into other
file systems, for at most --timeout on each machine; a count cut short is
reported as partial.

For each machine it reports:

  - local accounts with the name of a person, an admin account or another
    account of the policy: the machine keeps the local account as it is
    and Bunkhouse does not serve that name there;
  - local accounts and groups, and files with no local owner, whose ID is
    in Bunkhouse's range, 10000-59999;
  - local groups with the name of a managed group, or that list a managed
    account that has no local account;
  - local sub-ID ranges that overlap Bunkhouse's, which enrollment refuses;
  - shared accounts, root, a cloud image's default account such as ubuntu,
    or a system account, with authorized keys, a password or sudo: ways in
    that Bunkhouse leaves alone;
  - the other local accounts, which do not clash: listed, not a problem.

Across machines it reports each username with different UIDs. It exits 0
when every machine was scanned, whatever the findings, and 1 when one
could not be.

--no-policy compares with Bunkhouse's ranges only, before there is a
policy.

--json writes the report as JSON: policy, machines, different_uids and
not_scanned. A machine has target, hostname, os, os_id,
bunkhouse_installed, bunkhouse_enrolled, files (paths, missing, complete,
note, timeout_seconds), clashes (name, kind, status, local_uid,
policy_uid, files, bytes, meaning), in_range (kind "uid" or "gid", id,
local_name, policy_name, policy_kind, files, bytes, meaning),
group_clashes (name, local_gid, policy_kind, policy_gid, member, meaning),
subid_overlaps (file, name, start, count, meaning), and shared_accounts
and unmatched, each account with name, uid, gid, home, password ("set",
"empty" or "none"), authorized_keys, sudo (the sudoers files that grant
it, and "group sudo", "group wheel" or "group admin"), files, bytes and
reserved. A different_uids entry has name, policy_uid and uids (target,
uid); a not_scanned entry has target and error. Every list is present,
empty when there is nothing.

Options:
`

// pathList is a flag that may be given more than once.
type pathList []string

func (p *pathList) String() string     { return strings.Join(*p, ",") }
func (p *pathList) Set(v string) error { *p = append(*p, v); return nil }

// scanOptions are the command line.
type scanOptions struct {
	ssh, paths    pathList
	local, asJSON bool
	noPolicy      bool
	timeout       time.Duration
	dir, org      string
}

func parseScan(env *cli.Env, args []string) (*scanOptions, int) {
	o := &scanOptions{}
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprint(env.Stderr, scanUsage)
		fs.PrintDefaults()
	}
	fs.Var(&o.ssh, "ssh", "a machine to scan over ssh, as root@HOST; may be repeated")
	fs.BoolVar(&o.local, "local", false, "scan this machine, as root")
	fs.Var(&o.paths, "path", "a directory to count files under, in place of the defaults; may be repeated")
	fs.DurationVar(&o.timeout, "timeout", 5*time.Minute, "how long the file count may take on each machine")
	fs.BoolVar(&o.asJSON, "json", false, "write the report as JSON")
	fs.BoolVar(&o.noPolicy, "no-policy", false, "compare with Bunkhouse's ID ranges only, without a policy")
	fs.StringVar(&o.dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&o.org, "org", "", "the organisation, when init set up more than one on this machine")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, cli.ExitOK
		}
		return nil, cli.ExitUsage
	}
	usageFail := func(format string, a ...any) (*scanOptions, int) {
		fmt.Fprintf(env.Stderr, "%s: %s\n", env.Prog, fmt.Sprintf(format, a...))
		return nil, cli.ExitUsage
	}
	switch {
	case fs.NArg() > 0:
		return usageFail("unexpected argument %q", fs.Arg(0))
	case o.local && len(o.ssh) > 0:
		return usageFail("--local scans this machine and --ssh another; give one")
	case !o.local && len(o.ssh) == 0:
		return usageFail("give the machines to scan with --ssh root@HOST, or --local for this one")
	case o.timeout < time.Second:
		return usageFail("--timeout is at least 1s")
	case o.noPolicy && (o.dir != "" || o.org != ""):
		return usageFail("--no-policy reads no policy: leave out --dir and --org")
	}
	for i, t := range o.ssh {
		if err := setup.CheckSSHTarget(t); err != nil {
			return usageFail("--ssh: %v", err)
		}
		if slices.Contains(o.ssh[:i], t) {
			return usageFail("--ssh %s is given twice", t)
		}
	}
	paths, err := cleanPaths(o.paths)
	if err != nil {
		return usageFail("--path: %v", err)
	}
	o.paths = paths
	return o, -1
}

// cleanPaths checks the --path values and leaves out each one inside
// another, so that no file is counted twice. With none, they are the
// defaults.
func cleanPaths(given []string) ([]string, error) {
	if len(given) == 0 {
		return defaultPaths, nil
	}
	var clean []string
	for _, p := range given {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\n\x00") {
			return nil, fmt.Errorf("%q is not an absolute path on the machine", p)
		}
		clean = append(clean, path.Clean(p))
	}
	var out []string
	for _, p := range clean {
		inside := slices.ContainsFunc(clean, func(q string) bool {
			return q != p && (q == "/" || strings.HasPrefix(p, q+"/"))
		})
		if !inside && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func scan(ctx context.Context, env *cli.Env, d deps, args []string) int {
	o, code := parseScan(env, args)
	if o == nil {
		return code
	}
	if o.local && !d.root() {
		fmt.Fprintf(env.Stderr, "%s: --local reads /etc/shadow and every home, so it runs as root on the Linux machine to scan: sudo bunkhouse migrate scan --local\n", env.Prog)
		return cli.ExitFailure
	}

	v := newPolicyView("")
	if !o.noPolicy {
		src, from, err := d.policy(ctx, env, o.dir, o.org)
		if err != nil {
			fmt.Fprintf(env.Stderr, "%s: %v; or give --no-policy to compare with Bunkhouse's ID ranges only\n", env.Prog, err)
			return cli.ExitFailure
		}
		if v, err = readPolicy(src, from); err != nil {
			fmt.Fprintf(env.Stderr, "%s: the accepted policy (%s): %v\n", env.Prog, from, err)
			return cli.ExitFailure
		}
	}

	r := &Report{Policy: v.from, Machines: []MachineReport{}, NotScanned: []NotScanned{}}
	accounts := map[string][]localAccount{}
	targets := o.ssh
	if o.local {
		targets = []string{"local"}
	}
	limit := int64(o.timeout.Round(time.Second) / time.Second)
	for _, target := range targets {
		fmt.Fprintf(env.Stderr, "Scanning %s...\n", target)
		f, err := scanMachine(ctx, d, o, target)
		if err != nil {
			r.NotScanned = append(r.NotScanned, NotScanned{Target: target, Error: err.Error()})
			continue
		}
		accounts[target] = f.Accounts
		r.Machines = append(r.Machines, compareMachine(target, f, v, limit))
	}
	r.DifferentUIDs = differentUIDs(r.Machines, accounts, v)

	if o.asJSON {
		data, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
			return cli.ExitFailure
		}
		fmt.Fprintf(env.Stdout, "%s\n", data)
		fmt.Fprintf(env.Stderr, "Nothing was changed.\n")
	} else {
		writeReport(env.Stdout, r)
	}
	if len(r.NotScanned) > 0 {
		return cli.ExitFailure
	}
	return cli.ExitOK
}

// scanMachine runs the probe on one machine and reads what it found.
func scanMachine(ctx context.Context, d deps, o *scanOptions, target string) (*facts, error) {
	p, err := newProbe(o.timeout, o.paths)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout+connectTime)
	defer cancel()
	var out []byte
	if target == "local" {
		out, err = d.local(ctx, p.script())
	} else {
		out, err = d.remote(ctx, target, p.script())
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("no answer within %s: %w", o.timeout+connectTime, err)
		}
		return nil, err
	}
	return parseProbe(p.marker, out)
}

// writeReport writes the report for people.
func writeReport(w io.Writer, r *Report) {
	if r.Policy != "" {
		fmt.Fprintf(w, "Compared with the accepted policy (%s).\n", r.Policy)
	} else {
		fmt.Fprintf(w, "Compared with Bunkhouse's ID ranges only: no policy was read.\n")
	}
	for _, m := range r.Machines {
		writeMachine(w, m)
	}
	if len(r.DifferentUIDs) > 0 {
		fmt.Fprintf(w, "\nThe same username with different UIDs on different machines (%d):\n", len(r.DifferentUIDs))
		for _, d := range r.DifferentUIDs {
			var on []string
			for _, u := range d.UIDs {
				on = append(on, fmt.Sprintf("%d on %s", u.UID, u.Target))
			}
			line := fmt.Sprintf("  %s: %s", d.Name, strings.Join(on, ", "))
			if d.PolicyUID != 0 {
				line += fmt.Sprintf("; the policy gives %d", d.PolicyUID)
			}
			fmt.Fprintln(w, line)
		}
	}
	for _, n := range r.NotScanned {
		fmt.Fprintf(w, "\n%s could not be scanned: %s\n", n.Target, n.Error)
	}

	clashes, inRange, groups, subIDs, shared := 0, 0, 0, 0, 0
	for _, m := range r.Machines {
		clashes += len(m.Clashes)
		inRange += len(m.InRange)
		groups += len(m.GroupClashes)
		subIDs += len(m.SubIDOverlaps)
		shared += len(m.SharedAccounts)
	}
	fmt.Fprintf(w, "\nSummary: %s scanned", count(len(r.Machines), "machine"))
	if len(r.NotScanned) > 0 {
		fmt.Fprintf(w, ", %d not", len(r.NotScanned))
	}
	fmt.Fprintf(w, "; %s, %s in Bunkhouse's range, %s, %s, %s with a way in, %s.\n",
		count(clashes, "account clash"), count(inRange, "ID"), count(groups, "group clash"),
		count(subIDs, "sub-ID overlap"), count(shared, "shared account"), count(len(r.DifferentUIDs), "username with different UIDs"))
	fmt.Fprintf(w, "Nothing was changed.\n")
	fmt.Fprintf(w, "Moving people off local and shared accounts: %s\n", movingOffDocs)
}

// writeMachine writes one machine's part of the report.
func writeMachine(w io.Writer, m MachineReport) {
	fmt.Fprintf(w, "\n%s", m.Target)
	var about []string
	if m.Hostname != "" && m.Hostname != m.Target {
		about = append(about, m.Hostname)
	}
	if m.OS != "" {
		about = append(about, m.OS)
	}
	if len(about) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(about, ", "))
	}
	switch {
	case m.Enrolled:
		fmt.Fprintf(w, ". Bunkhouse is enrolled here already: its own entries in /etc/subuid, /etc/subgid and local groups show as findings, and bunkhouse status --host reports what the agent finds.\n")
	case m.Installed:
		fmt.Fprintf(w, ". Bunkhouse is installed, not enrolled.\n")
	default:
		fmt.Fprintf(w, ". Bunkhouse is not installed.\n")
	}
	switch {
	case len(m.Files.Paths) == 0:
		fmt.Fprintf(w, "  Files were not counted: %s.\n", m.Files.Note)
	case m.Files.Complete:
		fmt.Fprintf(w, "  Files counted under %s.", strings.Join(m.Files.Paths, ", "))
		if m.Files.Note != "" {
			fmt.Fprintf(w, " Note: %s.", m.Files.Note)
		}
		fmt.Fprintln(w)
	default:
		fmt.Fprintf(w, "  Files counted under %s, partly: %s.\n", strings.Join(m.Files.Paths, ", "), m.Files.Note)
	}

	if len(m.Clashes) > 0 {
		fmt.Fprintf(w, "\n  Local accounts with a name the policy uses (%d):\n", len(m.Clashes))
		for _, c := range m.Clashes {
			fmt.Fprintf(w, "    %s (%s): local UID %d, Bunkhouse UID %d, %s\n", c.Name, kindText(c.Kind, c.Status), c.LocalUID, c.PolicyUID, filesText(c.usage))
			fmt.Fprintf(w, "      %s\n", c.Meaning)
		}
	}
	if len(m.InRange) > 0 {
		fmt.Fprintf(w, "\n  IDs in Bunkhouse's range, %d-%d (%d):\n", firstManagedID, lastManagedID, len(m.InRange))
		for _, e := range m.InRange {
			who := e.LocalName
			if who == "" {
				who = "no local " + map[string]string{"uid": "account", "gid": "group"}[e.Kind]
			} else if e.Kind == "gid" {
				who = "group " + who
			}
			fmt.Fprintf(w, "    %s %d (%s): %s\n", strings.ToUpper(e.Kind), e.ID, who, filesText(e.usage))
			fmt.Fprintf(w, "      %s\n", e.Meaning)
		}
	}
	if len(m.GroupClashes) > 0 {
		fmt.Fprintf(w, "\n  Local groups that clash with the policy (%d):\n", len(m.GroupClashes))
		for _, g := range m.GroupClashes {
			if g.Member != "" {
				fmt.Fprintf(w, "    %s (GID %d) lists %s\n", g.Name, g.LocalGID, g.Member)
			} else {
				fmt.Fprintf(w, "    %s: local GID %d, the policy's %s has GID %d\n", g.Name, g.LocalGID, g.PolicyKind, g.PolicyGID)
			}
			fmt.Fprintf(w, "      %s\n", g.Meaning)
		}
	}
	if len(m.SubIDOverlaps) > 0 {
		fmt.Fprintf(w, "\n  Sub-ID ranges that overlap Bunkhouse's (%d):\n", len(m.SubIDOverlaps))
		for _, s := range m.SubIDOverlaps {
			fmt.Fprintf(w, "    %s in %s: %d-%d\n", s.Name, s.File, s.Start, s.Start+s.Count-1)
			fmt.Fprintf(w, "      %s\n", s.Meaning)
		}
	}
	if len(m.SharedAccounts) > 0 {
		fmt.Fprintf(w, "\n  Shared accounts with a way in, which Bunkhouse leaves as they are (%d):\n", len(m.SharedAccounts))
		for _, a := range m.SharedAccounts {
			fmt.Fprintf(w, "    %s (UID %d): %s\n", a.Name, a.UID, wayInText(a))
		}
	}
	if len(m.Unmatched) > 0 {
		fmt.Fprintf(w, "\n  Local accounts the policy does not name, which do not clash (%d):\n", len(m.Unmatched))
		for _, a := range m.Unmatched {
			line := fmt.Sprintf("    %s (UID %d): %s", a.Name, a.UID, filesText(a.usage))
			if way := wayInText(a); way != "no way in" {
				line += "; " + way
			}
			if a.Reserved {
				line += "; a name Bunkhouse never uses"
			}
			fmt.Fprintln(w, line)
		}
	}
	if len(m.Clashes)+len(m.InRange)+len(m.GroupClashes)+len(m.SubIDOverlaps) == 0 {
		fmt.Fprintf(w, "\n  Nothing here clashes with Bunkhouse.\n")
	}
}

// kindText names a managed account's kind, with a person's status when it
// is not active.
func kindText(kind, status string) string {
	if kind == "person" && status != "" && status != "active" {
		return status + " person"
	}
	return kind
}

// wayInText says how an account can be reached: its keys, its password
// and its sudo.
func wayInText(a Account) string {
	var parts []string
	if a.Keys > 0 {
		parts = append(parts, count(a.Keys, "authorized key"))
	}
	switch a.Password {
	case "set":
		parts = append(parts, "a password")
	case "empty":
		parts = append(parts, "an empty password")
	}
	if len(a.Sudo) > 0 {
		parts = append(parts, "sudo ("+strings.Join(a.Sudo, ", ")+")")
	}
	if len(parts) == 0 {
		return "no way in"
	}
	return strings.Join(parts, ", ")
}

// filesText is a number of files and their size.
func filesText(u usage) string {
	if u.Files == 0 {
		return "no files counted"
	}
	return count(int(u.Files), "file") + ", " + sizeText(u.Bytes)
}

// sizeText is a number of bytes for people.
func sizeText(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d bytes", n)
	}
	f := float64(n)
	for _, u := range []string{"kB", "MB", "GB", "TB", "PB"} {
		f /= unit
		if f < unit {
			return fmt.Sprintf("%.1f %s", f, u)
		}
	}
	return fmt.Sprintf("%.1f EB", f/unit)
}

// seconds is a time limit in seconds for people.
func seconds(n int64) string {
	return (time.Duration(n) * time.Second).String()
}

// count is n and a noun, plural unless n is 1.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	switch {
	case strings.HasSuffix(noun, "sh"):
		return fmt.Sprintf("%d %ses", n, noun)
	case strings.HasSuffix(noun, " with different UIDs"):
		return fmt.Sprintf("%d %ss with different UIDs", n, strings.TrimSuffix(noun, " with different UIDs"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
