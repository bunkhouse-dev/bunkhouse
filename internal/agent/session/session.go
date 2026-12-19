// Package session is the session hook: what bunkhoused session-open does
// when a session of a managed account opens on a host. pam_exec runs it as
// root, for members of bunkhouse-people with a normal account's UID (the
// pam-auth-update profile in this package). As root it reads the account's
// view (internal/agent/accountview) and runs itself again as the account,
// which installs the team's and the account's own dotfiles into its home,
// makes its secret links, and starts the run of its personal repository.
// Everything in the home is written as the account, so a home on a network
// mount with root squashing works the same.
//
// A session hook decides nothing: it writes nothing to the terminal, it is
// done within Limit whatever happens, and the session opens whatever
// happens here. C3: "Dotfiles never decide access."
//
// On a host with shared homes the hook has a second line, before
// pam_systemd: session-open --homes, which holds the homes mount back when
// its server does not answer, so that logind's session skips the mount
// rather than fail with it (C3, "Shared homes"). It is done within
// HomesLimit.
package session

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/nofollow"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/authkeys/rootfile"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/paths"
)

// Limit is how long the hook may hold a session up, and HomesLimit how
// long its check of the homes mount may.
const (
	Limit      = 2 * time.Second
	HomesLimit = 2 * time.Second
)

// The UIDs of normal accounts (C1, "Names and IDs"). The hook does nothing
// for any other: an admin account's home gets only signed files (R16).
const (
	minNormalUID = 10000
	maxNormalUID = 24999
)

// Env is what the hook runs with.
type Env struct {
	Stdout, Stderr io.Writer

	// Getenv reads the environment: PAM_USER and PAM_TYPE from pam_exec.
	Getenv func(string) string

	// Agent is the agent's systemd unit, which the check of the homes
	// mount wakes when it finds the server down, or "".
	Agent string
}

// Open is the hook as pam_exec runs it. It returns the exit status, always
// 0.
func Open(ctx context.Context, env Env) int {
	return Main(ctx, nil, env)
}

// Main is bunkhoused session-open with args:
//
//	session-open              the hook, from pam_exec, as root
//	session-open --homes      the check of the homes mount, from pam_exec,
//	                          as root, before pam_systemd
//	session-open --account    the hook's part as the account (internal)
//	session-open --personal   the run of the personal repository (internal)
//	session-open --notices    the notices for an interactive login, from
//	                          /etc/profile.d/bunkhouse.sh, as the account
//	session-open --remove-links HOME
//	                          the agent's removal of the secret links in
//	                          HOME, as the account (internal)
//
// It returns 0, and writes to stdout only for --notices. Only
// --remove-links, which the agent runs and waits for, returns 1 when it
// could not finish.
func Main(ctx context.Context, args []string, env Env) int {
	fs := flag.NewFlagSet("bunkhoused session-open", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	account := fs.Bool("account", false, "run as the account: install its dotfiles and links (internal)")
	personal := fs.Bool("personal", false, "run the account's personal repository (internal)")
	notices := fs.Bool("notices", false, "print the notices for this login, once each")
	homes := fs.Bool("homes", false, "as root: hold the homes mount back if its server does not answer (internal)")
	unlink := fs.String("remove-links", "", "as the account: remove the secret links the hook made in this `home` (internal)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 0
	}
	switch {
	case *unlink != "":
		if os.Geteuid() == 0 {
			fmt.Fprintln(env.Stderr, "bunkhoused session-open --remove-links: runs as the account, not as root")
			return 1
		}
		if err := RemoveLinks(*unlink); err != nil {
			fmt.Fprintf(env.Stderr, "bunkhoused session-open --remove-links: %v\n", err)
			return 1
		}
	case *account:
		accountStage(ctx)
	case *personal:
		personalRun(ctx)
	case *notices:
		printNotices(env.Stdout)
	case *homes:
		if os.Geteuid() == 0 {
			homesStage(env)
		}
	case os.Geteuid() == 0:
		rootStage(ctx, env)
	default:
		// Run by the account itself, by hand: as the hook would.
		accountStage(ctx)
	}
	return 0
}

// self is the hook's own program, run again as the account.
var self = "/proc/self/exe"

// rootStage is the hook from pam_exec: it reads the view as root and runs
// the account's part as the account, waiting at most until Limit.
func rootStage(ctx context.Context, env Env) {
	if t := env.Getenv("PAM_TYPE"); t != "" && t != "open_session" {
		return
	}
	name := env.Getenv("PAM_USER")
	a, groups, err := lookup(name)
	if err != nil || a.UID < minNormalUID || a.UID > maxNormalUID {
		return
	}
	v, err := accountview.Read(name)
	if err != nil || v.Account != name || v.Admin != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, Limit-200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "session-open", "--account")
	cmd.Dir = "/"
	cmd.Env = accountEnv(a)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: a.UID, Gid: a.GID, Groups: groups},
		Setpgid:    true,
	}
	// The account's part may have started the detached run of the
	// personal repository, in its own session: only the account's part
	// and what it waits for are ended at the limit.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Run()
}

// homesStage is session-open --homes: for an account whose home is in the
// homes mount its view names, it checks the mount (checkHomes), with every
// command it runs bounded by HomesLimit.
func homesStage(env Env) {
	if t := env.Getenv("PAM_TYPE"); t != "" && t != "open_session" {
		return
	}
	name := env.Getenv("PAM_USER")
	a, _, err := lookup(name)
	if err != nil || a.UID < minNormalUID || a.UID > maxNormalUID {
		return
	}
	v, err := accountview.Read(name)
	if err != nil || v.Account != name || v.HomesMount == nil || !strings.HasPrefix(a.Home, strings.TrimSuffix(v.HomesMount.Path, "/")+"/") {
		return
	}
	// pam_exec gives the hook no PATH, and a program is looked up in the
	// hook's own.
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	deadline := time.Now().Add(HomesLimit)
	run := func(name string, args ...string) ([]byte, int, error) {
		return system.ExecFor(time.Until(deadline))(name, args...)
	}
	checkHomes(system.Host{Root: paths.SystemRoot(), Run: run}, run, *v.HomesMount, env.Agent, time.Now())
}

// checkHomes holds the homes mount m back as apply.HoldHomesAtLogin says.
// When it did so because the server does not answer, it wakes the agent,
// whose tick checks again with its longer dial, mounts the homes again if
// the server answers after all, and otherwise says so in bunkhouse status.
// A hold because systemd gave up on the automount waits for the next tick,
// which would try the homes again at once.
func checkHomes(sys system.System, run system.Runner, m accountview.HomesMount, agent string, now time.Time) {
	why, _ := apply.HoldHomesAtLogin(sys, m.Path, m.Server, now)
	if why == nil || errors.Is(why, apply.ErrHomesGaveUp) || agent == "" {
		return
	}
	run("systemctl", "kill", "--kill-whom=main", "--signal=SIGUSR1", agent)
}

// accountEnv is the environment of the account's part.
func accountEnv(a table.Account) []string {
	return []string{
		"HOME=" + a.Home, "USER=" + a.Name, "LOGNAME=" + a.Name, "SHELL=" + a.Shell,
		"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8",
	}
}

// lookup returns the account called name from the table, and its groups:
// those the table lists, and the local groups whose entry in /etc/group
// lists it.
func lookup(name string) (table.Account, []uint32, error) {
	if name == "" || strings.ContainsAny(name, "/:\n\x00") {
		return table.Account{}, nil, errors.New("no account name")
	}
	t, err := readTable()
	if err != nil {
		return table.Account{}, nil, err
	}
	a, ok, err := t.AccountByName(name)
	if err != nil || !ok {
		return table.Account{}, nil, fmt.Errorf("%s is not in the table", name)
	}
	groups := slices.Clone(a.Groups)
	if b, err := os.ReadFile("/etc/group"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) != 4 || !slices.Contains(strings.Split(f[3], ","), name) {
				continue
			}
			if gid, err := strconv.ParseUint(f[2], 10, 32); err == nil && !slices.Contains(groups, uint32(gid)) {
				groups = append(groups, uint32(gid))
			}
		}
	}
	return a, groups, nil
}

// readTable reads the table the agent writes (C4), which every account may
// read.
func readTable() (*table.Table, error) {
	b, err := rootfile.Read(table.Path, table.MaxSize, 0)
	if err != nil {
		return nil, err
	}
	return table.Parse(b)
}

// me returns the account that runs this, from the table.
func me() (table.Account, error) {
	t, err := readTable()
	if err != nil {
		return table.Account{}, err
	}
	a, ok, err := t.AccountByUID(uint32(os.Getuid()))
	if err != nil || !ok {
		return table.Account{}, errors.New("this account is not in the table")
	}
	return a, nil
}

// accountStage is the hook's part as the account: the dotfiles and links,
// then the personal repository if its run is due.
func accountStage(ctx context.Context) {
	a, err := me()
	if err != nil || a.UID < minNormalUID || a.UID > maxNormalUID {
		return
	}
	v, err := accountview.Read(a.Name)
	if err != nil || v.Account != a.Name || v.Admin != nil {
		return
	}
	h := &Home{Name: a.Name, Dir: a.Home, View: v, TeamDir: accountview.TeamDir, OwnDir: accountview.OwnDir, SkelDir: "/etc/skel", Now: time.Now()}
	h.Apply()
	if v.Personal != nil && personalDue(a.Home, *v.Personal, time.Now()) {
		startPersonal(a)
	}
}

// printNotices prints, once each, the notes of the account's view and the
// notices the hook left for this login, then records them as shown. A login
// whose home the agent holds back gets that notice alone, at every login.
func printNotices(w io.Writer) {
	a, err := me()
	if err != nil {
		return
	}
	home, err := nofollow.Open(a.Home)
	if err != nil {
		if b, err := rootfile.Read(accountview.HomesDownFile, accountview.MaxHomesDown, 0); err == nil {
			if n := HomesDownNotice(a.Home, b); n != "" {
				fmt.Fprintln(w, strings.Map(printable, n))
			}
		}
		return
	}
	defer home.Close()
	rec := readRecord(home)
	var lines []string
	if v, err := accountview.Read(a.Name); err == nil && v.Account == a.Name {
		for _, n := range v.Notes {
			if id := noteID(n); !slices.Contains(rec.Seen, id) {
				lines = append(lines, n)
				rec.Seen = append(rec.Seen, id)
			}
		}
	}
	for _, n := range rec.Pending {
		lines = append(lines, n)
		rec.Seen = append(rec.Seen, noteID(n))
	}
	rec.Pending = nil
	if len(lines) == 0 {
		return
	}
	for _, l := range lines {
		fmt.Fprintln(w, strings.Map(printable, l))
	}
	writeRecord(home, rec)
}

// HomesDownNotice is the notice for a login whose home is missing because
// the agent holds the homes mount back while its server does not answer, b
// being accountview.HomesDownFile, or "" when home is not in that mount.
func HomesDownNotice(home string, b []byte) string {
	d, err := accountview.ParseHomesDown(b)
	if err != nil || !d.Holds(home) {
		return ""
	}
	return fmt.Sprintf("bunkhouse: your home %s is unavailable: its server, %s, has not answered since %s. You are logged in without it, and it comes back once the server answers.",
		home, d.Server, d.Since.Local().Format("Jan 2 15:04 MST"))
}

// printable keeps a notice to one line of printable text.
func printable(r rune) rune {
	if r < 0x20 || r == 0x7f {
		return ' '
	}
	return r
}
