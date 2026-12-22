// Package system is everything the host agent does to the host, behind one
// small interface: reading and replacing files, checking and installing
// sudo rules, asking the name service, creating homes and ending sessions.
//
// Host is the implementation on a real host. It writes under a paths.Root
// and runs the host's own programs, so its tests run unprivileged against a
// temporary directory with a runner that stands in for the programs. Package
// fakesystem has an implementation in memory that records what happened, for
// the tests of the code that decides what to do.
package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"bunkhouse.io/internal/authkeys/rootfile"
	"bunkhouse.io/internal/osrelease"
	"bunkhouse.io/internal/paths"
)

// SudoersDir is where sudo reads drop-ins from.
const SudoersDir = "/etc/sudoers.d"

// SkelDir is what a new home is made from.
const SkelDir = "/etc/skel"

// HomeMode is the mode of a home the agent creates: the owner, and the
// account's private group, which holds no one else, may enter it.
const HomeMode = 0o750

// AdminHomesDir holds the homes of admin accounts, and AdminHomeMode is the
// mode of each. C2, Admin accounts: "/var/lib/bunkhouse/admin-homes/<name>,
// on the machine's own disk, mode 0700, created empty by the agent the first
// time the account is active on that host". The directory itself is owned
// by root with mode AdminHomesDirMode.
const (
	AdminHomesDir     = "/var/lib/bunkhouse/admin-homes"
	AdminHomeMode     = 0o700
	AdminHomesDirMode = 0o755
)

// System is what the agent does to the host. Every path is a host path,
// absolute.
type System interface {
	// ReadFile returns the content of a host file. A missing file is an
	// error that wraps fs.ErrNotExist.
	ReadFile(path string) ([]byte, error)

	// ListDir returns the names in a host directory, sorted. A missing
	// directory has none.
	ListDir(dir string) ([]string, error)

	// ReplaceFile makes content the file name in dir, the way C4 replaces
	// the table and the keys files: a file whose name starts with a dot,
	// flushed, renamed over the old one, and the directory flushed. The
	// directory is created, mode 0755, if it is missing.
	ReplaceFile(dir, name string, content []byte) error

	// RemoveFile removes the file name in dir and flushes the directory.
	// A file that is not there is not an error.
	RemoveFile(dir, name string) error

	// InstallSudoers makes content the sudo drop-in name in SudoersDir,
	// mode 0440, after `visudo -c` has passed it, and never otherwise.
	InstallSudoers(name string, content []byte) error

	// RemoveSudoers removes the drop-in name from SudoersDir.
	RemoveSudoers(name string) error

	// SudoIsClassic reports whether the host's active sudo is classic
	// sudo. C3: "Sudo rules are written only while the host's active sudo
	// is classic sudo."
	SudoIsClassic() (bool, error)

	// SudoList runs `<program> -n -l -U <name>`, for program one of
	// SudoPrograms, and returns its standard output and its exit status.
	// installed is false when the host has no such program.
	SudoList(program, name string) (out []byte, status int, installed bool, err error)

	// SudoProgramID returns what tells one build of program, one of
	// SudoPrograms, from another without running it: each place on
	// ProgramDirs where the host has it, with a hash of its content. It
	// is "" when the host has no such program.
	SudoProgramID(program string) (string, error)

	// Getent asks the name service database db ("passwd" or "group") for
	// keys, or for every entry when there are none. service names one
	// source, such as "files"; "" asks every source in the host's order.
	// It returns the lines of the answer; keys that are not found give no
	// line and no error.
	Getent(db, service string, keys ...string) ([]string, error)

	// CreateHome creates the directory home from SkelDir, owned by uid
	// and gid, and reports whether it created it. A directory owned by uid
	// at that path already is the home, and is left as it is. Anything
	// else there is left as it is too, and is an error that wraps
	// ErrNotHome.
	CreateHome(home string, uid, gid uint32) (bool, error)

	// CreateAdminHome creates the home of an admin account, a directory
	// directly in AdminHomesDir: empty, mode AdminHomeMode, owned by uid
	// and gid, unless something is at that path already. It reports
	// whether it created it.
	CreateAdminHome(home string, uid, gid uint32) (bool, error)

	// AddGroupMember adds name to the members of the local group group,
	// in /etc/group and in /etc/gshadow. It fails when the group does not
	// exist, which it never creates, or when name does not resolve.
	AddGroupMember(group, name string) error

	// RemoveGroupMember removes name from the members of the local group
	// group, in /etc/group and in /etc/gshadow. It fails when the group
	// does not list name as a member.
	RemoveGroupMember(group, name string) error

	// EndSessions ends every session and process of uid, and reports
	// whether a process of uid is still running afterwards.
	EndSessions(uid uint32) (left bool, err error)

	// EndScheduled ends the scheduled work of the account name with uid:
	// its crontab, its at jobs, and its linger, without which systemd ends
	// its user manager, and the timers in it, with its last session. C3,
	// "What ends each thing": "cron, at, timers and linger of a locked
	// account" end at teardown.
	EndScheduled(uid uint32, name string) error

	// WriteSecret makes content the file name in SecretsDir: owned by root
	// with group gid and mode 0440, or by root:root with mode 0400 when gid
	// is 0. It is written as a new file renamed over the old one, so a
	// reader that opened the old one keeps reading the old one.
	WriteSecret(name string, content []byte, gid uint32) error

	// RemoveSecret removes the file name from SecretsDir. A file that is
	// not there is not an error.
	RemoveSecret(name string) error

	// ListSecrets returns the names of the files in SecretsDir, sorted.
	ListSecrets() ([]string, error)

	// GIDHolders returns every process that holds gid in any of its
	// credentials: real, effective, saved or file-system GID, or a
	// supplementary group.
	GIDHolders(gid uint32) ([]Proc, error)

	// Kill ends the process p with SIGKILL, unless its PID now names
	// another process: one that started at another time.
	Kill(p Proc) error

	// WriteUnder makes content the file rel below the directory dir,
	// owned by uid and gid with mode mode, written as a new file renamed
	// over the old one. It follows no symbolic link, in dir or below it.
	// The directories it creates below dir are owned by uid and gid, with
	// mode mode and the search bit added wherever the read bit is.
	WriteUnder(dir, rel string, content []byte, mode fs.FileMode, uid, gid uint32) error

	// RemoveUnder removes the file rel below dir, following no symbolic
	// link. A file that is not there is not an error.
	RemoveUnder(dir, rel string) error

	// ReadUnder returns the content of the file rel below dir, following no
	// symbolic link, and fails for a file larger than max bytes. A missing
	// file is an error that wraps fs.ErrNotExist.
	ReadUnder(dir, rel string, max int64) ([]byte, error)

	// WriteView makes view and env the files <name>.json and <name>.env
	// in accountview.Dir, owned by root with group gid and mode 0440.
	WriteView(name string, view, env []byte, gid uint32) error

	// RemoveLinks removes the secret links that the session hook made in
	// the home, running the hook's removal as the account uid, with group
	// gid and no other group, and waiting for it. A home that is not there
	// has none.
	RemoveLinks(home string, uid, gid uint32) error

	// EditShadowFile replaces the host file path, one of the files the
	// shadow tools edit such as /etc/subuid, with what edit makes of its
	// content, while holding the lock those tools take on it. A missing
	// file is edited from no content. Content that edit returns unchanged
	// is not written.
	EditShadowFile(path string, edit func(old []byte) ([]byte, error)) error

	// EnsureSharedFolder makes a shared folder, or sets its owner, mode
	// and ACLs, as C3 says ("Shared folders"). ErrNotMounted,
	// ErrNoParent, ErrFolderLink and ErrNotFolder say why it left the
	// folder alone.
	EnsureSharedFolder(f SharedFolder) (FolderResult, error)

	// TailscaleSSH reports whether Tailscale's own SSH server is on: on is
	// false on a host without Tailscale and on one whose tailscaled is not
	// running. err says why it cannot tell.
	TailscaleSSH() (on bool, err error)

	Systemd
	NFS
}

// Systemd is what the agent does to systemd to hand a secret to the units
// that use it: C3, "Services".
type Systemd interface {
	// SystemdRunning reports whether systemd runs the host: whether
	// DropInDir is a directory.
	SystemdRunning() bool

	// WriteDropIn makes content the drop-in DropInName(secret) of unit in
	// DropInDir, owned by root with mode 0644, written as a new file
	// renamed over the old one. The unit's drop-in directory is created,
	// mode 0755, when it is missing.
	WriteDropIn(unit, secret string, content []byte) error

	// RemoveDropIn removes the drop-in DropInName(secret) of unit. A
	// drop-in that is not there is not an error.
	RemoveDropIn(unit, secret string) error

	// DropIns returns, by unit, the names of the secrets whose drop-ins
	// are in DropInDir, sorted.
	DropIns() (map[string][]string, error)

	// DaemonReload runs `systemctl daemon-reload`, after which a unit
	// that starts takes its drop-ins as they are now. Up to systemd 255 a
	// slice that is running takes its limits at once too.
	DaemonReload() error

	// WriteLimits makes content the drop-in LimitsName of the user slice
	// of uid in LimitsDir, owned by root with mode 0644, written as a new
	// file renamed over the old one. The slice's drop-in directory is
	// created, mode 0755, when it is missing. Only a UID in
	// MinLimitsUID-MaxLimitsUID has one. C3, "Per-person limits".
	WriteLimits(uid uint32, content []byte) error

	// RemoveLimits removes the drop-in LimitsName of the user slice of
	// uid, and the slice's drop-in directory when nothing else is in it.
	// A drop-in that is not there is not an error.
	RemoveLimits(uid uint32) error

	// Limits returns, by UID, the content of every drop-in LimitsName of
	// a user slice in LimitsDir whose UID is in MinLimitsUID-MaxLimitsUID.
	Limits() (map[uint32][]byte, error)

	// UnitStatus asks systemd how unit stands.
	UnitStatus(unit string) (UnitStatus, error)

	// TryRestart runs `systemctl try-restart` on unit, which restarts a
	// unit that is running and leaves one that is not, and waits for it.
	TryRestart(unit string) error

	// Clock returns the boot ID and the monotonic clock in microseconds:
	// the clock systemd stamps units with.
	Clock() (boot string, usec uint64, err error)
}

// UnitStatus is how a unit stands, as `systemctl show` says.
type UnitStatus struct {
	// LoadState is "loaded", or "not-found" for a unit the host lacks.
	LoadState string

	// ActiveState is "active", "inactive", "failed", "activating" and
	// so on.
	ActiveState string

	// Started is when the unit last left the inactive state, in
	// microseconds of the monotonic clock (InactiveExitTimestampMonotonic),
	// or 0. A unit takes its credentials as it starts, after this.
	Started uint64
}

// Running reports whether the unit runs, or is starting, reloading or
// stopping: whether it may hold a copy of a credential.
func (u UnitStatus) Running() bool {
	return u.ActiveState != "" && u.ActiveState != "inactive" && u.ActiveState != "failed"
}

// SecretsDir is where the host's secrets are delivered. C1: a service
// reads "/run/bunkhouse/secrets/<name>".
const SecretsDir = "/run/bunkhouse/secrets"

// Proc is one process, as GIDHolders finds it and Kill ends it.
type Proc struct {
	PID int

	// Start is when the process started, in clock ticks after boot (field
	// 22 of /proc/<pid>/stat), so that Kill never ends a process that has
	// taken over the PID.
	Start uint64

	// UID is its real UID and Name its command name, for reports.
	UID  uint32
	Name string
}

// Runner runs a program and returns its standard output and its exit
// status. err is for a program that could not be run or did not finish; a
// program that ran and failed has a status other than 0 and no err. Exec
// then puts the last lines of the program's standard error after its
// standard output (stderrTail), so that an error made from the output says
// why it failed.
type Runner func(name string, args ...string) (stdout []byte, status int, err error)

// Exec is the Runner of a real host: the program from a fixed PATH, with a
// fixed environment, standard input closed, and a time limit of a minute.
func Exec(name string, args ...string) ([]byte, int, error) {
	return execFor(time.Minute, name, args...)
}

// InstallLimit is how long the package installer may run (Host.Install):
// apt-get fetching a package from a slow mirror can take more than a
// minute.
const InstallLimit = 15 * time.Minute

// ExecFor returns a Runner like Exec with the time limit limit.
func ExecFor(limit time.Duration) Runner {
	return func(name string, args ...string) ([]byte, int, error) { return execFor(limit, name, args...) }
}

func execFor(limit time.Duration, name string, args ...string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && ctx.Err() == nil {
		out := stdout.Bytes()
		if tail := stderrTail(stderr.Bytes()); tail != "" {
			if len(out) > 0 && out[len(out)-1] != '\n' {
				out = append(out, '\n')
			}
			out = append(out, tail+"\n"...)
		}
		return out, exit.ExitCode(), nil
	}
	if err != nil {
		return nil, -1, fmt.Errorf("%s: %w: %s", name, err, stderrTail(stderr.Bytes()))
	}
	return stdout.Bytes(), 0, nil
}

// The most of a program's standard error that stderrTail keeps.
const (
	stderrLines = 3
	stderrBytes = 512
)

// stderrTail is the end of b: its last stderrLines lines that are not
// blank, at most stderrBytes of them, as valid UTF-8.
func stderrTail(b []byte) string {
	var lines []string
	for line := range strings.SplitSeq(string(b), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimRight(line, " \t\r"))
		}
	}
	if len(lines) > stderrLines {
		lines = lines[len(lines)-stderrLines:]
	}
	s := strings.Join(lines, "\n")
	if len(s) > stderrBytes {
		s = "..." + s[len(s)-stderrBytes:]
	}
	return strings.ToValidUTF8(s, "")
}

// Host is the System of a real host.
type Host struct {
	// Root stands in for "/": paths.SystemRoot() in production.
	Root paths.Root

	// Run runs the host's programs: Exec in production.
	Run Runner

	// Install runs the package installer, which may take longer than
	// Run allows: ExecFor(InstallLimit) in production. Nil means Run.
	Install Runner
}

var _ System = Host{}

func (h Host) path(hostPath string) (string, error) { return h.Root.Path(hostPath) }

// ReadFile reads the file at the host path.
func (h Host) ReadFile(path string) ([]byte, error) {
	p, err := h.path(path)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// ListDir lists the host directory.
func (h Host) ListDir(dir string) ([]string, error) {
	p, err := h.path(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

// ReplaceFile replaces the file with rootfile.Replace, the writer of C4's
// files.
func (h Host) ReplaceFile(dir, name string, content []byte) error {
	p, err := h.path(dir)
	if err != nil {
		return err
	}
	// C4: "The two directories are owned by root with mode 0755".
	if err := os.MkdirAll(p, 0o755); err != nil {
		return err
	}
	return rootfile.Replace(p, name, content)
}

// RemoveFile removes the file with rootfile.Remove.
func (h Host) RemoveFile(dir, name string) error {
	p, err := h.path(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return rootfile.Remove(p, name)
}

// plainName reports whether name is one path element that sudo reads: no
// dot anywhere, because sudo skips a drop-in whose name has one, and no
// slash.
func plainName(name string) bool {
	return name != "" && !strings.ContainsAny(name, "./\x00") && !strings.HasSuffix(name, "~")
}

// InstallSudoers writes the drop-in to a file in SudoersDir whose name
// starts with a dot, which sudo skips, checks that file with `visudo -c -q
// -f`, and only then renames it into place and flushes the directory.
func (h Host) InstallSudoers(name string, content []byte) (err error) {
	if !plainName(name) {
		return fmt.Errorf("system: not a sudoers drop-in name: %q", name)
	}
	dir, err := h.path(SudoersDir)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(content); err != nil {
		return err
	}
	if err = tmp.Chmod(0o440); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	out, status, err := h.Run("visudo", "-c", "-q", "-f", tmp.Name())
	if err != nil {
		return err
	}
	if status != 0 {
		return fmt.Errorf("system: visudo refuses the rule for %s: %s", name, lastLine(out))
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}

// RemoveSudoers removes the drop-in and flushes the directory.
func (h Host) RemoveSudoers(name string) error {
	if !plainName(name) {
		return fmt.Errorf("system: not a sudoers drop-in name: %q", name)
	}
	dir, err := h.path(SudoersDir)
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// SudoIsClassic runs `sudo -V`. Classic sudo starts its answer with "Sudo
// version"; sudo-rs and others do not. A host without sudo has no classic
// sudo.
func (h Host) SudoIsClassic() (bool, error) {
	out, status, err := h.Run("sudo", "-V")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return status == 0 && strings.HasPrefix(string(out), "Sudo version "), nil
}

// SudoPrograms are the sudo programs a host may have: on some, sudo is
// sudo-rs and classic sudo is sudo.ws. C3, condition 3: the agent asks
// "with every sudo program installed on the host".
var SudoPrograms = []string{"sudo", "sudo.ws", "sudo-rs"}

// SudoList runs `<program> -n -l -U <name>` as root.
func (h Host) SudoList(program, name string) ([]byte, int, bool, error) {
	if !slices.Contains(SudoPrograms, program) {
		return nil, 0, false, fmt.Errorf("system: not a sudo program: %q", program)
	}
	if !plainName(name) || strings.HasPrefix(name, "-") {
		return nil, 0, false, fmt.Errorf("system: not an account name: %q", name)
	}
	out, status, err := h.Run(program, "-n", "-l", "-U", name)
	if errors.Is(err, exec.ErrNotFound) {
		return nil, 0, false, nil
	}
	return out, status, err == nil, err
}

// ProgramDirs are the directories a host keeps its programs in, the ones
// SudoProgramID looks in.
var ProgramDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// SudoProgramID hashes every copy of program on ProgramDirs. A path that is
// a directory, or that a link leads nowhere from, holds no program.
func (h Host) SudoProgramID(program string) (string, error) {
	if !slices.Contains(SudoPrograms, program) {
		return "", fmt.Errorf("system: not a sudo program: %q", program)
	}
	var id strings.Builder
	for _, dir := range ProgramDirs {
		p, err := h.path(dir + "/" + program)
		if err != nil {
			return "", err
		}
		info, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) || err == nil && !info.Mode().IsRegular() {
			continue
		}
		if err != nil {
			return "", err
		}
		content, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&id, "%s/%s %x\n", dir, program, sha256.Sum256(content))
	}
	return id.String(), nil
}

// Getent runs getent. Status 2 is "one or more supplied key could not be
// found", which is an answer.
func (h Host) Getent(db, service string, keys ...string) ([]string, error) {
	if db != "passwd" && db != "group" {
		return nil, fmt.Errorf("system: getent of %q", db)
	}
	var args []string
	if service != "" {
		args = append(args, "-s", service)
	}
	args = append(args, db)
	args = append(args, keys...)
	out, status, err := h.Run("getent", args...)
	if err != nil {
		return nil, err
	}
	if status != 0 && status != 2 {
		return nil, fmt.Errorf("system: getent %s exited with status %d: %s", strings.Join(args, " "), status, lastLine(out))
	}
	// With status 2 getent prints the keys it found, and nothing on
	// standard error, so nothing of standard error follows them here.
	var lines []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// CreateHome makes home as root, copies SkelDir into it without following
// any symbolic link, and only then gives each thing it made to uid and gid,
// the home itself last, so that the account can change nothing in it while
// it is being made. It is made under a name that starts with a dot beside
// home, and renamed to home only when it is complete; one that fails part
// way is removed. So something at home is never a home that was half made,
// and a later call that finds it there may rightly leave it alone, if it is
// a directory that uid owns. Anything else is not the account's home: a
// home left by an account that had the name under another UID would let
// whoever has that UID now put files there that run as this account. It is
// neither used nor moved, since it may hold someone's files, and the error
// says what to do with it.
func (h Host) CreateHome(home string, uid, gid uint32) (bool, error) {
	dst, err := h.path(home)
	if err != nil {
		return false, err
	}
	if info, err := os.Lstat(dst); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && info.IsDir() && st.Uid == uid {
			return false, nil
		}
		return false, notHome(home, uid, gid)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, err
	}
	// What a crash left of an earlier try goes first.
	tmp := filepath.Join(filepath.Dir(dst), ".bunkhouse-new-"+filepath.Base(dst))
	if err := os.RemoveAll(tmp); err != nil {
		return false, err
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return false, err
	}
	if err := fillHome(h, tmp, uid, gid); err != nil {
		return false, errors.Join(err, os.RemoveAll(tmp))
	}
	// Labelled as a home under its final name's directory, before it is
	// one: the policy's pattern for homes matches the temporary name too.
	if err := h.Relabel(path.Join(path.Dir(home), filepath.Base(tmp)), true); err != nil {
		return false, errors.Join(err, os.RemoveAll(tmp))
	}
	if err := renameNoReplace(tmp, dst); err != nil {
		return false, errors.Join(err, os.RemoveAll(tmp))
	}
	return true, syncDir(filepath.Dir(dst))
}

// ErrNotHome is what CreateHome returns when something other than the
// account's home is at its path.
var ErrNotHome = errors.New("not the account's home")

// notHome is the error for something at home that is not a directory that
// uid owns, with what to do about it.
func notHome(home string, uid, gid uint32) error {
	return fmt.Errorf("system: %s is there already and is not a directory that UID %d owns, so it is %w and no home is made. Fix: if it holds this account's files, give them to it (chown -R %d:%d %s); otherwise move it away. The home is made at the next reconcile",
		home, uid, ErrNotHome, uid, gid, home)
}

// renameNoReplace renames a directory to a path where nothing is. Only
// root writes in the directories homes are made in, so nothing comes
// between the check and the rename.
func renameNoReplace(from, to string) error {
	if _, err := os.Lstat(to); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("system: %s is there already: %w", to, err)
	}
	return os.Rename(from, to)
}

// CreateAdminHome makes the admin home as CreateHome makes a home, with
// nothing copied into it: a directory with a name that starts with a dot,
// mode AdminHomeMode and given to uid and gid, renamed to home. home must be
// a name directly in AdminHomesDir. Every directory on the way, from the
// root down to AdminHomesDir, must be a directory and not a symbolic link,
// owned by the agent's user and writable by nobody else; AdminHomesDir is
// made, with mode AdminHomesDirMode, when it is missing, and given that mode
// when it has another. So nothing that another user controls lies on the
// path to an admin home.
func (h Host) CreateAdminHome(home string, uid, gid uint32) (bool, error) {
	name := path.Base(home)
	if path.Dir(home) != AdminHomesDir || !plainName(name) || strings.HasPrefix(name, "-") {
		return false, fmt.Errorf("system: not an admin home: %q", home)
	}
	parent, err := h.adminHomesDir()
	if err != nil {
		return false, err
	}
	dst := filepath.Join(parent, name)
	if info, err := os.Lstat(dst); err == nil {
		// Only a directory the account owns is its home. Anything else
		// there (a home left by an account that had the name under
		// another UID, a file, a link) would let its owner put files
		// that run as the admin account, so it is moved aside, kept for
		// root to look at, and the home is made new.
		if st, ok := info.Sys().(*syscall.Stat_t); ok && info.IsDir() && st.Uid == uid {
			return false, nil
		}
		aside := filepath.Join(parent, fmt.Sprintf(".bunkhouse-old-%s-%d", name, time.Now().UnixNano()))
		if err := renameNoReplace(dst, aside); err != nil {
			return false, fmt.Errorf("system: move aside %s, which is not the home of UID %d: %w", dst, uid, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	tmp := filepath.Join(parent, ".bunkhouse-new-"+name)
	if err := os.RemoveAll(tmp); err != nil {
		return false, err
	}
	if err := os.Mkdir(tmp, AdminHomeMode); err != nil {
		return false, err
	}
	err = os.Chmod(tmp, AdminHomeMode)
	if err == nil {
		err = os.Lchown(tmp, int(uid), int(gid))
	}
	if err == nil {
		err = h.Relabel(path.Join(AdminHomesDir, filepath.Base(tmp)), false)
	}
	if err == nil {
		err = renameNoReplace(tmp, dst)
	}
	if err != nil {
		return false, errors.Join(err, os.RemoveAll(tmp))
	}
	return true, syncDir(parent)
}

// adminHomesDir checks every directory from the root down to AdminHomesDir,
// making the missing ones, and returns AdminHomesDir under the root.
func (h Host) adminHomesDir() (string, error) {
	euid := os.Geteuid()
	var host string
	for part := range strings.SplitSeq(strings.TrimPrefix(AdminHomesDir, "/"), "/") {
		host += "/" + part
		p, err := h.path(host)
		if err != nil {
			return "", err
		}
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			if err := os.Mkdir(p, AdminHomesDirMode); err != nil {
				return "", err
			}
			if err := os.Chmod(p, AdminHomesDirMode); err != nil {
				return "", err
			}
			info, err = os.Lstat(p)
		}
		if err != nil {
			return "", err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		switch {
		case !info.IsDir():
			return "", fmt.Errorf("system: %s is not a directory", host)
		case !ok || int(st.Uid) != euid:
			return "", fmt.Errorf("system: %s is not owned by the agent's user", host)
		case info.Mode().Perm()&0o022 != 0:
			return "", fmt.Errorf("system: %s is writable by others than its owner", host)
		}
		if host == AdminHomesDir && info.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != AdminHomesDirMode {
			if err := os.Chmod(p, AdminHomesDirMode); err != nil {
				return "", err
			}
		}
		if host == AdminHomesDir {
			return p, nil
		}
	}
	return "", errors.New("system: no admin homes directory")
}

// fillHome copies SkelDir into dst and gives everything to uid and gid.
func fillHome(h Host, dst string, uid, gid uint32) error {
	skel, err := h.path(SkelDir)
	if err != nil {
		return err
	}
	var made []string
	err = filepath.WalkDir(skel, func(src string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && src == skel {
			return filepath.SkipDir
		}
		if err != nil {
			return err
		}
		if src == skel {
			return nil
		}
		rel, err := filepath.Rel(skel, src)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode().Perm() // no set-ID or sticky bit is copied
		switch {
		case d.Type().IsDir():
			err = os.Mkdir(target, mode)
		case d.Type().IsRegular():
			err = copyFile(src, target, mode)
		case d.Type()&fs.ModeSymlink != 0:
			var link string
			if link, err = os.Readlink(src); err == nil {
				err = os.Symlink(link, target)
			}
		default:
			return nil
		}
		if err != nil {
			return err
		}
		made = append(made, target)
		return nil
	})
	if err != nil {
		return err
	}
	for _, p := range slices.Backward(made) {
		if err := os.Lchown(p, int(uid), int(gid)); err != nil {
			return err
		}
	}
	if err := os.Chmod(dst, HomeMode); err != nil {
		return err
	}
	return os.Lchown(dst, int(uid), int(gid))
}

// copyFile copies a regular file without following a symbolic link at
// either end, into a file that must not exist yet.
func copyFile(src, dst string, mode fs.FileMode) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Chmod(mode); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// AddGroupMember runs `gpasswd -a <name> <group>`. gpasswd is the shadow
// suite's own writer of /etc/group and /etc/gshadow, under the locks every
// other tool of the suite takes; it refuses a group that /etc/group does not
// have and a name that does not resolve, and adds a member once. C4: local
// groups are the host's own files, not the table.
func (h Host) AddGroupMember(group, name string) error {
	return h.gpasswd("-a", name, group)
}

// RemoveGroupMember runs `gpasswd -d <name> <group>`, which removes the
// member from both files and fails when neither lists it.
func (h Host) RemoveGroupMember(group, name string) error {
	return h.gpasswd("-d", name, group)
}

// gpasswd runs gpasswd on the group files under Root: with `-R <prefix>`,
// which chroots there, when Root is not "/".
func (h Host) gpasswd(flag, name, group string) error {
	if !groupFileName(name) || !groupFileName(group) {
		return fmt.Errorf("system: not a name for the group files: %q %q", name, group)
	}
	var args []string
	if prefix := h.Root.Prefix(); prefix != "/" {
		if prefix == "" {
			return errors.New("system: root is not set")
		}
		args = append(args, "-R", prefix)
	}
	args = append(args, flag, name, group)
	if out, status, err := h.Run("gpasswd", args...); err != nil {
		return err
	} else if status != 0 {
		return fmt.Errorf("system: gpasswd %s %s %s exited with status %d: %s", flag, name, group, status, lastLine(out))
	}
	return nil
}

// groupFileName reports whether s can stand as a name in the group files
// and as an argument: not empty, no option, and no separator of the files.
func groupFileName(s string) bool {
	return s != "" && !strings.HasPrefix(s, "-") && !strings.ContainsAny(s, ":,/ \t\n\r\x00")
}

// The spools of cron and at, and logind's record of linger, on Debian and
// Ubuntu, and the spools of cronie and at on the RHEL family.
const (
	CronDir   = "/var/spool/cron/crontabs"
	AtDir     = "/var/spool/cron/atjobs"
	LingerDir = "/var/lib/systemd/linger"

	CronDirRHEL = "/var/spool/cron"
	AtDirRHEL   = "/var/spool/at"
)

// spools returns the host's spools of cron and at.
func (h Host) spools() (cron, at string) {
	if h.Family() == osrelease.RHEL {
		return CronDirRHEL, AtDirRHEL
	}
	return CronDir, AtDir
}

// EndScheduled removes the crontab named name if uid owns it, as cron runs
// a crontab only as its owner; removes every at job that uid owns, which
// atd runs as their owner; and, when logind records linger for name, turns
// it off with `loginctl disable-linger` and checks that the record is gone.
// cron and atd read their spools again when these change.
func (h Host) EndScheduled(uid uint32, name string) error {
	if !plainName(name) {
		return fmt.Errorf("system: not an account name: %q", name)
	}
	cronDir, atDir := h.spools()
	cron, err := h.path(cronDir)
	if err != nil {
		return err
	}
	if err := removeOwned(cron, uid, func(n string) bool { return n == name }); err != nil {
		return err
	}
	at, err := h.path(atDir)
	if err != nil {
		return err
	}
	if err := removeOwned(at, uid, func(n string) bool { return !strings.HasPrefix(n, ".") }); err != nil {
		return err
	}
	linger, err := h.path(LingerDir + "/" + name)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(linger); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	id := strconv.FormatUint(uint64(uid), 10)
	if out, status, err := h.Run("loginctl", "disable-linger", id); err != nil {
		return err
	} else if status != 0 {
		return fmt.Errorf("system: loginctl disable-linger %s exited with status %d: %s", id, status, lastLine(out))
	}
	if _, err := os.Lstat(linger); err == nil {
		return fmt.Errorf("system: %s still lingers after loginctl disable-linger", name)
	}
	return nil
}

// removeOwned removes the regular files in dir that uid owns and whose
// names match, and flushes dir when it removed one. A missing dir has
// none.
func removeOwned(dir string, uid uint32, match func(string) bool) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	removed := false
	for _, e := range entries {
		if !match(e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || !ok || st.Uid != uid {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		removed = true
	}
	if removed {
		return syncDir(dir)
	}
	return nil
}

// endRounds and endPause bound how long EndSessions waits for the processes
// it killed to go: one killed with SIGKILL is listed until it has exited
// and been reaped, and logind stops the account's user manager after
// terminate-user has returned.
var (
	endRounds = 20
	endPause  = 100 * time.Millisecond
)

// EndSessions ends the account's sessions with logind (`loginctl
// terminate-user`, which works by UID even when the name no longer
// resolves), then kills every process in the units logind keeps for the UID
// (`loginctl kill-user --signal=SIGKILL`): systemd 255 leaves a session
// whose connection has closed to terminate-user, and with it the root
// processes started there with sudo. It then kills what is left of the
// account's processes by real and by effective UID with `pkill -KILL`, and
// asks `pgrep` whether any is left. While one is, it kills and asks again,
// endRounds times at most, endPause apart. A status of 1 from loginctl,
// pkill or pgrep means there was nothing to act on.
func (h Host) EndSessions(uid uint32) (bool, error) {
	id := strconv.FormatUint(uint64(uid), 10)
	for _, args := range [][]string{{"terminate-user", id}, {"kill-user", id, "--signal=SIGKILL"}} {
		out, status, err := h.Run("loginctl", args...)
		if errors.Is(err, exec.ErrNotFound) {
			break
		} else if err != nil {
			return true, err
		} else if status != 0 && status != 1 {
			return true, fmt.Errorf("system: loginctl %s exited with status %d: %s", strings.Join(args, " "), status, lastLine(out))
		}
	}
	for round := 1; ; round++ {
		left, err := h.killAndLook(id)
		if err != nil || !left || round == endRounds {
			return left, err
		}
		time.Sleep(endPause)
	}
}

// killAndLook kills the processes of the UID id with `pkill -KILL` and
// tells whether `pgrep` still finds one.
func (h Host) killAndLook(id string) (bool, error) {
	for _, flag := range []string{"-U", "-u"} {
		if out, status, err := h.Run("pkill", "-KILL", flag, id); err != nil {
			return true, err
		} else if status != 0 && status != 1 {
			return true, fmt.Errorf("system: pkill -KILL %s %s exited with status %d: %s", flag, id, status, lastLine(out))
		}
	}
	for _, flag := range []string{"-U", "-u"} {
		out, status, err := h.Run("pgrep", flag, id)
		if err != nil {
			return true, err
		}
		switch status {
		case 0:
			return true, nil
		case 1:
		default:
			return true, fmt.Errorf("system: pgrep %s %s exited with status %d: %s", flag, id, status, lastLine(out))
		}
	}
	return false, nil
}
