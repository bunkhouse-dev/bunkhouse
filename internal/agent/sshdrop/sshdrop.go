// Package sshdrop is the sshd drop-in of C3, "Host safety conditions",
// condition 7: one Match User block that lists the host's local accounts
// as exceptions and holds every other name to its policy keys. Enrollment
// installs it, and the agent rewrites it when the local accounts change:
// "The exceptions are the accounts in the host's local files, and the agent
// rewrites the list when those files change."
package sshdrop

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/system"
)

// Host is what installing the drop-in reads and changes.
type Host interface {
	system.System
	system.Setup
}

// The login path's fixed names. C4, "The key lookup": "sshd runs
// /usr/libexec/bunkhouse/authorized-keys <name> <uid>" and "It runs as
// _bunkhouse-keys, a local system account that the package creates for
// nothing else."
const (
	KeyLookup = "/usr/libexec/bunkhouse/authorized-keys"
	KeysUser  = "_bunkhouse-keys"
)

// Path is the sshd drop-in. C3, condition 7: "The agent names its file so
// that it is read first." Debian and Ubuntu read /etc/ssh/sshd_config.d/
// *.conf in order of name from the top of sshd_config, and "00-" comes
// before the names that packages and cloud images use.
const Path = "/etc/ssh/sshd_config.d/00-bunkhouse.conf"

// ProbeName is the managed name the effective configuration is checked for
// when the host serves no account yet. It is not a local account (that is
// checked) and starts with a prefix that C1 reserves, so no managed account
// is ever called it either.
const ProbeName = "bunkhouse-probe"

// ProbeAddrs are the client addresses the effective configuration is
// checked from, as C3 asks: "for a managed name and a real client address".
// They cover loopback, each private range, the shared range that overlay
// networks use, and public addresses of both families; the address of the
// person enrolling is added when there is one.
var ProbeAddrs = []string{
	"127.0.0.1", "10.1.2.3", "172.16.1.2", "192.168.1.2", "100.64.1.2", "203.0.113.7",
	"::1", "fd00::7", "2001:db8::7",
}

// wantSSHD is what `sshd -T` must print for a managed name: the five
// keywords of condition 7, as sshd prints them.
var wantSSHD = [][2]string{
	{"authorizedkeysfile", "none"},
	{"authorizedkeyscommand", KeyLookup + " %u %U"},
	{"authorizedkeyscommanduser", KeysUser},
	{"trustedusercakeys", "none"},
	{"authenticationmethods", "publickey"},
}

// Content returns the drop-in for a host whose local accounts are local. C3,
// condition 7: "The agent writes one sshd Match User block. Its pattern lists
// the host's local accounts as exceptions and then matches every other name,
// so sshd compares the login name and looks nothing up." The block is closed
// with "Match all", so that nothing read after this file can fall into it.
func Content(local []string) ([]byte, error) {
	if len(local) == 0 {
		return nil, errors.New("the host has no local account, not even root")
	}
	var pattern []string
	for _, name := range local {
		if name == "" || strings.ContainsAny(name, "*?!,\"' \t\\#") {
			// sshd would read such a name as a pattern, or not as one name.
			return nil, fmt.Errorf("the local account %q has a name that an sshd Match pattern cannot list", name)
		}
		pattern = append(pattern, "!"+name)
	}
	pattern = append(pattern, "*")
	var b bytes.Buffer
	b.WriteString("# Written by bunkhoused enroll, and removed by bunkhoused unenroll.\n")
	b.WriteString("# Every name that is not a local account of this host is a managed\n")
	b.WriteString("# account, which logs in with its policy keys and in no other way.\n")
	fmt.Fprintf(&b, "Match User %s\n", strings.Join(pattern, ","))
	fmt.Fprintf(&b, "\tAuthorizedKeysFile none\n")
	fmt.Fprintf(&b, "\tAuthorizedKeysCommand %s %%u %%U\n", KeyLookup)
	fmt.Fprintf(&b, "\tAuthorizedKeysCommandUser %s\n", KeysUser)
	fmt.Fprintf(&b, "\tTrustedUserCAKeys none\n")
	fmt.Fprintf(&b, "\tAuthenticationMethods publickey\n")
	b.WriteString("Match all\n")
	return b.Bytes(), nil
}

// Excepted returns the local accounts a drop-in lists as exceptions.
func Excepted(content []byte) []string {
	for line := range strings.SplitSeq(string(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "Match" && fields[1] == "User" {
			var out []string
			for p := range strings.SplitSeq(fields[2], ",") {
				if name, ok := strings.CutPrefix(p, "!"); ok {
					out = append(out, name)
				}
			}
			return out
		}
	}
	return nil
}

// Check is what the drop-in is checked with.
type Check struct {
	// Local are the local accounts, and Logins those of them that can log
	// in, root always among them (LocalAccounts).
	Local, Logins []string

	// Managed are managed names to check, beside ProbeName.
	Managed []string

	// Addrs are the client addresses.
	Addrs []string
}

// effective runs `sshd -T -C` for a name and an address and returns its
// keywords.
func effective(h Host, name, addr string) (map[string]string, error) {
	out, status, err := h.SSHD("-T", "-C", "user="+name+",host="+addr+",addr="+addr)
	if err != nil {
		return nil, err
	}
	if status != 0 {
		return nil, fmt.Errorf("sshd -T for %s from %s exited with status %d: %s", name, addr, status, strings.TrimSpace(string(out)))
	}
	cfg := map[string]string{}
	for line := range strings.SplitSeq(string(out), "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if key != "" {
			if old, ok := cfg[key]; ok {
				// Keywords that sshd prints once per value.
				value = old + "\n" + value
			}
			cfg[key] = value
		}
	}
	return cfg, nil
}

// snapshot is the effective configuration of each name from each address.
type snapshot map[[2]string]map[string]string

func takeSnapshot(h Host, names, addrs []string) (snapshot, error) {
	s := snapshot{}
	for _, n := range names {
		for _, a := range addrs {
			cfg, err := effective(h, n, a)
			if err != nil {
				return nil, err
			}
			s[[2]string{n, a}] = cfg
		}
	}
	return s, nil
}

// checkManaged checks condition 7 for every managed name from every
// address.
func checkManaged(h Host, c Check) error {
	for _, n := range append([]string{ProbeName}, c.Managed...) {
		for _, a := range c.Addrs {
			cfg, err := effective(h, n, a)
			if err != nil {
				return err
			}
			for _, kv := range wantSSHD {
				if cfg[kv[0]] != kv[1] {
					return fmt.Errorf("for a managed account (%s, from %s) sshd's effective %s is %q, not %q: an earlier Match block or file sets it",
						n, a, kv[0], cfg[kv[0]], kv[1])
				}
			}
		}
	}
	return nil
}

// Verify checks condition 7 as it stands, and changes nothing: the
// configuration parses, and sshd's effective configuration holds every
// managed name of c, and ProbeName, to the key lookup from every address.
// The agent runs it when what sshd reads has changed (Fingerprint), and not
// only when it rewrites the drop-in: "No Match block that sshd reads
// earlier, and that applies to a managed name, sets any of these keywords."
func Verify(h Host, c Check) error {
	if out, status, err := h.SSHD("-t"); err != nil || status != 0 {
		return errors.Join(err, fmt.Errorf("sshd -t refuses the configuration: %s", strings.TrimSpace(string(out))))
	}
	return checkManaged(h, c)
}

// ConfigPath is sshd's main configuration file.
const ConfigPath = "/etc/ssh/sshd_config"

// Fingerprint hashes what Verify's answer depends on that the agent can
// read: sshd's configuration file, every file it includes, the drop-in
// directory among them, and the names and addresses of c. What it cannot
// see, such as a new sshd, is covered by checking again from time to time.
func Fingerprint(h system.System, c Check) [sha256.Size]byte {
	sum := sha256.New()
	put := func(kind, name string, content []byte) {
		for _, s := range []string{kind, name, string(content)} {
			fmt.Fprintf(sum, "%d:%s", len(s), s)
		}
	}
	for _, n := range c.Managed {
		put("name", n, nil)
	}
	for _, a := range c.Addrs {
		put("addr", a, nil)
	}
	seen := map[string]bool{}
	var file func(p string)
	file = func(p string) {
		if seen[p] || len(seen) > 256 {
			return
		}
		seen[p] = true
		b, err := h.ReadFile(p)
		if err != nil {
			put("unreadable", p, []byte(err.Error()))
			return
		}
		put("file", p, b)
		for line := range strings.SplitSeq(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || !strings.EqualFold(fields[0], "Include") {
				continue
			}
			for _, arg := range fields[1:] {
				if !strings.HasPrefix(arg, "/") {
					arg = "/etc/ssh/" + arg
				}
				dir, pattern := path.Dir(arg), path.Base(arg)
				if !strings.ContainsAny(pattern, "*?[") {
					file(arg)
					continue
				}
				names, err := h.ListDir(dir)
				if err != nil {
					put("unreadable", dir, []byte(err.Error()))
					continue
				}
				put("dir", dir, []byte(strings.Join(names, "/")))
				for _, n := range names {
					if ok, _ := path.Match(pattern, n); ok {
						file(path.Join(dir, n))
					}
				}
			}
		}
	}
	file(ConfigPath)
	var out [sha256.Size]byte
	copy(out[:], sum.Sum(nil))
	return out
}

// Install writes the drop-in and checks it with sshd itself, and reloads
// sshd only once every check has passed. A drop-in that it wrote and that
// fails a check is taken back out, or the one there before is put back,
// before it returns the error: "if sshd -t fails, remove the drop-in and
// stop". When the drop-in on disk is already the one wanted, nothing is
// written; the checks still run, and a failure is returned without touching
// the file, since removing it would open managed logins. sshd is reloaded
// then as well: nothing shows whether the running sshd has read the file,
// and a run that wrote it may have stopped, or failed, before its reload.
// written reports whether it wrote the file.
func Install(h Host, c Check) (written bool, err error) {
	want, err := Content(c.Local)
	if err != nil {
		return false, err
	}
	old, err := h.ReadFile(Path)
	had := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if had && bytes.Equal(old, want) {
		if out, status, err := h.SSHD("-t"); err != nil || status != 0 {
			return false, errors.Join(err, fmt.Errorf("sshd -t refuses the configuration: %s", strings.TrimSpace(string(out))))
		}
		if err := checkManaged(h, c); err != nil {
			return false, err
		}
		if err := h.ReloadSSH(); err != nil {
			return false, fmt.Errorf("reload sshd: %w", err)
		}
		return false, nil
	}

	// The configuration must parse before anything is changed, so that a
	// failure afterwards is the drop-in's.
	if out, status, err := h.SSHD("-t"); err != nil {
		return false, err
	} else if status != 0 {
		return false, fmt.Errorf("sshd -t refuses the configuration before the drop-in changes it: %s", strings.TrimSpace(string(out)))
	}
	// The local accounts that can log in keep exactly the configuration
	// they have. Those that a drop-in already there treats as managed are
	// checked against what the drop-in sets instead.
	var kept, joined []string
	before := c.Logins
	if had {
		was := Excepted(old)
		for _, n := range c.Logins {
			if slices.Contains(was, n) {
				kept = append(kept, n)
			} else {
				joined = append(joined, n)
			}
		}
		before = kept
	}
	base, err := takeSnapshot(h, before, c.Addrs)
	if err != nil {
		return false, err
	}

	undo := func(cause error) error {
		var err error
		if had {
			err = h.WriteFile(Path, old, 0o644)
		} else {
			err = h.Remove(Path)
		}
		if err != nil {
			return errors.Join(cause, fmt.Errorf("and %s could not be put back: %w", Path, err))
		}
		return fmt.Errorf("%w; %s was taken back out and sshd was not reloaded", cause, Path)
	}
	if err := h.WriteFile(Path, want, 0o644); err != nil {
		return false, err
	}
	if out, status, err := h.SSHD("-t"); err != nil || status != 0 {
		return false, undo(errors.Join(err, fmt.Errorf("sshd -t refuses the configuration with the drop-in: %s", strings.TrimSpace(string(out)))))
	}
	if err := checkManaged(h, c); err != nil {
		return false, undo(err)
	}
	after, err := takeSnapshot(h, before, c.Addrs)
	if err != nil {
		return false, undo(err)
	}
	for k, cfg := range base {
		for key, value := range cfg {
			if after[k][key] != value {
				return false, undo(fmt.Errorf("the drop-in changes sshd's %s for the local account %s from %s, from %q to %q", key, k[0], k[1], value, after[k][key]))
			}
		}
	}
	for _, n := range joined {
		for _, a := range c.Addrs {
			cfg, err := effective(h, n, a)
			if err != nil {
				return false, undo(err)
			}
			if cfg["authorizedkeyscommand"] == KeyLookup+" %u %U" {
				return false, undo(fmt.Errorf("the local account %s is still treated as managed", n))
			}
		}
	}
	if err := h.ReloadSSH(); err != nil {
		return true, fmt.Errorf("reload sshd: %w", err)
	}
	return true, nil
}

// ClientAddr returns the address of the person enrolling, from SSH_CLIENT,
// when they came in over SSH.
func ClientAddr(sshClient string) (string, bool) {
	field, _, _ := strings.Cut(sshClient, " ")
	a, err := netip.ParseAddr(field)
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}

// NoLogin lists the shells of accounts that cannot log in.
var NoLogin = []string{"", "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"}

// LocalAccounts returns the accounts of the host's own files, in their
// order, and those of them that can log in. root is always among the
// second. C3, condition 7: "The exceptions are the accounts in the host's
// local files".
func LocalAccounts(h system.System) (local, logins []string, err error) {
	lines, err := h.Getent("passwd", "files")
	if err != nil {
		return nil, nil, err
	}
	for _, line := range lines {
		fields := strings.Split(line, ":")
		if len(fields) != 7 || fields[0] == "" {
			continue
		}
		if !slices.Contains(local, fields[0]) {
			local = append(local, fields[0])
		}
		if (fields[0] == "root" || !slices.Contains(NoLogin, fields[6])) && !slices.Contains(logins, fields[0]) {
			logins = append(logins, fields[0])
		}
	}
	if !slices.Contains(local, "root") {
		return nil, nil, errors.New("the host's files have no root account")
	}
	return local, logins, nil
}
