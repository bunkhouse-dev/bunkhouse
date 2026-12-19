package system

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/authkeys/rootfile"
)

// NFS is what the agent does to a host to export and mount NFS shares: C3,
// "NFS exports and mounts". It installs a package, writes and removes files
// in NFSDirs only, runs systemd, exportfs and firewalld, and reads what it
// needs to report a problem. Nothing else.
//
// The agent's own unit leaves most of the file system read-only to it, so
// what changes the host outside the agent's own directories runs in a
// transient systemd unit (systemd-run, outside), the way systemctl already
// starts units: package installs, exportfs, and the writes and removals in
// NFSDirs. Where systemd does not run the host, as in tests, it runs
// directly.
type NFS interface {
	// NFSPackages names the host's packages for an NFS server and an NFS
	// client: nfs-kernel-server and nfs-common on Debian and Ubuntu,
	// nfs-utils for both on the RHEL family.
	NFSPackages() (server, client string)

	// PackageInstalled reports whether the package name is installed:
	// dpkg's "ii", or rpm's answer on the RHEL family.
	PackageInstalled(name string) (bool, error)

	// InstallNow installs the package name from the host's package
	// sources, removing none, and returns what the installer printed.
	InstallNow(name string) ([]byte, error)

	// WriteSystemFile makes content the file at path, owned by root with
	// mode 0644, making its directory, mode 0755, if it is missing. path
	// is in one of NFSDirs.
	WriteSystemFile(path string, content []byte) error

	// RemoveSystemFile removes the file at path, in one of NFSDirs. A
	// file that is not there is not an error. Its directory goes too when
	// it is /etc/exports.d or /etc/nfs.conf.d, nothing is left in it, and
	// no package owns it: WriteSystemFile made it.
	RemoveSystemFile(path string) error

	// Systemctl is as Setup's: `systemctl <verb> <unit>`, its status.
	Systemctl(verb, unit string) (int, error)

	// ExportFS runs `exportfs -ra`, which makes the kernel's exports
	// what the exports files say.
	ExportFS() error

	// NFSConf returns what `nfsconf --get <section> <key>` says: the value
	// nfs-utils reads, from /etc/nfs.conf and its drop-ins. set is false
	// when it is not set.
	NFSConf(section, key string) (value string, set bool, err error)

	// Firewalld runs firewall-cmd with args. Status 252 is firewalld not
	// running; a host without firewall-cmd gives 252 too.
	Firewalld(args ...string) (out []byte, status int, err error)

	// MountPointFree reports whether nothing would be hidden by a mount at
	// path: it is missing, or an empty directory that is not a mount
	// point. why says what is there otherwise.
	MountPointFree(path string) (free bool, why string, err error)

	// IsDir reports whether path is a directory, following links.
	IsDir(path string) (bool, error)

	// SEBool reports whether the SELinux boolean name is on. known is
	// false on a host without SELinux.
	SEBool(name string) (on, known bool, err error)

	// Reachable dials TCP port 2049 of server, for at most within.
	Reachable(server string, within time.Duration) error

	// NFSMounted reports whether an NFS file system is mounted at p, a
	// path on the host. An automount that waits there is not one.
	NFSMounted(p string) (bool, error)

	// Tailnet asks tailscaled for the host's tailnet and its peers. A host
	// without Tailscale, or whose tailscaled is not running, has a Tailnet
	// that is not Running; err says why it cannot tell.
	Tailnet() (Tailnet, error)

	// Resolves reports whether name resolves to an address on the host,
	// within a few seconds.
	Resolves(name string) bool

	// SetSEBool sets the SELinux boolean name, now and across reboots.
	SetSEBool(name string, on bool) error

	// RootOnlyDir reports whether p is a directory, not a symbolic link,
	// owned by the agent's user (root) and writable by it alone.
	RootOnlyDir(p string) (bool, error)

	// MakeContainerDir makes ContainerDir/<name>, owned by uid and gid
	// with mode 0700, and ContainerDir when it is missing, owned by root
	// with mode 0755. It changes the owner and mode of one that is there.
	MakeContainerDir(name string, uid, gid uint32) error
}

// ContainerDir is accountview.ContainerDir.
const ContainerDir = accountview.ContainerDir

// NFSDirs are the directories where the agent writes NFS files.
var NFSDirs = []string{"/etc/exports.d", "/etc/nfs.conf.d", "/etc/systemd/system"}

// StagingDir is where the agent puts a file's content for a transient unit
// to install: in its own directory, root's alone.
const StagingDir = "/var/lib/bunkhouse/staging"

// nfsPath checks that p is a file directly in one of NFSDirs.
func nfsPath(p string) error {
	dir, name := path.Split(p)
	if !slices.Contains(NFSDirs, strings.TrimSuffix(dir, "/")) || name == "" || strings.HasPrefix(name, ".") || path.Clean(p) != p {
		return fmt.Errorf("system: not a file the agent writes for NFS: %q", p)
	}
	return nil
}

// OutsideDir is where the program that outside runs in a transient unit
// writes what it prints, for the agent to read back: in the agent's own
// runtime directory, root's alone.
const OutsideDir = "/run/bunkhouse/outside"

// outsideScript is what the transient unit runs: sh with the output file
// as $1 and the program and its arguments after it, which it runs with
// its standard output and standard error in that file.
const outsideScript = `out=$1; shift; exec "$@" >"$out" 2>&1`

// outside runs name with args in a transient systemd unit, outside the
// agent's sandbox, and waits for it: its output and its status are the
// program's. Without systemd it runs the program with run.
//
// systemd-run passes the unit no file descriptor of the agent's. With
// --pipe it would hand over its own standard input and output, and on the
// RHEL family the system bus resets the connection when the agent's
// service asks that ("Connection reset by peer"), so every change made
// this way failed under SELinux. Instead the unit's standard input is
// /dev/null and its standard output and error go to the journal, the
// program's own output goes to a file in OutsideDir, which the agent reads
// and removes, and --wait gives the program's exit status. What
// systemd-run says itself, when it cannot start the unit, follows the
// program's output.
func (h Host) outside(run Runner, name string, args ...string) ([]byte, int, error) {
	if !h.systemd() {
		return run(name, args...)
	}
	file, err := h.outsideFile()
	if err != nil {
		return nil, -1, err
	}
	local, err := h.path(file)
	if err != nil {
		return nil, -1, err
	}
	defer os.Remove(local)
	unit := []string{"--wait", "--collect", "--quiet", "--service-type=exec",
		"-p", "StandardInput=null", "-p", "StandardOutput=journal", "-p", "StandardError=journal",
		"--", "sh", "-c", outsideScript, "sh", file, name}
	own, status, err := run("systemd-run", append(unit, args...)...)
	if err != nil {
		return nil, -1, err
	}
	out, err := os.ReadFile(local)
	if err != nil {
		return nil, -1, err
	}
	return append(out, own...), status, nil
}

// outsideFile makes an empty file in OutsideDir, and the directories on
// the way when they are missing: /run/bunkhouse with mode 0755, as the
// secrets and the account views have it, and OutsideDir with mode 0700.
// It returns the file's path on the host.
func (h Host) outsideFile() (string, error) {
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{path.Dir(OutsideDir), runDirMode}, {OutsideDir, 0o700}} {
		p, err := h.path(d.path)
		if err != nil {
			return "", err
		}
		if err := os.Mkdir(p, d.mode); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	dir, err := h.path(OutsideDir)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "out-")
	if err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return path.Join(OutsideDir, filepath.Base(f.Name())), nil
}

// NFSPackages reads /etc/os-release.
func (h Host) NFSPackages() (string, string) {
	if h.rhelFamily() {
		return "nfs-utils", "nfs-utils"
	}
	return "nfs-kernel-server", "nfs-common"
}

// rhelFamily reports whether /etc/os-release names a system of the RHEL
// family. Package osrelease (branch rhel) says the same once it is here.
func (h Host) rhelFamily() bool {
	p, err := h.path("/etc/os-release")
	if err != nil {
		return false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || (key != "ID" && key != "ID_LIKE") {
			continue
		}
		for _, id := range strings.Fields(strings.ToLower(strings.Trim(value, `"'`))) {
			switch id {
			case "rhel", "fedora", "centos", "rocky", "almalinux", "amzn":
				return true
			}
		}
	}
	return false
}

// PackageInstalled asks rpm on the RHEL family and dpkg elsewhere.
func (h Host) PackageInstalled(name string) (bool, error) {
	if !h.rhelFamily() {
		st, err := h.PackageState(name)
		return st == "ii", err
	}
	if !packageName(name) {
		return false, fmt.Errorf("system: not a package name: %q", name)
	}
	_, status, err := h.Run("rpm", "-q", "--quiet", name)
	if err != nil {
		return false, err
	}
	return status == 0, nil
}

// InstallNow runs the family's installer outside the sandbox, with Install
// for its time limit.
func (h Host) InstallNow(name string) ([]byte, error) {
	if !packageName(name) {
		return nil, fmt.Errorf("system: not a package name: %q", name)
	}
	run := h.Run
	if h.Install != nil {
		run = h.Install
	}
	script := `exec env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends --no-remove "$0" 2>&1`
	if h.rhelFamily() {
		script = `exec dnf install -y -q --setopt=install_weak_deps=False "$0" 2>&1`
	}
	out, status, err := h.outside(run, "sh", "-c", script, name)
	if err != nil {
		return nil, err
	}
	if status != 0 {
		return out, fmt.Errorf("system: installing %s exited with status %d: %s", name, status, lastLine(out))
	}
	return out, nil
}

// WriteSystemFile stages the content in StagingDir and has install(1) put
// it in place, outside the sandbox. Without systemd it writes the file
// with rootfile.Replace.
func (h Host) WriteSystemFile(p string, content []byte) error {
	if err := nfsPath(p); err != nil {
		return err
	}
	if !h.systemd() {
		dir, err := h.path(path.Dir(p))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		return rootfile.Replace(dir, path.Base(p), content)
	}
	stage, err := h.path(StagingDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stage, "nfs-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	host := path.Join(StagingDir, filepath.Base(tmp.Name()))
	out, status, err := h.outside(h.Run, "install", "-D", "-o", "root", "-g", "root", "-m", "0644", host, p)
	if err == nil && status != 0 {
		err = fmt.Errorf("system: install %s exited with status %d: %s", p, status, lastLine(out))
	}
	return err
}

// RemoveSystemFile removes the file, outside the sandbox when systemd
// runs.
func (h Host) RemoveSystemFile(p string) error {
	if err := nfsPath(p); err != nil {
		return err
	}
	local, err := h.path(p)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(local); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if !h.systemd() {
		if err := os.Remove(local); err != nil {
			return err
		}
	} else {
		out, status, err := h.outside(h.Run, "rm", "-f", "--", p)
		if err == nil && status != 0 {
			err = fmt.Errorf("system: rm %s exited with status %d: %s", p, status, lastLine(out))
		}
		if err != nil {
			return err
		}
	}
	return h.removeNFSDir(path.Dir(p))
}

// removeNFSDir removes dir, one of NFSDirs, when it is not
// /etc/systemd/system, nothing is in it, and no package owns it: the
// agent made it with install -D for a file of its own, and a host whose
// packages do not ship it had none. When the package query cannot tell, it
// stays.
func (h Host) removeNFSDir(dir string) error {
	if dir == "/etc/systemd/system" {
		return nil
	}
	local, err := h.path(dir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(local)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if len(entries) > 0 || h.packageOwns(dir) {
		return nil
	}
	if !h.systemd() {
		return os.Remove(local)
	}
	out, status, err := h.outside(h.Run, "rmdir", "--", dir)
	if err == nil && status != 0 {
		err = fmt.Errorf("system: rmdir %s exited with status %d: %s", dir, status, lastLine(out))
	}
	return err
}

// packageOwns asks rpm on the RHEL family, and dpkg elsewhere, whether an
// installed package owns p. It says yes when it cannot tell.
func (h Host) packageOwns(p string) bool {
	name, args := "dpkg-query", []string{"-S", p}
	if h.rhelFamily() {
		name, args = "rpm", []string{"-q", "--quiet", "-f", p}
	}
	_, status, err := h.Run(name, args...)
	return err != nil || status != 1
}

// ExportFS runs exportfs outside the sandbox: it writes /var/lib/nfs and
// the kernel's export caches.
func (h Host) ExportFS() error {
	out, status, err := h.outside(h.Run, "exportfs", "-ra")
	if err == nil && status != 0 {
		err = fmt.Errorf("system: exportfs -ra exited with status %d: %s", status, lastLine(out))
	}
	return err
}

// NFSConf runs nfsconf, whose status 1 is a value that is not set.
func (h Host) NFSConf(section, key string) (string, bool, error) {
	out, status, err := h.Run("nfsconf", "--get", section, key)
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return "", false, nil
	case err != nil:
		return "", false, err
	case status == 1:
		return "", false, nil
	case status != 0:
		return "", false, fmt.Errorf("system: nfsconf --get %s %s exited with status %d: %s", section, key, status, lastLine(out))
	}
	return strings.TrimSpace(string(out)), true, nil
}

// FirewalldNotRunning is firewall-cmd's status when firewalld does not run.
const FirewalldNotRunning = 252

// Firewalld runs firewall-cmd, which asks firewalld over D-Bus.
func (h Host) Firewalld(args ...string) ([]byte, int, error) {
	out, status, err := h.Run("firewall-cmd", args...)
	if errors.Is(err, exec.ErrNotFound) {
		return nil, FirewalldNotRunning, nil
	}
	return out, status, err
}

// MountPointFree looks at path without following a link.
func (h Host) MountPointFree(p string) (bool, string, error) {
	local, err := h.path(p)
	if err != nil {
		return false, "", err
	}
	info, err := os.Lstat(local)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, "", nil
	case err != nil:
		return false, "", err
	case !info.IsDir():
		return false, "it is not a directory", nil
	}
	mounted, err := h.isMountPoint(p)
	if err != nil {
		return false, "", err
	}
	if mounted {
		return false, "something else is mounted there", nil
	}
	entries, err := os.ReadDir(local)
	if err != nil {
		return false, "", err
	}
	if len(entries) > 0 {
		return false, "the directory is not empty, and a mount would hide what is in it", nil
	}
	return true, "", nil
}

// IsDir stats path.
func (h Host) IsDir(p string) (bool, error) {
	local, err := h.path(p)
	if err != nil {
		return false, err
	}
	info, err := os.Stat(local)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil && info.IsDir(), err
}

// SEBool runs getsebool, which prints "<name> --> on".
func (h Host) SEBool(name string) (bool, bool, error) {
	out, status, err := h.Run("getsebool", name)
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return false, false, nil
	case err != nil:
		return false, false, err
	case status != 0:
		// SELinux is disabled, or the policy has no such boolean.
		return false, false, nil
	}
	return strings.HasSuffix(strings.TrimSpace(string(out)), "--> on"), true, nil
}

// SetSEBool runs setsebool -P outside the sandbox: it writes the policy
// store.
func (h Host) SetSEBool(name string, on bool) error {
	value := "off"
	if on {
		value = "on"
	}
	out, status, err := h.outside(h.Run, "setsebool", "-P", name, value)
	if err == nil && status != 0 {
		err = fmt.Errorf("system: setsebool -P %s %s exited with status %d: %s", name, value, status, lastLine(out))
	}
	return err
}

// RootOnlyDir looks at p without following a link.
func (h Host) RootOnlyDir(p string) (bool, error) {
	local, err := h.path(p)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(local)
	if err != nil {
		return false, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && st.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0o022 == 0, nil
}

// MakeContainerDir runs install -d outside the sandbox, which does not
// let the agent write in /var/lib outside its own directory.
func (h Host) MakeContainerDir(name string, uid, gid uint32) error {
	if !plainName(name) || strings.HasPrefix(name, "-") {
		return fmt.Errorf("system: not an account name: %q", name)
	}
	for _, args := range [][]string{
		{"-d", "-o", "root", "-g", "root", "-m", "0755", ContainerDir},
		{"-d", "-o", strconv.FormatUint(uint64(uid), 10), "-g", strconv.FormatUint(uint64(gid), 10), "-m", "0700", ContainerDir + "/" + name},
	} {
		out, status, err := h.outside(h.Run, "install", args...)
		if err == nil && status != 0 {
			err = fmt.Errorf("system: install %s exited with status %d: %s", strings.Join(args, " "), status, lastLine(out))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Resolves looks name up with the host's resolver.
func (h Host) Resolves(name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	return err == nil && len(addrs) > 0
}

// Reachable dials the NFS port.
func (h Host) Reachable(server string, within time.Duration) error {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(server, "2049"), within)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return fmt.Errorf("%s port 2049: %w", server, errno)
		}
		return err
	}
	return c.Close()
}
