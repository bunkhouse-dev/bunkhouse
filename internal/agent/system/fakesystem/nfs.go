package fakesystem

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/system"
)

// nfs is what system.NFS reads and changes.
type nfs struct {
	// RHEL makes NFSPackages answer as on the RHEL family.
	RHEL bool

	// Firewall is firewalld, or nil when it does not run.
	Firewall *Firewall

	// SEBools holds the SELinux booleans, or nil on a host without
	// SELinux.
	SEBools map[string]bool

	// Unreachable holds the servers that Reachable cannot reach, Dialed
	// those it was asked about, in order, and NFSAt the paths where an
	// NFS file system is mounted.
	Unreachable map[string]bool
	Dialed      []string
	NFSAt       map[string]bool

	// TailnetIs and TailnetErr are what Tailnet answers, and Resolvable
	// the names that Resolves finds.
	TailnetIs  system.Tailnet
	TailnetErr error
	Resolvable map[string]bool

	// Writable holds the directories that others than root may write in,
	// for RootOnlyDir; ContainerDirs the directories MakeContainerDir
	// made, by account, with their owner.
	Writable      map[string]bool
	ContainerDirs map[string]uint32
}

// Firewall is firewalld's configuration: the services open in each zone,
// permanent and at run time.
type Firewall struct {
	DefaultZone        string
	Permanent, Runtime map[string][]string
}

var _ system.NFS = (*Fake)(nil)

// NFSPackages answers as Debian does, or as the RHEL family does with RHEL.
func (f *Fake) NFSPackages() (string, string) {
	if f.RHEL {
		return "nfs-utils", "nfs-utils"
	}
	return "nfs-kernel-server", "nfs-common"
}

// PackageInstalled answers from Packages.
func (f *Fake) PackageInstalled(name string) (bool, error) { return f.Packages[name] == "ii", nil }

// InstallNow installs a package of Installable, recorded as "install
// <name>".
func (f *Fake) InstallNow(name string) ([]byte, error) {
	install, ok := f.Installable[name]
	if !ok {
		return []byte("E: Unable to locate package " + name + "\n"), fmt.Errorf("fakesystem: installing %s exited with status 100", name)
	}
	return nil, f.change("install "+name, func() {
		if f.Packages == nil {
			f.Packages = map[string]string{}
		}
		f.Packages[name] = "ii"
		install(f)
	})
}

// WriteSystemFile writes a file of system.NFSDirs, recorded as "write
// <path>".
func (f *Fake) WriteSystemFile(p string, content []byte) error {
	if !slices.Contains(system.NFSDirs, path.Dir(p)) {
		return fmt.Errorf("fakesystem: not a file the agent writes for NFS: %q", p)
	}
	return f.change("write "+p, func() { f.Files[p] = slices.Clone(content) })
}

// RemoveSystemFile removes a file of system.NFSDirs, recorded as "unwrite
// <path>" when it was there.
func (f *Fake) RemoveSystemFile(p string) error {
	if !slices.Contains(system.NFSDirs, path.Dir(p)) {
		return fmt.Errorf("fakesystem: not a file the agent writes for NFS: %q", p)
	}
	if _, ok := f.Files[p]; !ok {
		return nil
	}
	return f.change("unwrite "+p, func() { delete(f.Files, p) })
}

// ExportFS records "exportfs".
func (f *Fake) ExportFS() error { return f.change("exportfs", func() {}) }

// NFSConf reads /etc/nfs.conf and then the files of /etc/nfs.conf.d in
// order, as nfs-utils does: the last value wins.
func (f *Fake) NFSConf(section, key string) (string, bool, error) {
	files := []string{"/etc/nfs.conf"}
	var dropIns []string
	for p := range f.Files {
		if path.Dir(p) == "/etc/nfs.conf.d" && strings.HasSuffix(p, ".conf") {
			dropIns = append(dropIns, p)
		}
	}
	sort.Strings(dropIns)
	value, set := "", false
	for _, p := range append(files, dropIns...) {
		in := ""
		for line := range strings.SplitSeq(string(f.Files[p]), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				in = strings.Trim(line, "[]")
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if ok && in == section && strings.TrimSpace(k) == key {
				value, set = strings.TrimSpace(v), true
			}
		}
	}
	return value, set, nil
}

// Firewalld answers the calls the agent makes of firewall-cmd from
// Firewall, and records each change as "firewall-cmd <args>".
func (f *Fake) Firewalld(args ...string) ([]byte, int, error) {
	if f.Firewall == nil {
		return nil, system.FirewalldNotRunning, nil
	}
	fw := f.Firewall
	permanent := slices.Contains(args, "--permanent")
	zone, service, verb := fw.DefaultZone, "", ""
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--zone="):
			zone = strings.TrimPrefix(a, "--zone=")
		case a == "--state", a == "--get-default-zone":
			verb = a
		default:
			for _, v := range []string{"--query-service=", "--add-service=", "--remove-service="} {
				if s, ok := strings.CutPrefix(a, v); ok {
					verb, service = v, s
				}
			}
		}
	}
	set := fw.Runtime
	if permanent {
		set = fw.Permanent
	}
	switch verb {
	case "--state":
		return []byte("running\n"), 0, nil
	case "--get-default-zone":
		return []byte(fw.DefaultZone + "\n"), 0, nil
	case "--query-service=":
		if slices.Contains(set[zone], service) {
			return []byte("yes\n"), 0, nil
		}
		return []byte("no\n"), 1, nil
	case "--add-service=", "--remove-service=":
		err := f.change("firewall-cmd "+strings.Join(args, " "), func() {
			set[zone] = slices.DeleteFunc(set[zone], func(s string) bool { return s == service })
			if verb == "--add-service=" {
				set[zone] = append(set[zone], service)
			}
		})
		return []byte("success\n"), 0, err
	}
	return nil, 2, fmt.Errorf("fakesystem: firewall-cmd %s", strings.Join(args, " "))
}

// MountPointFree answers from Mounts and Files: a path with files below it
// is not empty, and a path that is a file is no directory.
func (f *Fake) MountPointFree(p string) (bool, string, error) {
	switch {
	case f.Mounts[p]:
		return false, "something else is mounted there", nil
	case f.Files[p] != nil:
		return false, "it is not a directory", nil
	}
	for q := range f.Files {
		if strings.HasPrefix(q, p+"/") {
			return false, "the directory is not empty, and a mount would hide what is in it", nil
		}
	}
	return true, "", nil
}

// IsDir answers from Dirs, Folders and the files below path.
func (f *Fake) IsDir(p string) (bool, error) {
	if _, ok := f.Dirs[p]; ok {
		return true, nil
	}
	if _, ok := f.Folders[p]; ok {
		return true, nil
	}
	for q := range f.Files {
		if strings.HasPrefix(q, p+"/") {
			return true, nil
		}
	}
	return false, nil
}

// SEBool answers from SEBools.
func (f *Fake) SEBool(name string) (bool, bool, error) {
	if f.SEBools == nil {
		return false, false, nil
	}
	on, ok := f.SEBools[name]
	return on, ok, nil
}

// NFSMounted answers from NFSAt.
func (f *Fake) NFSMounted(p string) (bool, error) { return f.NFSAt[p], nil }

// Reachable answers from Unreachable.
func (f *Fake) Reachable(server string, _ time.Duration) error {
	f.Dialed = append(f.Dialed, server)
	if f.Unreachable[server] {
		return fmt.Errorf("%s port 2049: connection timed out", server)
	}
	return nil
}

// Tailnet answers with TailnetIs and TailnetErr.
func (f *Fake) Tailnet() (system.Tailnet, error) { return f.TailnetIs, f.TailnetErr }

// Resolves answers from Resolvable.
func (f *Fake) Resolves(name string) bool { return f.Resolvable[name] }

// SetSEBool sets the boolean in SEBools, as an op.
func (f *Fake) SetSEBool(name string, on bool) error {
	return f.change(fmt.Sprintf("setsebool -P %s %v", name, on), func() { f.SEBools[name] = on })
}

// RootOnlyDir answers from Dirs and Writable.
func (f *Fake) RootOnlyDir(p string) (bool, error) {
	if _, ok := f.Dirs[p]; !ok {
		return false, fmt.Errorf("fakesystem: no directory %s", p)
	}
	return !f.Writable[p], nil
}

// MakeContainerDir records the directory, as an op when it is new or its
// owner changes.
func (f *Fake) MakeContainerDir(name string, uid, gid uint32) error {
	if had, ok := f.ContainerDirs[name]; ok && had == uid {
		return nil
	}
	return f.change("containers "+name, func() {
		if f.ContainerDirs == nil {
			f.ContainerDirs = map[string]uint32{}
		}
		f.ContainerDirs[name] = uid
	})
}
