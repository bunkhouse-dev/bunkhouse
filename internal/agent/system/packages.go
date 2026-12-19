package system

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"bunkhouse.io/internal/osrelease"
)

// packageManager is a family's package tools, behind Setup's PackageState,
// InstallPackage and RemovePackage: dpkg and apt-get on Debian and Ubuntu,
// rpm and dnf on the RHEL family. Names are checked before they reach it.
type packageManager interface {
	// state is the package's status in dpkg's short form: "ii", "rc",
	// or "" for a package not known.
	state(name string) (string, error)

	// install installs it from the host's package sources, without the
	// packages it only recommends and removing none, and returns what the
	// installer printed.
	install(name string) ([]byte, error)

	// remove removes it, and with purge its configuration files too. It
	// fails when another installed package needs it.
	remove(name string, purge bool) error
}

// Family reads the host's family of systems from its /etc/os-release. A
// host whose file is missing, or names a system Bunkhouse does not
// support, is taken for Debian, as hosts were before there was a second
// family: enrollment has refused such a host before anything asks.
func (h Host) Family() osrelease.Family {
	p, err := h.path(osrelease.Path)
	if err != nil {
		return osrelease.Debian
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return osrelease.Debian
	}
	if f, err := osrelease.Detect(b); err == nil {
		return f
	}
	return osrelease.Debian
}

// packages returns the host's package manager.
func (h Host) packages() packageManager {
	install := h.Run
	if h.Install != nil {
		install = h.Install
	}
	if h.Family() == osrelease.RHEL {
		return rpmPackages{run: h.Run, installer: install}
	}
	return dpkgPackages{run: h.Run, installer: install}
}

// dpkgPackages is dpkg and apt-get.
type dpkgPackages struct{ run, installer Runner }

// state runs dpkg-query. Its status 1 is a package it does not know.
func (d dpkgPackages) state(name string) (string, error) {
	out, status, err := d.run("dpkg-query", "--show", "--showformat=${db:Status-Abbrev}", name)
	switch {
	case err != nil:
		return "", err
	case status == 1:
		return "", nil
	case status != 0:
		return "", fmt.Errorf("system: dpkg-query --show %s exited with status %d: %s", name, status, lastLine(out))
	}
	return strings.TrimSpace(string(out)), nil
}

// install runs apt-get install with no questions asked, through sh so that
// what apt-get says on its standard error is returned too. --no-remove
// makes it stop rather than remove a package.
func (d dpkgPackages) install(name string) ([]byte, error) {
	out, status, err := d.installer("sh", "-c", `exec env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends --no-remove "$0" 2>&1`, name)
	if err != nil {
		return nil, err
	}
	if status != 0 {
		return out, fmt.Errorf("system: apt-get install %s exited with status %d: %s", name, status, lastLine(out))
	}
	return out, nil
}

// remove runs dpkg --remove or --purge, which refuse to remove a package
// that another installed package depends on. SUDO_FORCE_REMOVE matters
// only to the package sudo, which otherwise refuses to go from a host
// whose root has no password; it is removed only where another sudo stays
// (package enroll).
func (d dpkgPackages) remove(name string, purge bool) error {
	verb := "--remove"
	if purge {
		verb = "--purge"
	}
	out, status, err := d.run("sh", "-c", `exec env SUDO_FORCE_REMOVE=yes dpkg "$0" "$1" 2>&1`, verb, name)
	if err != nil {
		return err
	}
	if status != 0 {
		return fmt.Errorf("system: dpkg %s %s exited with status %d: %s", verb, name, status, lastLine(out))
	}
	return nil
}

// rpmPackages is rpm and dnf.
type rpmPackages struct{ run, installer Runner }

// state runs rpm -q, whose status 1 is a package that is not installed.
// rpm keeps nothing of a removed package, so there is no "rc".
func (r rpmPackages) state(name string) (string, error) {
	_, status, err := r.run("rpm", "-q", "--quiet", name)
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return "", nil
	case err != nil:
		return "", err
	case status == 0:
		return "ii", nil
	case status == 1:
		return "", nil
	}
	return "", fmt.Errorf("system: rpm -q %s exited with status %d", name, status)
}

// install runs dnf install with no questions asked and without weak
// dependencies, through sh so that what dnf says on its standard error is
// returned too. dnf install never removes a package.
func (r rpmPackages) install(name string) ([]byte, error) {
	out, status, err := r.installer("sh", "-c", `exec dnf install -y -q --setopt=install_weak_deps=False "$0" 2>&1`, name)
	if err != nil {
		return nil, err
	}
	if status != 0 {
		return out, fmt.Errorf("system: dnf install %s exited with status %d: %s", name, status, lastLine(out))
	}
	return out, nil
}

// remove runs rpm -e, which refuses to remove a package that another
// installed package needs, and removes its configuration files with it,
// keeping any that were changed as .rpmsave: purge changes nothing.
func (r rpmPackages) remove(name string, _ bool) error {
	out, status, err := r.run("sh", "-c", `exec rpm -e "$0" 2>&1`, name)
	if err != nil {
		return err
	}
	if status != 0 {
		return fmt.Errorf("system: rpm -e %s exited with status %d: %s", name, status, lastLine(out))
	}
	return nil
}
