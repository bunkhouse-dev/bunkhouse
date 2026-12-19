// Package osrelease tells which system a machine runs, from its
// /etc/os-release, and whether Bunkhouse supports it: Debian and Ubuntu, and
// the RHEL family from version 9 (RHEL, Rocky, Alma and others like them, and
// Amazon Linux 2023).
package osrelease

import (
	"fmt"
	"slices"
	"strings"
)

// Path is where a machine describes its system.
const Path = "/etc/os-release"

// Family is a kind of system that Bunkhouse supports. Every machine of a
// family installs, enrolls and runs the same way.
type Family string

// The families.
const (
	// Debian: Debian and Ubuntu, and systems like them. dpkg and apt,
	// pam-auth-update, the multiarch library directories.
	Debian Family = "debian"

	// RHEL: RHEL, Rocky and Alma 9 and 10, systems like them, and Amazon
	// Linux 2023. rpm and dnf, authselect, /usr/lib64, SELinux.
	RHEL Family = "rhel"
)

// Release is what /etc/os-release says.
type Release struct {
	ID        string
	IDLike    []string
	VersionID string
	Pretty    string
}

// Parse reads the content of /etc/os-release: KEY=value lines, the value
// quoted or not. Lines it does not need are left out.
func Parse(content []byte) Release {
	var r Release
	for line := range strings.SplitSeq(string(content), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"'`)
		switch key {
		case "ID":
			r.ID = strings.ToLower(value)
		case "ID_LIKE":
			r.IDLike = strings.Fields(strings.ToLower(value))
		case "VERSION_ID":
			r.VersionID = value
		case "PRETTY_NAME":
			r.Pretty = value
		}
	}
	return r
}

// Supported names the systems a machine may run, for a refusal.
const Supported = "Debian, Ubuntu, and the RHEL family from version 9 (RHEL, Rocky, Alma and Amazon Linux 2023)"

// is reports whether the system is id or is like it.
func (r Release) is(ids ...string) bool {
	for _, id := range ids {
		if r.ID == id || slices.Contains(r.IDLike, id) {
			return true
		}
	}
	return false
}

// name is how a refusal names the system.
func (r Release) name() string {
	if r.Pretty != "" {
		return r.Pretty
	}
	if r.ID == "" {
		return "a system that does not say which it is"
	}
	return strings.TrimSpace(r.ID + " " + r.VersionID)
}

// Family returns the release's family, or says why Bunkhouse does not
// support it. The RHEL family is supported from version 9: version 8 has
// an OpenSSH and a systemd older than the ones Bunkhouse relies on. Amazon
// Linux is supported as Amazon Linux 2023, not 2.
func (r Release) Family() (Family, error) {
	major, _, _ := strings.Cut(r.VersionID, ".")
	switch {
	case r.is("debian", "ubuntu"):
		return Debian, nil
	case r.ID == "amzn":
		if major != "2023" {
			return "", fmt.Errorf("this machine runs %s, and of Amazon Linux Bunkhouse supports Amazon Linux 2023", r.name())
		}
		return RHEL, nil
	case r.is("rhel", "centos", "fedora"):
		if major != "9" && major != "10" {
			return "", fmt.Errorf("this machine runs %s, and Bunkhouse supports the RHEL family from version 9: version 8's OpenSSH and systemd are too old", r.name())
		}
		return RHEL, nil
	}
	return "", fmt.Errorf("this machine runs %s, and Bunkhouse supports %s", r.name(), Supported)
}

// Detect is Parse and Family together.
func Detect(content []byte) (Family, error) {
	return Parse(content).Family()
}
