package osrelease_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/osrelease"
)

// The lines that matter of each system's /etc/os-release, as the system
// ships them.
var releases = []struct {
	name, content string
	want          osrelease.Family
	refusal       string
}{
	{"Debian 12", `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
VERSION_ID="12"
ID=debian`, osrelease.Debian, ""},
	{"Debian 13", `PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
VERSION_ID="13"
ID=debian`, osrelease.Debian, ""},
	{"Ubuntu 24.04", `PRETTY_NAME="Ubuntu 24.04.3 LTS"
VERSION_ID="24.04"
ID=ubuntu
ID_LIKE=debian`, osrelease.Debian, ""},
	{"Ubuntu 26.04", `PRETTY_NAME="Ubuntu 26.04 LTS"
VERSION_ID="26.04"
ID=ubuntu
ID_LIKE=debian`, osrelease.Debian, ""},
	{"RHEL 9", `NAME="Red Hat Enterprise Linux"
VERSION_ID="9.6"
ID="rhel"
ID_LIKE="fedora"
PRETTY_NAME="Red Hat Enterprise Linux 9.6 (Plow)"`, osrelease.RHEL, ""},
	{"RHEL 10", `ID="rhel"
ID_LIKE="centos fedora"
VERSION_ID="10.0"
PRETTY_NAME="Red Hat Enterprise Linux 10.0 (Coughlan)"`, osrelease.RHEL, ""},
	{"Rocky 9", `NAME="Rocky Linux"
VERSION="9.9 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.9"
PRETTY_NAME="Rocky Linux 9.9 (Blue Onyx)"`, osrelease.RHEL, ""},
	{"Rocky 10", `ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="10.3"
PRETTY_NAME="Rocky Linux 10.3 (Red Quartz)"`, osrelease.RHEL, ""},
	{"Alma 9", `NAME="AlmaLinux"
ID="almalinux"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.9"
PRETTY_NAME="AlmaLinux 9.9 (Teal Serval)"`, osrelease.RHEL, ""},
	{"Amazon Linux 2023", `NAME="Amazon Linux"
VERSION="2023"
ID="amzn"
ID_LIKE="fedora"
VERSION_ID="2023"
PRETTY_NAME="Amazon Linux 2023.9.20251208"`, osrelease.RHEL, ""},
	{"Rocky 8", `ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="8.10"
PRETTY_NAME="Rocky Linux 8.10 (Green Obsidian)"`, "", "Rocky Linux 8.10 (Green Obsidian), and Bunkhouse supports the RHEL family from version 9"},
	{"RHEL 8", `ID="rhel"
ID_LIKE="fedora"
VERSION_ID="8.10"
PRETTY_NAME="Red Hat Enterprise Linux 8.10 (Ootpa)"`, "", "version 8's OpenSSH and systemd are too old"},
	{"Amazon Linux 2", `NAME="Amazon Linux"
ID="amzn"
ID_LIKE="centos rhel fedora"
VERSION_ID="2"
PRETTY_NAME="Amazon Linux 2"`, "", "of Amazon Linux Bunkhouse supports Amazon Linux 2023"},
	{"Fedora 43", `ID=fedora
VERSION_ID=43
PRETTY_NAME="Fedora Linux 43 (Server Edition)"`, "", "supports the RHEL family from version 9"},
	{"openSUSE", `ID="opensuse-leap"
ID_LIKE="suse opensuse"
VERSION_ID="15.6"
PRETTY_NAME="openSUSE Leap 15.6"`, "", "openSUSE Leap 15.6, and Bunkhouse supports Debian, Ubuntu, and the RHEL family"},
	{"nothing", ``, "", "a system that does not say which it is"},
}

func TestFamily(t *testing.T) {
	for _, r := range releases {
		got, err := osrelease.Detect([]byte(r.content + "\n"))
		if r.refusal == "" {
			if err != nil || got != r.want {
				t.Errorf("%s: got %q, %v; want %q", r.name, got, err, r.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), r.refusal) {
			t.Errorf("%s: got %q, %v; want a refusal saying %q", r.name, got, err, r.refusal)
		}
	}
}

func TestParse(t *testing.T) {
	r := osrelease.Parse([]byte("# a comment\nID='rocky'\n  ID_LIKE=\"RHEL centos\"\nVERSION_ID=9.9\nnot a line\n"))
	if r.ID != "rocky" || strings.Join(r.IDLike, ",") != "rhel,centos" || r.VersionID != "9.9" {
		t.Errorf("got %+v", r)
	}
}
