package apply_test

import (
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/system/fakesystem"
)

// The sudoers of the RHEL family, as sudo 1.9 ships it there: the admin
// group is wheel, and the drop-in directory is read through #includedir
// on RHEL 9 and @includedir on RHEL 10, as on Debian.
const rhelSudoers = `## Sudoers allows particular users to run various commands as
## the root user, without needing the root password.
Defaults   !visiblepw
Defaults    always_set_home
Defaults    match_group_by_gid
Defaults    always_query_group_plugin
Defaults    env_reset
Defaults    env_keep =  "COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS"
Defaults    secure_path = /sbin:/bin:/usr/sbin:/usr/bin
root	ALL=(ALL) 	ALL
## Allows people in group wheel to run all commands
%wheel	ALL=(ALL)	ALL
## Same thing without a password
# %wheel	ALL=(ALL)	NOPASSWD: ALL
## Read drop-in files from /etc/sudoers.d (the # here does not mean a comment)
`

func TestSudoersGroupsRHEL(t *testing.T) {
	for _, include := range []string{"#includedir /etc/sudoers.d", "@includedir /etc/sudoers.d"} {
		f := fakesystem.New()
		f.Files["/etc/sudoers"] = []byte(rhelSudoers + include + "\n")
		// cloud-init's rule for the image's default account.
		f.Files["/etc/sudoers.d/90-cloud-init-users"] = []byte("# Created by cloud-init v. 24.4\n\n# User rules for rocky\nrocky ALL=(ALL) NOPASSWD:ALL\n")
		f.Files["/etc/sudoers.d/ops"] = []byte("%ops ALL=(ALL) /usr/bin/systemctl\n")
		groups, unknown := apply.SudoersGroups(f)
		if !slices.Equal(groups, []string{"ops", "wheel"}) || unknown {
			t.Errorf("%s: %q %v", include, groups, unknown)
		}
	}

	// authselect's sssd profile with with-sudo takes sudo rules from sssd
	// too, which the host cannot see: no local group passes.
	f := fakesystem.New()
	f.Files["/etc/sudoers"] = []byte(rhelSudoers + "#includedir /etc/sudoers.d\n")
	f.Files["/etc/nsswitch.conf"] = []byte("passwd:     files bunkhouse sss systemd\ngroup:      files bunkhouse sss systemd\nsudoers:    files sss\n")
	if _, unknown := apply.SudoersGroups(f); !unknown {
		t.Error("sudoers from sss is known")
	}
}
