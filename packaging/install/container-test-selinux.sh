#!/bin/sh
# Installs the .rpm in throwaway rootless containers of the RHEL family
# that hold the targeted SELinux policy, and checks the package's policy
# module in that policy: that %post loads it, that it labels what C3-notes
# ("SELinux") says, that its rules grant reading and nothing else, and that
# removing the package takes it out. The containers run without SELinux
# enforcing, so this checks the policy, not what the kernel allows; that
# needs a machine running enforcing (C3-notes says how it was checked).
#
#   packaging/install/container-test-selinux.sh DIR [IMAGE ...]
#
# DIR holds bunkhouse-x86_64.rpm, as release.sh build makes it.
set -eu
dir=$(cd "${1:?usage: container-test-selinux.sh DIR [IMAGE ...]}" && pwd)
shift
images=${*:-docker.io/rockylinux/rockylinux:9 docker.io/rockylinux/rockylinux:10 quay.io/almalinuxorg/almalinux:9 docker.io/library/amazonlinux:2023}
status=0
for image in $images; do
	echo "== $image"
	nice -n 10 podman run --rm --cpus=4 -v "$dir:/rpms:ro" "$image" sh -c '
	set -eu
	fail() { echo "FAILED: $*"; exit 1; }
	dnf install -y -q selinux-policy-targeted policycoreutils setools-console >/dev/null 2>&1 ||
		fail "the policy and its tools did not install"
	dnf install -y -q /rpms/bunkhouse-x86_64.rpm >/tmp/install.out 2>&1 ||
		{ cat /tmp/install.out; fail "the package did not install"; }
	semodule -l | grep -qx bunkhouse || fail "%post loaded no module"
	semodule --list-modules=full | grep -q "^200 bunkhouse " || fail "the module is not at priority 200"
	pol=$(ls /etc/selinux/targeted/policy/policy.* | sort -V | tail -1)

	# What it labels.
	label() {
		got=$(matchpathcon -n "$1" 2>/dev/null | cut -d: -f3)
		[ "$got" = "$2" ] || fail "$1 is labelled $got, want $2"
	}
	label /var/lib/bunkhouse/nss bunkhouse_table_t
	label /var/lib/bunkhouse/nss/table bunkhouse_table_t
	label /var/lib/bunkhouse/keys bunkhouse_keys_t
	label /var/lib/bunkhouse/keys/sarah bunkhouse_keys_t
	label /var/lib/bunkhouse/admin-homes/ana-admin user_home_dir_t
	label /var/lib/bunkhouse/admin-homes/.bunkhouse-new-ana-admin user_home_dir_t
	label /var/lib/bunkhouse/admin-homes/ana-admin/.bashrc user_home_t
	label /home/.bunkhouse-new-sarah user_home_dir_t
	label /home/sarah/.bashrc user_home_t
	label /var/lib/bunkhouse/agent var_lib_t
	label /var/lib/bunkhouse/dotfiles var_lib_t
	label /usr/libexec/bunkhouse/authorized-keys bin_t
	label /usr/lib64/libnss_bunkhouse.so.2 lib_t

	# What it allows. files_type puts both types in the attributes of all
	# file types, as the file types of every package are, so the domains
	# that manage all files (rpm, restorecon, unconfined ones) keep doing
	# so. The rules that name the types themselves are those of the module:
	# reading, never writing. semodule drops one that another rule already
	# covers, so they must be some of these four.
	own=$(sesearch -A -t bunkhouse_table_t -dt "$pol"; sesearch -A -t bunkhouse_keys_t -dt "$pol")
	echo "$own" | grep -v "^$" | grep -v ":filesystem associate;" | sed "s/ *$//" | while read -r rule; do
		case $rule in
		"allow nsswitch_domain bunkhouse_table_t:dir { getattr open search };" | \
			"allow nsswitch_domain bunkhouse_table_t:file { getattr ioctl lock map open read };" | \
			"allow sshd_t bunkhouse_keys_t:dir { getattr open search };" | \
			"allow sshd_t bunkhouse_keys_t:file { getattr ioctl lock open read };") ;;
		*) fail "a rule of the module that C3-notes does not explain: $rule" ;;
		esac
	done
	may() { sesearch -A -s "$1" -t "$2" -c "$3" -p "$4" "$pol" | grep -q .; }
	for d in sshd_t systemd_logind_t crond_t local_login_t; do
		may $d var_lib_t dir search || fail "$d may not search /var/lib"
		may $d bunkhouse_table_t dir search || fail "$d may not search the table directory"
		for p in open read getattr map; do
			may $d bunkhouse_table_t file $p || fail "$d may not $p the table"
		done
	done
	for p in open read getattr; do
		may sshd_t bunkhouse_keys_t file $p || fail "sshd_t may not $p the keys"
	done
	may sshd_t bunkhouse_keys_t dir search || fail "sshd_t may not search the keys directory"
	# crond_t is not among them: the targeted policy makes it one of the
	# domains that may change every file (files_unconfined_type).
	for d in sshd_t local_login_t systemd_logind_t; do
		for p in write append create unlink rename setattr; do
			may $d bunkhouse_table_t file $p && fail "$d may $p the table"
			may $d bunkhouse_keys_t file $p && fail "$d may $p the keys"
		done
	done
	may local_login_t bunkhouse_keys_t file read && fail "local_login_t may read the keys"
	may systemd_logind_t bunkhouse_keys_t file read && fail "systemd_logind_t may read the keys"
	:

	dnf remove -y -q bunkhouse >/dev/null 2>&1 || fail "the package did not remove"
	semodule -l | grep -qx bunkhouse && fail "the module is still loaded after removing the package"
	echo "ok: $(rpm -q selinux-policy-targeted): loaded at priority 200, labels and rules as C3-notes says, removed with the package"
	' || status=1
done
exit $status
