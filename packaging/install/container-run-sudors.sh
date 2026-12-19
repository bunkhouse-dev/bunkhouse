#!/bin/bash
# Runs inside the container of container-test-sudors.sh, as root, on a host
# whose command sudo is sudo-rs: installs Bunkhouse, enrolls the host as
# inf-2 on the protected tag inference, and checks that enrollment switched
# the command sudo to classic sudo, that a ticket's sudo rule works, that
# unenrolling puts sudo back as it was, and that the local admin lou can use
# sudo throughout. The first round starts without classic sudo, which
# enrollment installs and unenrollment removes; the second with it
# installed, which stays.
set -eu
here=$(dirname "$0")
. "$here/container-lib.sh"

. /etc/os-release
echo "== $PRETTY_NAME, sudo-rs as the command sudo"
install_bunkhouse

e2e=/src/dist/install/e2e.test
dropin=/etc/sudoers.d/bunkhouse-sarah-admin
useradd -m -s /bin/bash lou
echo 'lou ALL=(ALL:ALL) NOPASSWD: ALL' >/etc/sudoers.d/lou
chmod 0440 /etc/sudoers.d/lou

# sudo_is WHAT: the command sudo is sudo-rs or classic sudo.
sudo_is() {
	case $1:$(sudo -V | head -1) in
	sudo-rs:"sudo-rs "*) return 0 ;; classic:"Sudo version "*) return 0 ;;
	esac
	sudo -V | head -1
	return 1
}
lou_sudo() { test "$(runuser -u lou -- sudo -n id -u)" = 0; }
alternatives() { update-alternatives --query sudo | sed -n 's/^\(Status\|Value\): //p' | tr '\n' ' '; }
# package: dpkg's status of the package sudo in short; "" for one dpkg
# holds nothing of, which it may also show as un (unknown) or pn (purged).
package() {
	local st
	st=$(dpkg-query --show --showformat='${db:Status-Abbrev}' sudo 2>/dev/null | tr -d ' ' || true)
	case $st in un | pn) st= ;; esac
	echo "$st"
}

# round N: enrolls, checks sudo under a ticket, and unenrolls.
round() {
	local n=$1 P=/srv/round-$1
	local before
	before=$(alternatives)
	check "$n: before: the command sudo is sudo-rs ($before)" sudo_is sudo-rs
	check "$n: before: lou runs sudo -n id -u" lou_sudo

	mkdir -p $P
	export E2E_DIR=$P
	$e2e -test.run 'TestBundles/first' >/dev/null
	local anchor
	anchor=$(cat $P/anchor)
	set +e
	bunkhoused enroll -anchor "$anchor" -bundle $P/bundle.json -name inf-2 -tags tag:inference -kind protected -wait 0 >/root/s-enroll$n.out 2>&1
	local code=$?
	set -e
	if [ $code = 3 ]; then pass "$n: enroll waits for an admin (status 3)"; else bad "$n: enroll exited with $code"; fi
	grep -i 'sudo' /root/s-enroll$n.out | sed 's/^/       /'
	check "$n: the command sudo is classic sudo" sudo_is classic
	check "$n: update-alternatives: manual, /usr/bin/sudo.ws" test "$(alternatives)" = "manual /usr/bin/sudo.ws "
	check "$n: lou runs sudo -n id -u under classic sudo" lou_sudo

	E2E_HOST_KEY=$(entry_field host_key /root/s-enroll$n.out)
	E2E_AGE_RECIPIENT=$(entry_field age_recipient /root/s-enroll$n.out)
	rm -f /root/s-sarah$n /root/s-admin$n
	ssh-keygen -q -t ed25519 -N '' -C sarah -f /root/s-sarah$n
	ssh-keygen -q -t ed25519 -N '' -C sarah-admin -f /root/s-admin$n
	E2E_SARAH_KEY=$(cat /root/s-sarah$n.pub)
	E2E_SARAH_ADMIN_KEY=$(cat /root/s-admin$n.pub)
	export E2E_HOST_KEY E2E_AGE_RECIPIENT E2E_SARAH_KEY E2E_SARAH_ADMIN_KEY
	$e2e -test.run 'TestBundles/protected' >/dev/null
	set +e
	bunkhoused enroll -anchor "$anchor" -bundle $P/bundle.json -name inf-2 -tags tag:inference -kind protected -wait 2m -retry 2s >/root/s-enroll$n-b.out 2>&1
	code=$?
	set -e
	if [ $code = 0 ]; then pass "$n: enroll serves the listing (status 0)"; else bad "$n: enroll exited with $code"; cat /root/s-enroll$n-b.out; fi
	E2E_SERIAL=9 E2E_TICKET_SECONDS=600 $e2e -test.run 'TestBundles/ticket' >/dev/null
	check "$n: bunkhoused tick takes the bundle with the ticket" bunkhoused tick
	check "$n: the agent wrote sarah-admin's rule" test -f $dropin
	check "$n: sarah-admin runs sudo -n id -u with the agent's rule" test "$(runuser -u sarah-admin -- sudo -n id -u)" = 0
	check "$n: lou runs sudo -n id -u beside it" lou_sudo
	check "$n: classic visudo -c passes" visudo -c

	check "$n: unenroll exits 0" sh -c "bunkhoused unenroll >/root/s-unenroll$n.out 2>&1"
	grep -i 'sudo' /root/s-unenroll$n.out | sed 's/^/       /'
	check "$n: the agent's rule is gone" test ! -e $dropin
	check "$n: the command sudo is sudo-rs again" sudo_is sudo-rs
	check "$n: update-alternatives is as it was ($before)" test "$(alternatives)" = "$before"
	check "$n: lou runs sudo -n id -u after unenrolling" lou_sudo
	check "$n: no record of the switch" test ! -e /etc/bunkhouse/classic-sudo.json
	rm -rf /var/lib/bunkhouse/admin-homes
}

check "1: classic sudo is not installed ($(package))" test -z "$(package)"
round 1
check "1: the package sudo, which enrollment installed, is gone ($(package))" test -z "$(package)"

DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends sudo >/dev/null 2>&1
check "2: classic sudo is installed beside sudo-rs" test "$(package)" = ii
round 2
check "2: the package sudo, installed before, stays" test "$(package)" = ii

summary
