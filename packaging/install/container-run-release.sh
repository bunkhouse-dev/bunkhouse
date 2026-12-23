#!/bin/bash
# Runs inside a throwaway container that boots systemd
# (container-test-release.sh), as root, against a release built with
# throwaway keys in /src/dist/release-test: serves it from a local
# directory, installs the command with install.sh and the package with
# install-machine.sh, checks that tampered files are refused and that
# installing changes nothing about logins, checks the apt or dnf
# repository's signature with apt or dnf itself, enrolls, upgrades, removes
# and, with dpkg, purges. On the RHEL family the package is the .rpm, and
# removing it must put authselect back as it was.
set -eu
. "$(dirname "$0")/container-lib.sh"

. /etc/os-release
echo "== $PRETTY_NAME, the release"
t=/src/dist/release-test
R=$t/out
rhel=0
case " ${ID_LIKE:-} $ID " in *" rhel "* | *" fedora "* | *" amzn "*) rhel=1 ;; esac
if [ $rhel = 1 ]; then
	case $(uname -m) in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
	pkg=bunkhouse-$(uname -m).rpm
	libdir=/usr/lib64
	session_files="/etc/pam.d/system-auth /etc/pam.d/password-auth /etc/zprofile"
	installed() { rpm -q bunkhouse; }
else
	arch=$(dpkg --print-architecture)
	pkg=bunkhouse-$arch.deb
	case $arch in amd64) libdir=/usr/lib/x86_64-linux-gnu ;; arm64) libdir=/usr/lib/aarch64-linux-gnu ;; esac
	session_files="/etc/pam.d/common-session /etc/zsh/zprofile"
	installed() { dpkg -s bunkhouse; }
fi

# flip FILE: changes one byte in the middle of FILE.
flip() {
	local size
	size=$(stat -c %s "$1")
	printf '\001' | dd of="$1" bs=1 seek=$((size / 2)) conv=notrunc status=none
}

# said LABEL PATTERN: the output of the last check or refused holds
# PATTERN.
said() {
	cp /tmp/check.out /root/said.out
	check "$1" grep -q -- "$2" /root/said.out
}

# The release, and copies of it with one file changed, served over HTTP.
www=/srv/www
mkdir -p $www
cp -r $R $www/good
cp -r $R $www/bad-tar && flip $www/bad-tar/bunkhouse-linux-$arch.tar.gz
cp -r $R $www/bad-pkg && flip $www/bad-pkg/$pkg
# Change the first character to a different one: always 0 would leave a file
# that already starts with 0 untouched, and its signature valid.
cp -r $R $www/bad-sums && sed -i '1{s/^0/1/;t;s/^./0/}' $www/bad-sums/SHA256SUMS
# GitHub's API for the release, as install.sh reads it with GITHUB_TOKEN.
api=$www/api/repos/bunkhouse-dev/bunkhouse/releases
mkdir -p $api/assets
i=0
{
	printf '{"tag_name": "v1.0.0", "assets": ['
	for f in SHA256SUMS SHA256SUMS.sig bunkhouse-linux-$arch.tar.gz; do
		i=$((i + 1))
		cp $R/$f $api/assets/$i
		[ $i = 1 ] || printf ', '
		printf '{"url": "http://127.0.0.1:8000/api/repos/bunkhouse-dev/bunkhouse/releases/assets/%s", "id": %s, "name": "%s", "uploader": {"login": "x", "url": "http://127.0.0.1:8000/users/x"}}' $i $i $f
	done
	printf ']}\n'
} >$api/latest
python3 -m http.server --bind 127.0.0.1 --directory $www 8000 >/dev/null 2>&1 &
for _ in $(seq 1 50); do curl -fs http://127.0.0.1:8000/good/SHA256SUMS >/dev/null && break; sleep 0.2; done
url=http://127.0.0.1:8000

# The command, for a person, without root.
useradd -m -s /bin/bash laptop
as_laptop() { runuser -u laptop -- env HOME=/home/laptop PATH=/usr/bin:/bin "$@"; }
check "install.sh installs the command in ~/.local/bin" as_laptop BUNKHOUSE_RELEASE_URL=$url/good sh $R/install.sh
said "  and says how to put it on the PATH" "is not on your PATH"
check "  the release's" sh -c 'runuser -u laptop -- /home/laptop/.local/bin/bunkhouse --version | grep -qx "bunkhouse 1.0.0"'
refused "install.sh refuses a tampered tarball" as_laptop BUNKHOUSE_RELEASE_URL=$url/bad-tar BUNKHOUSE_INSTALL_DIR=/home/laptop/t1 sh $R/install.sh
said "  saying so" "is not the file SHA256SUMS lists"
refused "install.sh refuses a tampered SHA256SUMS" as_laptop BUNKHOUSE_RELEASE_URL=$url/bad-sums BUNKHOUSE_INSTALL_DIR=/home/laptop/t2 sh $R/install.sh
said "  saying so" "not signed by Bunkhouse's release key"
check "  and installs nothing" test ! -e /home/laptop/t1/bunkhouse -a ! -e /home/laptop/t2/bunkhouse
refused "install.sh refuses a version it cannot pin at the address" as_laptop BUNKHOUSE_RELEASE_URL=$url/good BUNKHOUSE_VERSION=v0.9.0 BUNKHOUSE_INSTALL_DIR=/home/laptop/t4 sh $R/install.sh
said "  saying so" "BUNKHOUSE_VERSION cannot choose a release at $url/good"
check "  and installs nothing" test ! -e /home/laptop/t4/bunkhouse
# A release built with no base-url goes through GitHub with a login. The one
# built here has the address of the public releases, which these keys did not
# sign, so these checks run a copy without it.
base=$(grep -v '^[[:space:]]*#' /src/packaging/release/base-url | grep -v '^[[:space:]]*$' | head -n 1 || true)
check "install.sh has the address in base-url" grep -qxF "url=\${BUNKHOUSE_RELEASE_URL:-$base}" $R/install.sh
sed 's|^url=.*|url=${BUNKHOUSE_RELEASE_URL:-}|' $R/install.sh >/srv/install-no-address.sh
check "install.sh with no address, through GitHub's API with GITHUB_TOKEN" as_laptop GITHUB_TOKEN=x BUNKHOUSE_GITHUB_API=$url/api \
	BUNKHOUSE_INSTALL_DIR=/home/laptop/api sh /srv/install-no-address.sh
refused "install.sh with no address and no login says how to log in" as_laptop BUNKHOUSE_INSTALL_DIR=/home/laptop/t3 sh /srv/install-no-address.sh
said "  saying so" "log in with gh auth login"

# What decides logins, before anything is installed. Where a socket starts
# sshd (Ubuntu 24.04), /run/sshd exists only once it has run.
mkdir -p /run/sshd
logins() {
	cat /etc/nsswitch.conf
	ls -1A /etc/ssh/sshd_config.d /etc/sudoers.d /etc/profile.d /etc/pam.d
	# shellcheck disable=SC2086
	cat $session_files /etc/passwd /etc/group
	if [ $rhel = 1 ]; then
		authselect current --raw 2>&1 || true
		# What authselect generated stays in /etc/authselect, unused
		# (C3-notes); whether a profile is selected is what counts.
		ls /etc/authselect/authselect.conf 2>&1 || true
		for f in /etc/pam.d/*; do printf '%s -> %s\n' "$f" "$(readlink "$f")"; done
	fi
	sshd -T -C user=root,host=127.0.0.1,addr=127.0.0.1
	sshd -T -C user=sarah,host=10.1.2.3,addr=10.1.2.3
}
logins >/root/logins.before

refused "install-machine.sh refuses a tampered package" env BUNKHOUSE_RELEASE_URL=$url/bad-pkg sh $R/install-machine.sh
said "  saying so" "is not the file SHA256SUMS lists"
refused "  and installs nothing" installed
check "install-machine.sh installs the package" env BUNKHOUSE_RELEASE_URL=$url/good sh $R/install-machine.sh
check "  where C4 puts it" test -x /usr/sbin/bunkhoused -a -x /usr/libexec/bunkhouse/authorized-keys -a -x /usr/bin/bunkhouse \
	-a -f $libdir/libnss_bunkhouse.so.2 -a -f /usr/lib/systemd/system/bunkhoused.service
check "  of the release's version" sh -c 'bunkhouse --version | grep -qx "bunkhouse 1.0.0"'
logins >/root/logins.installed
check "installing changes nothing about logins" diff /root/logins.before /root/logins.installed
check "  the service is not enabled" sh -c '[ "$(systemctl is-enabled bunkhoused.service)" = disabled ]'
check "  nor running" sh -c '! systemctl is-active --quiet bunkhoused.service'

# The dnf repository, checked by dnf with repo_gpgcheck and the key the
# package installed, and no other repository.
dnf_repo() {
	mkdir -p $www/repo $www/repo-bad
	tar -xzf $R/bunkhouse-dnf.tar.gz -C $www/repo
	tar -xzf $R/bunkhouse-dnf.tar.gz -C $www/repo-bad
	sed -i 's/<revision>/<revision>1/' $www/repo-bad/dnf/repodata/repomd.xml
	for r in repo repo-bad; do
		printf '[bunkhouse-%s]\nname=Bunkhouse\nbaseurl=%s/%s/dnf\nrepo_gpgcheck=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-bunkhouse\nskip_if_unavailable=0\n' \
			$r $url $r >/etc/yum.repos.d/bunkhouse-$r.repo
		dnf -y --disablerepo='*' --enablerepo=bunkhouse-$r makecache >/root/dnf-$r.out 2>&1 && echo ok >>/root/dnf-$r.out || echo failed >>/root/dnf-$r.out
		dnf -q --disablerepo='*' --enablerepo=bunkhouse-$r repoquery bunkhouse >>/root/dnf-$r.out 2>&1 || true
		rm /etc/yum.repos.d/bunkhouse-$r.repo
	done
	check "dnf accepts the repository's signature" sh -c "tail -n +1 /root/dnf-repo.out | grep -qx ok"
	check "  and offers the package" grep -q "^bunkhouse-0:1\.0\.0-1\.$(uname -m)\$" /root/dnf-repo.out
	check "dnf refuses a repository whose repomd.xml was changed" sh -c "grep -qx failed /root/dnf-repo-bad.out && ! grep -q '^bunkhouse-0:' /root/dnf-repo-bad.out"
	grep -i 'signature\|gpg' /root/dnf-repo-bad.out | head -2 | sed 's/^/       /'
}
if [ $rhel = 1 ]; then dnf_repo; else
	# The apt repository, checked by apt with the key the package installed,
	# and no other source.
	mkdir -p $www/repo $www/repo-bad /etc/apt/bunkhouse.d
	tar -xzf $R/bunkhouse-apt.tar.gz -C $www/repo
	tar -xzf $R/bunkhouse-apt.tar.gz -C $www/repo-bad
	sed -i 's/^Origin: Bunkhouse$/Origin: Someone/' $www/repo-bad/apt/InRelease
	apt_only="-o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/etc/apt/bunkhouse.d"
	for r in repo repo-bad; do
		echo "deb [signed-by=/usr/share/keyrings/bunkhouse-archive-keyring.asc] $url/$r/apt ./" >/etc/apt/bunkhouse.d/bunkhouse.list
		# shellcheck disable=SC2086
		apt-get $apt_only update >/root/apt-$r.out 2>&1 || true
		# shellcheck disable=SC2086
		apt-cache $apt_only policy bunkhouse >/root/policy-$r.out 2>&1 || true
	done
	check "apt accepts the repository's signature" sh -c "! grep -E '^(W|E):' /root/apt-repo.out && grep -q '$url/repo/apt' /root/policy-repo.out"
	check "  and offers the package" grep -q "Candidate: 1.0.0" /root/policy-repo.out
	check "apt refuses a repository whose InRelease was changed" sh -c "grep -E '^(W|E):' /root/apt-repo-bad.out && ! grep -q '$url/repo-bad/apt' /root/policy-repo-bad.out"
	sed -n '/^[WE]:/p' /root/apt-repo-bad.out | head -2 | sed 's/^/       /'
fi

# Install and enroll in one paste: the line bunkhouse machine add prints.
B=/srv/bundles
mkdir -p $B
E2E_DIR=$B $t/e2e.test -test.run 'TestBundles/first' >/dev/null
anchor=$(cat $B/anchor)
set +e
env BUNKHOUSE_RELEASE_URL=$url/good sh $R/install-machine.sh -anchor "$anchor" -bundle $B/bundle.json -name dev-2 -tags tag:dev -kind delegated -wait 0 >/root/enroll1.out 2>&1
code=$?
set -e
if [ $code = 3 ]; then pass "install-machine.sh with the enroll options enrolls; it waits for an admin (status 3)"; else
	bad "install-machine.sh enroll exited with $code"; tail -20 /root/enroll1.out
fi
host_key=$(entry_field host_key /root/enroll1.out)
age_recipient=$(entry_field age_recipient /root/enroll1.out)
ssh-keygen -q -t ed25519 -N '' -f /root/sarah-key
E2E_DIR=$B E2E_HOST_KEY="$host_key" E2E_AGE_RECIPIENT="$age_recipient" E2E_SARAH_KEY="$(cat /root/sarah-key.pub)" \
	$t/e2e.test -test.run 'TestBundles/listed' >/dev/null
check "listed, enroll serves it" bunkhoused enroll -anchor "$anchor" -bundle $B/bundle.json -name dev-2 -tags tag:dev -kind delegated -wait 2m -retry 2s
cp /tmp/check.out /root/enroll2.out
check "the agent's service is enabled and running" sh -c 'systemctl is-enabled --quiet bunkhoused.service && systemctl is-active --quiet bunkhoused.service'
check "sarah resolves" getent passwd sarah
if ! getent passwd sarah >/dev/null; then
	{ cat /root/enroll2.out; grep -E '^(passwd|group):' /etc/nsswitch.conf; ls -la /var/lib/bunkhouse/nss; ldconfig -p | grep bunkhouse
		journalctl -u bunkhoused.service --no-pager | tail -20; } | sed 's/^/       /'
fi
out=$(login /root/sarah-key sarah 'id -un' 2>/dev/null) && [ "$out" = sarah ] && pass "ssh as sarah with her policy key" || bad "ssh as sarah: $out"

# An upgrade (here the same version again) restarts the running agent and
# keeps the host enrolled.
started=$(systemctl show -p ActiveEnterTimestampMonotonic --value bunkhoused.service)
cp $R/$pkg /tmp/ && chmod 0644 /tmp/$pkg
if [ $rhel = 1 ]; then
	check "reinstalling the package while enrolled" dnf reinstall -y -q /tmp/$pkg
else
	check "reinstalling the package while enrolled" env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --reinstall /tmp/$pkg
fi
check "  restarts the agent" sh -c "systemctl is-active --quiet bunkhoused.service && [ \"\$(systemctl show -p ActiveEnterTimestampMonotonic --value bunkhoused.service)\" != $started ]"
out=$(login /root/sarah-key sarah 'id -un' 2>/dev/null) && [ "$out" = sarah ] && pass "  and sarah still logs in" || bad "  sarah after the upgrade: $out"

# Removing the package unenrolls: the host is back as it was, homes kept.
if [ $rhel = 1 ]; then
	check "authselect selects custom/bunkhouse while enrolled" sh -c 'authselect current --raw | grep -q "^custom/bunkhouse"'
	check "dnf remove bunkhouse" dnf remove -y -q bunkhouse
else
	check "apt-get remove bunkhouse" env DEBIAN_FRONTEND=noninteractive apt-get remove -y -q bunkhouse
fi
sed -n '/no longer enrolled/p' /tmp/check.out | sed 's/^/       /'
logins >/root/logins.removed
check "the host's logins are as they were, authselect's included" diff /root/logins.before /root/logins.removed
check "  sarah no longer resolves" sh -c '! getent passwd sarah'
check "  the service is gone" sh -c '! systemctl cat bunkhoused.service'
check "  the programs are gone" test ! -e /usr/sbin/bunkhoused -a ! -e /usr/libexec/bunkhouse/authorized-keys -a ! -e /usr/bin/bunkhouse
check "  no /etc/bunkhouse" test ! -e /etc/bunkhouse
check "  sarah's home is left" test -d /home/sarah

# Purging also removes what is left in /var/lib/bunkhouse, such as the
# copies kept of admin accounts' edits, and never homes: an admin account's
# home in /var/lib/bunkhouse/admin-homes stays. rpm has no purge.
if [ $rhel = 1 ]; then
	refused "  the package is gone" installed
	summary
	exit
fi
mkdir -p /var/lib/bunkhouse/admin-dotfiles-replaced/sarah-admin
echo kept >/var/lib/bunkhouse/admin-dotfiles-replaced/sarah-admin/.zshrc
mkdir -p /var/lib/bunkhouse/admin-homes/sarah-admin
echo mine >/var/lib/bunkhouse/admin-homes/sarah-admin/notes
check "dpkg --purge bunkhouse" dpkg --purge bunkhouse
check "  the copies of admin edits are gone" test ! -e /var/lib/bunkhouse/admin-dotfiles-replaced
check "  only admin-homes is left in /var/lib/bunkhouse" test "$(ls -A /var/lib/bunkhouse)" = admin-homes
check "  sarah-admin's home is left" test -f /var/lib/bunkhouse/admin-homes/sarah-admin/notes
check "  sarah's home is left" test -d /home/sarah
status_of() { dpkg-query -W -f='${db:Status-Status}' bunkhouse 2>/dev/null || echo not-installed; }
check "  the package is gone" test "$(status_of)" = not-installed

summary
