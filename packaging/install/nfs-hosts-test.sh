#!/bin/bash
# Tests bunkhouse nfs across two real hosts: SERVER, the NFS server, Rocky
# Linux 9 with SELinux enforcing, and CLIENT, Ubuntu 24.04. Both are throwaway
# test machines reached as root over SSH. Run it from a machine with rootless
# Podman, never against a machine you care about.
#
#   packaging/install/nfs-hosts-test.sh root@SERVER root@CLIENT
#
# Optional, in the environment:
#   SERVER_ADDRESS  where CLIENT mounts from off the tailnet (default: the
#                   host part of SERVER)
#   NETWORK         the network the export is open to off the tailnet
#                   (default: CLIENT's address as it reaches SERVER, /32 or
#                   /128)
#   TS_AUTHKEY      a Tailscale auth key. With it, both hosts join that
#                   tailnet as files-01 and dev-2, and a second round checks
#                   the default: an export without network, open to dev-2's
#                   tailnet addresses alone, mounted from files-01's tailnet
#                   name. Without it that round is skipped and says so. The
#                   key goes to each host on standard input, never on a
#                   command line.
#   SSH_OPTS        options for every ssh and scp, ahead of the script's
#                   own, split on spaces: for instance
#                   "-o GSSAPIAuthentication=no" where GSSAPI hangs.
#
# The Makefile loads no SELinux policy module, and enroll refuses a host
# whose SELinux is enabled without it. So on a host with SELinux enabled
# the script loads the module it built, as the .rpm's %post does, and
# removes it after uninstalling.
#
# What it does, in order:
#
#   1. Builds the Go programs and the bundle maker (internal/agent/enroll/
#      e2etest) in the Go image of site/versions.env, and the SELinux policy
#      module in a Rocky 9 image, with nice and 4 CPUs. The bundle maker runs
#      in the Go image too, with the tree at /src, where it finds its test
#      data.
#   2. On each host: records the state NFS touches (the files the agent may
#      write, units, mounts, firewalld's services, the NFS server's state,
#      the SELinux booleans, the accounts), installs gcc and make, builds the
#      lookup module there and installs Bunkhouse with packaging/install/
#      Makefile, and loads the SELinux policy module where SELinux is
#      enabled.
#   3. Enrolls both against a local bundle directory, under a throwaway test
#      organisation, then publishes the bundle in which files-01 (SERVER)
#      exports /data/projects and dev-2 (CLIENT) mounts it at
#      /shared/projects (e2etest, TestBundles/nfs).
#   4. Checks: the export, the drop-in and firewalld on SERVER; SELinux still
#      enforcing, nfs_export_all_rw on, no AVC denial for nfsd; the automount
#      on CLIENT and NFSv4.2 negotiated; sarah writes a file from CLIENT and
#      SERVER shows it as hers; priya, in 22 groups, writes in the folder of
#      her 20th group, which only manage-gids allows; root on CLIENT cannot
#      write or read as root (root_squash); root on CLIENT can still write as
#      sarah, which root_squash does not stop (security model, L43); and
#      bunkhouse status --host on both.
#   5. Publishes the bundle without NFS, and checks that both agents take it
#      all away: units, export, drop-in, server and firewall opening, while
#      the files on the share stay.
#   6. The running agent, not enroll, exports on SERVER again, to another
#      network, changes the export back to NETWORK and withdraws it, with no
#      error from the transient units it makes those changes in: on the RHEL
#      family under SELinux, systemd-run --pipe from the agent's service
#      once failed every one of them.
#   7. Shared homes: files-01 also exports /data/home with homes, which
#      dev-2 mounts at /shared/home. Checks: the server makes priya's, sarah's
#      and tim's homes, each theirs with mode 0750, and no other; on CLIENT
#      sarah's home is /shared/home/sarah and root's is still /root; the mount
#      is soft with TimeoutSec=10; sarah logs in by SSH with her key, starts
#      in her shared home and finds the team's dotfile; the file she writes is
#      hers on the server; her storage.conf names /var/lib/bunkhouse-containers/
#      sarah, which CLIENT made. Then the server drops NFS packets, with
#      firewalld, or with nft, which the script installs on SERVER if it has
#      neither and removes at the end. Her first login, before CLIENT's
#      agent has noticed, completes within 25 seconds (two tries to mount,
#      the most the start limit allows, and the check) with a logind session:
#      the session hook's check holds the homes mount back and wakes the
#      agent. Then the homes are held back and the automount stopped, her
#      next login takes 10 seconds at most, starts in /, has a logind
#      session, and she is told her home is unavailable; status --host says
#      so, and nothing was made in /shared/home. The script prints how long
#      each login took.
#      When the server answers again, the next tick mounts the homes and she
#      logs in to her home. Taken out, her home is /home/sarah again, the
#      mount goes, and the homes on the server stay. The client is Ubuntu,
#      so use_nfs_home_dirs is not exercised here: it is set on a
#      RHEL-family client.
#   8. With TS_AUTHKEY, steps 3 to 5 again on the tailnet, then both hosts
#      log out of it and stop tailscaled.
#   9. Unenrolls both, uninstalls Bunkhouse and the SELinux policy module,
#      removes what the script made
#      (/data/projects, /data/home, /shared/projects, /shared/home, the
#      homes of priya, sarah and tim, /var/lib/bunkhouse-containers,
#      /srv/bundles), and compares the state of step 2 with the state now.
#
# What it leaves: the NFS packages the agents installed (an agent never
# removes a package, C3), gcc and make, and with TS_AUTHKEY the tailscale
# package, stopped and logged out. They are listed at the end. It never
# reboots a host and changes no SELinux boolean.
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
[ $# = 2 ] || { sed -n '2,29p' "$0" >&2; exit 2; }
server=$1 client=$2
. "$here/site/versions.env"
work=$here/dist/nfs-hosts-test
rm -rf "$work"
mkdir -p "$work/build" "$work/bundles" "$work/keys"

# Every ssh and scp gets SSH_OPTS first: ssh takes the first value of an
# option it is given.
read -r -a ssh_opts <<<"${SSH_OPTS:-}"
ssh_opts+=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR)

fails=0
installed_nft=
pass() { echo "  ok   $*"; }
bad() { echo "  FAIL $*"; fails=$((fails + 1)); }
on() { # on HOST COMMAND: runs COMMAND with bash as root on HOST
	local h=$1
	shift
	ssh "${ssh_opts[@]}" "$h" "bash -c $(printf %q "$*")"
}
check() { # check LABEL HOST COMMAND: passes when COMMAND does on HOST
	local label=$1 h=$2
	shift 2
	if on "$h" "$*" >"$work/check.out" 2>&1; then pass "$label"; else
		bad "$label"
		sed 's/^/       /' "$work/check.out" | tail -20
	fi
}
refused() { # refused LABEL HOST COMMAND: passes when COMMAND fails on HOST
	local label=$1 h=$2
	shift 2
	if on "$h" "$*" >"$work/check.out" 2>&1; then
		bad "$label"
		sed 's/^/       /' "$work/check.out" | tail -20
	else pass "$label"; fi
}
wait_for() { # wait_for LABEL HOST COMMAND: up to 3 minutes, ticking the agent
	local label=$1 h=$2
	shift 2
	for _ in $(seq 1 36); do
		if on "$h" "$*" >/dev/null 2>&1; then
			pass "$label"
			return 0
		fi
		on "$h" 'bunkhoused tick >/dev/null 2>&1 || true'
		sleep 5
	done
	bad "$label (3 minutes)"
	on "$h" 'journalctl -u bunkhoused --no-pager -o cat | tail -30' | sed 's/^/       /'
	return 1
}

echo "== build, in $GO_IMAGE"
nice -n 10 podman run --rm --cpus=4 -e GOFLAGS=-p=4 \
	-v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src "$GO_IMAGE" sh -c '
	set -e
	make -s -C packaging/install go BUILD=/src/dist/nfs-hosts-test/build
	CGO_ENABLED=0 go test -c -o dist/nfs-hosts-test/e2e.test ./internal/agent/enroll/e2etest'
echo "== the SELinux policy module, in docker.io/rockylinux/rockylinux:9"
nice -n 10 podman run --rm --cpus=4 -v "$here:/src" -w /src docker.io/rockylinux/rockylinux:9 sh -c '
	dnf install -y -q selinux-policy-devel >/dev/null && packaging/selinux/build.sh dist/nfs-hosts-test/bunkhouse.pp'
tar -C "$here" -czf "$work/src.tar.gz" native/nss packaging/install/Makefile
e2e() { # e2e STEP: makes a bundle with TestBundles/STEP
	# In the Go image, with the tree at /src: the bundle maker finds its
	# test data by the paths it was compiled at (runtime.Caller).
	nice -n 10 podman run --rm --cpus=4 -v "$here:/src" -w /src -e E2E_DIR=/src/dist/nfs-hosts-test/bundles \
		-e E2E_SERIAL -e E2E_NFS -e E2E_NETWORK -e E2E_SERVER_ADDRESS -e E2E_HOMES -e E2E_HOST_KEY -e E2E_AGE_RECIPIENT \
		-e E2E_CLIENT_HOST_KEY -e E2E_CLIENT_AGE_RECIPIENT -e E2E_SARAH_KEY \
		"$GO_IMAGE" /src/dist/nfs-hosts-test/e2e.test -test.run "TestBundles/$1" >"$work/e2e-$1.out" 2>&1 || {
		cat "$work/e2e-$1.out"
		exit 1
	}
}

# The state NFS touches, for the comparison at the end.
state() {
	cat <<'EOF'
ls -A /etc/exports.d /etc/nfs.conf.d 2>&1
cat /etc/exports 2>&1
ls /etc/systemd/system | grep -E '\.(auto)?mount$' || true
findmnt -rn -t nfs,nfs4,autofs -o TARGET,SOURCE,FSTYPE || true
if firewall-cmd --state >/dev/null 2>&1; then echo "firewalld: $(firewall-cmd --list-services) / $(firewall-cmd --permanent --list-services)"; else echo "firewalld: not running"; fi
echo "nfs-server: $(systemctl is-enabled nfs-server.service 2>&1) $(systemctl is-active nfs-server.service 2>&1)"
command -v getsebool >/dev/null && getsebool nfs_export_all_rw nfs_export_all_ro use_nfs_home_dirs 2>&1 || true
command -v getenforce >/dev/null && getenforce || true
getent passwd | cut -d: -f1 | sort | tr '\n' ' '; echo
getent group | cut -d: -f1 | sort | tr '\n' ' '; echo
sha256sum /etc/nsswitch.conf /etc/passwd /etc/group
ls -A /home /data /shared 2>&1 || true
ls -A /var/lib/bunkhouse 2>&1 || true
EOF
}
packages() {
	on "$1" 'rpm -q nfs-utils gcc make tailscale 2>/dev/null || dpkg-query -W -f "\${Package} \${db:Status-Abbrev}\n" nfs-common nfs-kernel-server gcc make tailscale 2>/dev/null || true'
}
name_of() { [ "$1" = "$server" ] && echo files-01 || echo dev-2; }
tag_of() { [ "$1" = "$server" ] && echo files || echo dev; }

for h in "$server" "$client"; do
	echo "== $h: $(on "$h" '. /etc/os-release; echo $PRETTY_NAME')"
	on "$h" "$(state)" >"$work/before-${h##*@}"
done
check "SERVER is the RHEL family" "$server" '. /etc/os-release; case " $ID $ID_LIKE " in *" rhel "*|*" rocky "*) ;; *) exit 1;; esac'
check "SERVER enforces SELinux" "$server" '[ "$(getenforce)" = Enforcing ]'
check "CLIENT is Ubuntu" "$client" '. /etc/os-release; [ "$ID" = ubuntu ]'

echo "== install"
for h in "$server" "$client"; do
	on "$h" 'if command -v dnf >/dev/null; then dnf install -y -q gcc make >/dev/null; else apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc libc6-dev make >/dev/null; fi
		rm -rf /root/bunkhouse-nfs-test && mkdir -p /root/bunkhouse-nfs-test/build /srv/bundles'
	scp "${ssh_opts[@]}" -q "$work/build/bunkhoused" "$work/build/bunkhouse" "$work/build/bunkhouse-authorized-keys" "$h:/root/bunkhouse-nfs-test/build/"
	scp "${ssh_opts[@]}" -q "$work/src.tar.gz" "$work/bunkhouse.pp" "$h:/root/bunkhouse-nfs-test/"
	check "Bunkhouse is installed on $h" "$h" 'cd /root/bunkhouse-nfs-test && tar -xzf src.tar.gz &&
		multiarch=$(gcc -print-multiarch); libdir=/usr/lib/$multiarch; [ -n "$multiarch" ] || { multiarch=lib64; libdir=/usr/lib64; }
		make -s -C packaging/install module ROOT=$PWD BUILD=$PWD/build CC=gcc &&
		make -s -C packaging/install install ROOT=$PWD BUILD=$PWD/build MULTIARCH=$multiarch LIBDIR=$libdir'
	# As the .rpm's %post: load the module at the priority of packages,
	# and give /var/lib/bunkhouse its labels.
	if on "$h" 'command -v selinuxenabled >/dev/null && selinuxenabled'; then
		check "the SELinux policy module is loaded on $h" "$h" 'semodule -X 200 -i /root/bunkhouse-nfs-test/bunkhouse.pp &&
			semodule -l | grep -qx bunkhouse && { ! test -d /var/lib/bunkhouse || restorecon -R /var/lib/bunkhouse; }'
	fi
done

echo "== enroll"
e2e first
for h in "$server" "$client"; do
	scp "${ssh_opts[@]}" -q "$work/bundles/anchor" "$work/bundles/bundle.json" "$h:/srv/bundles/"
done
enroll() { # enroll HOST WAIT
	on "$1" "bunkhoused enroll -anchor \$(cat /srv/bundles/anchor) -bundle /srv/bundles/bundle.json -name $(name_of "$1") -tags tag:$(tag_of "$1") -kind delegated -wait $2 -retry 2s"
}
set +e
enroll "$server" 0 >"$work/enroll-server.out" 2>&1
s1=$?
enroll "$client" 0 >"$work/enroll-client.out" 2>&1
s2=$?
set -e
if [ $s1 != 3 ]; then
	bad "enroll on SERVER exited with $s1, not 3 (waiting for an admin)"
	sed 's/^/       /' "$work/enroll-server.out"
	echo "  SELinux policy modules on SERVER: $(on "$server" 'semodule -l 2>/dev/null | grep -x bunkhouse || echo "none named bunkhouse"')"
	exit 1
fi
if [ $s2 != 3 ]; then
	bad "enroll on CLIENT exited with $s2, not 3"
	sed 's/^/       /' "$work/enroll-client.out"
	exit 1
fi
pass "both enroll and wait for an admin"
field() { sed -n "s/^    $1: \"\{0,1\}\([^\"]*\)\"\{0,1\}\$/\1/p" "$2"; }
ssh-keygen -q -t ed25519 -N '' -f "$work/keys/sarah"
SERVER_ADDRESS=${SERVER_ADDRESS:-${server#*@}}
client_seen=$(on "$client" "ip -o route get $SERVER_ADDRESS | sed -n 's/.* src \([^ ]*\).*/\1/p'")
case $client_seen in *:*) NETWORK=${NETWORK:-$client_seen/128} ;; *) NETWORK=${NETWORK:-$client_seen/32} ;; esac
serial=8
publish() { # publish on|off NETWORK ADDRESS
	serial=$((serial + 1))
	E2E_SERIAL=$serial E2E_NFS=$1 E2E_NETWORK=$2 E2E_SERVER_ADDRESS=$3 E2E_HOMES=${HOMES:-off} \
		E2E_HOST_KEY=$(field host_key "$work/enroll-server.out") E2E_AGE_RECIPIENT=$(field age_recipient "$work/enroll-server.out") \
		E2E_CLIENT_HOST_KEY=$(field host_key "$work/enroll-client.out") E2E_CLIENT_AGE_RECIPIENT=$(field age_recipient "$work/enroll-client.out") \
		E2E_SARAH_KEY="$(cat "$work/keys/sarah.pub")" e2e nfs
	for h in "$server" "$client"; do scp "${ssh_opts[@]}" -q "$work/bundles/bundle.json" "$h:/srv/bundles/bundle.json"; done
}
# The exported directory is the team's to make; the agent never makes it.
on "$server" 'mkdir -p /data/projects && chmod 0755 /data/projects'
publish on "$NETWORK" "$SERVER_ADDRESS"
for h in "$server" "$client"; do
	enroll "$h" 2m >"$work/enroll2-${h##*@}.out" 2>&1 && pass "$h is enrolled" || {
		bad "$h is not enrolled"
		sed 's/^/       /' "$work/enroll2-${h##*@}.out"
		exit 1
	}
done

# round LINE WHAT: the checks of steps 4 and 5, with the line SERVER's
# exports file must have, and an extended regular expression for the
# server and path CLIENT must mount.
opts='(rw,sync,root_squash,no_subtree_check,sec=sys)'
round() {
	local line=$1 what=$2
	echo "== the server"
	wait_for "SERVER exports $line" "$server" "grep -qxF '$line' /etc/exports.d/bunkhouse.exports && exportfs -s | grep -q '^/data/projects '"
	check "the exports file and the drop-in start with the agent's line" "$server" \
		'head -1 /etc/exports.d/bunkhouse.exports | grep -q "^# Written by bunkhoused" && head -1 /etc/nfs.conf.d/bunkhouse.conf | grep -q "^# Written by bunkhoused"'
	check "nfs-utils reads the drop-in: manage-gids is y" "$server" '[ "$(nfsconf --get mountd manage-gids)" = y ]'
	check "NFSv3 is off" "$server" 'grep -q -- "-3" /proc/fs/nfsd/versions'
	check "nfs-server is enabled and active" "$server" 'systemctl is-enabled nfs-server.service && systemctl is-active nfs-server.service'
	if on "$server" 'firewall-cmd --state' >/dev/null 2>&1; then
		check "firewalld: nfs is open now and permanently" "$server" 'firewall-cmd --query-service=nfs && firewall-cmd --permanent --query-service=nfs'
	else
		check "without firewalld, status says which port to open" "$server" 'bunkhouse status --host | grep -q "TCP port 2049"'
	fi
	check "SELinux is still enforcing" "$server" '[ "$(getenforce)" = Enforcing ]'
	check "SELinux: nfs_export_all_rw is on (the default; the agent changes no boolean)" "$server" 'getsebool nfs_export_all_rw | grep -q "on$"'
	check "the shared folders are made on the server" "$server" \
		'[ "$(stat -c %U:%G:%a /data/projects/deep)" = root:nfs20:2770 ] && [ "$(stat -c %U:%G:%a /data/projects/team)" = root:ml-research:2770 ]'

	echo "== the client"
	wait_for "CLIENT has the automount" "$client" 'systemctl is-active shared-projects.automount'
	check "it mounts $what" "$client" "grep -qxE 'What=$what' /etc/systemd/system/shared-projects.mount"
	check "the units start with the agent's line" "$client" 'head -1 /etc/systemd/system/shared-projects.automount | grep -q "^# Written by bunkhoused"'
	check "sarah opens /shared/projects, which mounts it" "$client" 'runuser -u sarah -- ls /shared/projects'
	check "NFSv4.2 is negotiated, nosuid and nodev" "$client" \
		'findmnt -rn -o FSTYPE,OPTIONS /shared/projects | grep -q "^nfs4 .*vers=4.2" && findmnt -rn -o OPTIONS /shared/projects | grep -q "nosuid,nodev"'
	check "sarah writes a file there" "$client" 'runuser -u sarah -- sh -c "echo hello >/shared/projects/team/by-sarah"'
	check "the server shows it as sarah's" "$server" '[ "$(stat -c %U:%G /data/projects/team/by-sarah)" = sarah:ml-research ]'
	check "priya is in more than 16 groups" "$client" '[ "$(id -G priya | wc -w)" -gt 20 ]'
	check "priya writes in the folder of nfs20, her 20th group (manage-gids)" "$client" \
		'runuser -u priya -- sh -c "echo deep >/shared/projects/deep/by-priya"'
	check "the server shows it as priya's, group nfs20" "$server" '[ "$(stat -c %U:%G /data/projects/deep/by-priya)" = priya:nfs20 ]'
	refused "root_squash: root on the client cannot write as root" "$client" 'touch /shared/projects/team/by-root'
	refused "root_squash: nor read sarah's file as root" "$client" 'cat /shared/projects/team/by-sarah'
	echo "  root_squash maps only UID 0. What it does not stop, shown next: root on a"
	echo "  machine the export is open to becomes any person, and the server believes it (L43)."
	check "root on the client writes as sarah through runuser" "$client" 'runuser -u sarah -- touch /shared/projects/team/by-root-as-sarah'
	check "the server shows that file as sarah's" "$server" '[ "$(stat -c %U /data/projects/team/by-root-as-sarah)" = sarah ]'
	check "no SELinux denial for nfsd" "$server" '! ausearch -m avc -ts recent -c nfsd 2>/dev/null | grep -q denied'
	for h in "$server" "$client"; do
		on "$h" 'bunkhouse status --host' >"$work/status-${h##*@}" 2>&1 || true
		if grep -q '^NFS:' "$work/status-${h##*@}"; then pass "bunkhouse status --host shows NFS on $h"; else
			bad "status on $h"
			sed 's/^/       /' "$work/status-${h##*@}"
		fi
		sed -n '/^NFS:/,/^$/p' "$work/status-${h##*@}" | sed 's/^/       /'
	done

	echo "== taken out of the policy"
	publish off "" ""
	wait_for "CLIENT removes both units" "$client" '! test -e /etc/systemd/system/shared-projects.mount && ! test -e /etc/systemd/system/shared-projects.automount'
	check "nothing is mounted at /shared/projects, which stays" "$client" '! findmnt /shared/projects && test -d /shared/projects'
	wait_for "SERVER removes the exports file" "$server" '! test -e /etc/exports.d/bunkhouse.exports'
	check "and exports nothing" "$server" '! exportfs -s | grep -q /data/projects'
	check "the drop-in is gone" "$server" '! test -e /etc/nfs.conf.d/bunkhouse.conf'
	check "the server, which the agent started, is stopped and disabled" "$server" \
		'! systemctl is-active nfs-server.service && ! systemctl is-enabled nfs-server.service'
	if on "$server" 'firewall-cmd --state' >/dev/null 2>&1; then
		check "firewalld: nfs is closed again" "$server" '! firewall-cmd --query-service=nfs && ! firewall-cmd --permanent --query-service=nfs'
	fi
	check "the files on the share stay" "$server" 'test -f /data/projects/team/by-sarah && test -f /data/projects/deep/by-priya'
	on "$server" 'rm -f /data/projects/team/by-sarah /data/projects/team/by-root-as-sarah /data/projects/deep/by-priya'
}

echo "== round 1: off the tailnet, network $NETWORK, address $SERVER_ADDRESS"
round "/data/projects $NETWORK$opts" "${SERVER_ADDRESS//./\\.}:/data/projects"

# change: step 6. Round 1's export was written by enroll, from root's
# shell; here the running agent writes, changes and withdraws it, each
# through a transient unit of its own.
change() {
	local other=192.0.2.0/24 since
	since=$(on "$server" 'date +%s')
	echo "== the running agent exports, changes and withdraws on SERVER"
	publish on "$other" "$SERVER_ADDRESS"
	wait_for "SERVER exports /data/projects to $other" "$server" \
		"grep -qxF '/data/projects $other$opts' /etc/exports.d/bunkhouse.exports && exportfs -s | grep -qF '$other'"
	check "with the agent's drop-in" "$server" 'head -1 /etc/nfs.conf.d/bunkhouse.conf | grep -q "^# Written by bunkhoused"'
	publish on "$NETWORK" "$SERVER_ADDRESS"
	wait_for "SERVER changes the export to $NETWORK" "$server" \
		"grep -qxF '/data/projects $NETWORK$opts' /etc/exports.d/bunkhouse.exports && ! exportfs -s | grep -qF '$other'"
	publish off "" ""
	wait_for "SERVER withdraws it, and the drop-in" "$server" '! test -e /etc/exports.d/bunkhouse.exports && ! test -e /etc/nfs.conf.d/bunkhouse.conf'
	check "no transient unit of the agent's failed" "$server" \
		"! journalctl -u bunkhoused --since @$since --no-pager -o cat | grep -E 'Connection reset by peer|system: (install|installing|rm|rmdir|exportfs|setsebool) .*exited with status'"
}
change

# sarah_login LABEL: logs sarah in to CLIENT while the server drops NFS,
# and says how long it took and whether logind gave her a session.
sarah_login() {
	local start end
	start=$(date +%s)
	out=$($sarah_ssh 'pwd; cat /proc/self/cgroup' 2>/dev/null) || true
	end=$(date +%s)
	took=$((end - start))
	echo "  $1: sarah's login took $took seconds, in $(echo "$out" | sed -n 's|^0::||p')"
}

# down: the checks while the server drops NFS. The first login comes
# before the agent's next reconcile: sshd's reads of her home may wait for
# two tries to mount it, and the session hook's check, before pam_systemd,
# holds the homes mount back, so that logind's session skips the mount.
down() {
	local since
	since=$(on "$client" 'date +%s')
	sarah_login "before CLIENT's agent notices"
	[ "$took" -le 25 ] && pass "a login completes within 25 seconds before the agent notices" ||
		bad "a login took $took seconds before the agent notices"
	echo "$out" | grep -Eq '^0::/user.slice/user-10042.slice/session-[^/]+\.scope$' &&
		pass "with a logind session: the check at login held the homes back" || bad "with no logind session before the agent notices: $out"
	check "the check at login wrote homes-down and woke the agent" "$client" \
		"test -f /run/bunkhouse/homes-down && journalctl -u bunkhoused --since @$since --no-pager -o cat | grep -q woken"
	wait_for "CLIENT's agent holds the homes mount back" "$client" 'test -f /run/bunkhouse/homes-down && ! systemctl is-active shared-home.automount'
	sarah_login "held back"
	[ "$took" -le 10 ] && pass "a login completes within 10 seconds once held back" || bad "a login took $took seconds once held back"
	echo "$out" | head -1 | grep -qx / && pass "and starts in /" || bad "it starts in $(echo "$out" | head -1)"
	echo "$out" | grep -Eq '^0::/user.slice/user-10042.slice/session-[^/]+\.scope$' &&
		pass "with a logind session, so her limits hold" || bad "with no logind session: $out"
	out=$($sarah_ssh 'bunkhoused session-open --notices' 2>/dev/null) || true
	echo "$out" | grep -q "your home /shared/home/sarah is unavailable: its server, .*, has not answered since" &&
		pass "she is told why: $out" || bad "the notice: $out"
	# The reconcile the check woke takes about 6 seconds to record it.
	wait_for "bunkhouse status on CLIENT says so" "$client" \
		'bunkhouse status --host | grep -q "shared homes at /shared/home: unavailable: .* has not answered on port 2049 since"'
	check "nothing made a home in the mount point" "$client" '[ -z "$(ls -A /shared/home)" ]'
}

# homes: step 6, shared homes, off the tailnet.
homes() {
	local client_host=${client#*@}
	local sarah_ssh="ssh ${SSH_OPTS:-} -i $work/keys/sarah -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR sarah@$client_host"
	on "$server" 'mkdir -p /data/home && chown root:root /data/home && chmod 0755 /data/home'
	HOMES=on publish on "$NETWORK" "$SERVER_ADDRESS"
	echo "== shared homes: the server"
	wait_for "SERVER makes sarah's home, hers, mode 0750" "$server" '[ "$(stat -c %U:%G:%a /data/home/sarah)" = sarah:sarah:750 ]'
	check "a home for each person who may log in on a dev machine, and no other" "$server" '[ "$(ls /data/home | tr "\n" " ")" = "priya sarah tim " ]'
	echo "== shared homes: the client"
	wait_for "CLIENT gives sarah her shared home" "$client" '[ "$(getent passwd sarah | cut -d: -f6)" = /shared/home/sarah ]'
	check "root's home is still /root" "$client" '[ "$(getent passwd root | cut -d: -f6)" = /root ]'
	check "the homes mount is soft, and gives up on a first mount after 10 seconds" "$client" \
		'grep -q "^Options=.*soft" /etc/systemd/system/shared-home.mount && grep -qx "TimeoutSec=10" /etc/systemd/system/shared-home.mount'
	if out=$($sarah_ssh 'pwd; cat .bunkhouse-nfs-test; echo from dev-2 >by-sarah' 2>&1) && [ "$out" = "/shared/home/sarah
from the team baseline" ]; then
		pass "sarah logs in to her shared home, and the team's dotfile is there"
	else
		bad "sarah's login: $out"
	fi
	check "the server shows her file as hers" "$server" '[ "$(stat -c %U:%G /data/home/sarah/by-sarah)" = sarah:sarah ]'
	check "her storage.conf names this machine's disk" "$server" 'grep -qx "graphroot = \"/var/lib/bunkhouse-containers/sarah/storage\"" /data/home/sarah/.config/containers/storage.conf'
	check "and the client made that directory, hers" "$client" '[ "$(stat -c %U:%a /var/lib/bunkhouse-containers/sarah)" = sarah:700 ]'
	check "root still logs in to the client" "$client" 'true'

	echo "== shared homes: the server is down"
	on "$client" 'systemctl stop shared-home.mount' || true
	on "$server" 'systemctl stop bunkhoused'
	# Drop NFS with firewalld, or else with nft, installed for the test if
	# the server has neither, and removed again at the end.
	local blocked=
	if ! on "$server" 'firewall-cmd --state' >/dev/null 2>&1 && ! on "$server" 'command -v nft' >/dev/null 2>&1; then
		if on "$server" 'dnf install -y -q nftables >/dev/null'; then
			installed_nft=1
			echo "  installed nftables on SERVER, to drop NFS with"
		fi
	fi
	if on "$server" 'firewall-cmd --state' >/dev/null 2>&1; then
		on "$server" "firewall-cmd --add-rich-rule='rule port port=2049 protocol=tcp drop'" >/dev/null && blocked=firewalld
	elif on "$server" 'command -v nft' >/dev/null 2>&1; then
		on "$server" 'nft add table inet bunkhouse_test && nft add chain inet bunkhouse_test in "{ type filter hook input priority -10; }" && nft add rule inet bunkhouse_test in tcp dport 2049 drop' && blocked=nft
	fi
	if [ -n "$blocked" ]; then
		down
		if [ "$blocked" = firewalld ]; then
			on "$server" "firewall-cmd --remove-rich-rule='rule port port=2049 protocol=tcp drop'" >/dev/null
		else
			on "$server" 'nft delete table inet bunkhouse_test'
		fi
		wait_for "once the server answers, CLIENT mounts the homes again" "$client" '! test -e /run/bunkhouse/homes-down && systemctl is-active shared-home.automount'
		if out=$($sarah_ssh 'pwd' 2>&1) && [ "$out" = /shared/home/sarah ]; then
			pass "and sarah logs in to her shared home again"
		else
			bad "sarah's login after the server is back: $out"
		fi
	else
		bad "SERVER has neither firewalld nor nft to drop NFS with, and nftables did not install"
	fi
	on "$server" 'systemctl start bunkhoused'

	echo "== shared homes: taken out of the policy"
	HOMES=off publish on "$NETWORK" "$SERVER_ADDRESS"
	wait_for "CLIENT gives sarah her home on its own disk again" "$client" '[ "$(getent passwd sarah | cut -d: -f6)" = /home/sarah ] && test -d /home/sarah'
	wait_for "and removes the homes mount" "$client" '! test -e /etc/systemd/system/shared-home.mount && ! test -e /etc/systemd/system/shared-home.automount'
	check "the homes on the server stay" "$server" 'test -f /data/home/sarah/by-sarah'
	publish off "" ""
	wait_for "SERVER exports nothing" "$server" '! test -e /etc/exports.d/bunkhouse.exports'
	on "$server" 'rm -rf /data/home'
	on "$client" 'rm -rf /var/lib/bunkhouse-containers'
}

echo "== round 2: shared homes"
homes

if [ -n "${TS_AUTHKEY:-}" ]; then
	echo "== round 3: on the tailnet, no network and no address"
	for h in "$server" "$client"; do
		on "$h" 'command -v tailscale >/dev/null || curl -fsSL https://tailscale.com/install.sh | sh >/dev/null'
		printf '%s' "$TS_AUTHKEY" | ssh "${ssh_opts[@]}" "$h" \
			"umask 077; cat >/root/ts-authkey && tailscale up --auth-key=file:/root/ts-authkey --hostname=$(name_of "$h") --ssh=false; rc=\$?; rm -f /root/ts-authkey; exit \$rc" &&
			pass "$h joins the tailnet as $(name_of "$h")" || bad "$h joins the tailnet"
	done
	client4=$(on "$client" 'tailscale ip -4') client6=$(on "$client" 'tailscale ip -6')
	server4=$(on "$server" 'tailscale ip -4')
	echo "  dev-2 is $client4 and $client6 on the tailnet, files-01 $server4"
	# Open to dev-2's two tailnet addresses and nothing else, and mounted
	# from files-01's MagicDNS name, or its address where the name does not
	# resolve on dev-2.
	publish on "" ""
	round "/data/projects $client4/32$opts $client6/128$opts" "(files-01\\.[a-z0-9.-]+|${server4//./\\.}):/data/projects"
	for h in "$server" "$client"; do
		check "$h leaves the tailnet" "$h" 'tailscale logout && systemctl disable --now tailscaled'
	done
else
	echo "== round 3, on a tailnet: skipped, as TS_AUTHKEY is not set"
fi

echo "== unenroll"
for h in "$server" "$client"; do
	check "unenroll on $h" "$h" 'bunkhoused unenroll'
	check "uninstall on $h" "$h" 'cd /root/bunkhouse-nfs-test &&
		multiarch=$(gcc -print-multiarch); libdir=/usr/lib/$multiarch; [ -n "$multiarch" ] || { multiarch=lib64; libdir=/usr/lib64; }
		make -s -C packaging/install uninstall ROOT=$PWD MULTIARCH=$multiarch LIBDIR=$libdir'
	if on "$h" 'command -v semodule >/dev/null && semodule -l | grep -qx bunkhouse'; then
		check "the SELinux policy module is removed from $h" "$h" 'semodule -X 200 -r bunkhouse && ! semodule -l | grep -qx bunkhouse'
	fi
	if [ "$h" = "$server" ] && [ -n "$installed_nft" ]; then
		on "$h" 'dnf remove -y -q nftables >/dev/null' && echo "  removed nftables from SERVER, which the test installed"
	fi
	on "$h" 'rm -rf /root/bunkhouse-nfs-test /srv/bundles /home/priya /home/sarah /home/tim /data/projects; rmdir /shared/projects /shared/home /shared /data 2>/dev/null || true'
	on "$h" "$(state)" >"$work/after-${h##*@}"
	if diff -u "$work/before-${h##*@}" "$work/after-${h##*@}" >"$work/diff-${h##*@}"; then
		pass "$h is as before"
	else
		bad "$h differs:"
		sed 's/^/       /' "$work/diff-${h##*@}"
	fi
	echo "  packages now on $h (an agent never removes one):"
	packages "$h" | sed 's/^/       /'
done

if [ $fails = 0 ]; then echo "  all passed"; else echo "  $fails failed"; fi
[ $fails = 0 ]
