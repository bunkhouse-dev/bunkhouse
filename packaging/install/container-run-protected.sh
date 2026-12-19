#!/bin/bash
# Runs inside the container after container-run.sh, as root, on the
# Bunkhouse it installed: enrolls the container as inf-2, a protected host
# on the tag inference, and checks the admin account sarah-admin, its
# tickets and sudo. The bundles of checks 1 to 5 come from the bundle maker
# (internal/agent/enroll/e2etest); check 6 makes an organisation with the
# bunkhouse commands and enrolls the host in it.
set -eu
here=$(dirname "$0")
. "$here/container-lib.sh"

e2e=/src/dist/install/e2e.test
admin_home=/var/lib/bunkhouse/admin-homes/sarah-admin
dropin=/etc/sudoers.d/bunkhouse-sarah-admin
ticket_seconds=90

lookup() { runuser -u _bunkhouse-keys -- /usr/libexec/bunkhouse/authorized-keys "$@"; }
# notafter DEADLINE: the sudo rule's NOTAFTER for a deadline, which C3 writes
# as the deadline minus one second.
notafter() { date -u -d "@$(($1 - 1))" +%Y%m%d%H%M%SZ; }
rule() { echo "sarah-admin ALL=(ALL:ALL) NOTAFTER=$(notafter "$1") NOPASSWD: ALL"; }
# enroll_status OUT WANT LABEL ARGS...: enroll, and pass when it exits with
# the status WANT.
enroll_status() {
	local out=$1 want=$2 label=$3
	shift 3
	set +e
	bunkhoused enroll "$@" >"$out" 2>&1
	local code=$?
	set -e
	if [ $code = "$want" ]; then pass "$label (status $code)"; else bad "$label: status $code"; cat "$out"; fi
}
# eventually COMMAND...: the command passes within 20 seconds.
eventually() {
	for _ in $(seq 1 40); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 0.5
	done
	"$@"
}
locked() {
	case $(getent passwd sarah-admin) in */nologin) return 0 ;; esac
	getent passwd sarah-admin
	return 1
}
no_process() {
	if pgrep -f "$1" >/dev/null; then ps -eo pid,uid,cgroup,cmd | grep -E -e "$1" | grep -v grep; return 1; fi
}
# sudo_sleep KEY SECONDS [closed]: starts sudo sleep SECONDS in an SSH
# session of sarah-admin, and waits until the sleep runs. The session stays
# open; with closed, its connection closes at once and leaves the sleep
# behind in the session.
sudo_sleep() {
	if [ "${3:-}" = closed ]; then
		login "$1" sarah-admin "sudo -n sleep $2 </dev/null >/tmp/sleep-$2.out 2>&1 &" >/root/sleep-$2.out 2>&1
	else
		login_timeout=900 login "$1" sarah-admin "sudo -n sleep $2" >/root/sleep-$2.out 2>&1 &
	fi
	eventually pgrep -f "$(sleep_cmd $2)" || { cat /root/sleep-$2.out /tmp/sleep-$2.out 2>/dev/null; return 1; }
}
# sleep_cmd SECONDS: the pattern of the sleep's command line, as pgrep -f
# reads it: "sleep 601" on Debian, "/usr/bin/coreutils
# --coreutils-prog-shebang=sleep /bin/sleep 601" on the RHEL family, whose
# coreutils is one program. Not sudo's own "sudo -n sleep 601".
sleep_cmd() { echo "(^|/)sleep $1\$"; }
# active N KEY UID EXPIRES: check N, that sarah-admin, whose UID is UID, is
# active with the admin key KEY until EXPIRES: her home, her login, her sudo
# rule.
active() {
	local n=$1 key=$2 uid=$3 expires=$4 out
	check "$n: the home is 0700, hers and empty before she logs in" \
		test "$(stat -c '%a %U' $admin_home) $(ls -A $admin_home | wc -l)" = "700 sarah-admin 0"
	out=$(login "$key" sarah-admin 'id -un; id -u; pwd; sudo -n id -u' 2>/root/ssh.err | tr '\n' ' ') || true
	if [ "$out" = "sarah-admin $uid $admin_home 0 " ]; then
		pass "$n: ssh sarah-admin@127.0.0.1, then id -un, id -u, pwd, sudo -n id -u: $out"
	else bad "$n: ssh as sarah-admin: $out"; tail -5 /root/ssh.err; fi
	check "$n: the home is still 0700 and hers; her login left: $(ls -A $admin_home | tr '\n' ' ')" \
		test "$(stat -c '%a %U' $admin_home)" = "700 sarah-admin"
	check "$n: the drop-in is $(rule "$expires")" test "$(cat $dropin)" = "$(rule "$expires")"
	check "$n: as root, sudo -n id -u as sarah-admin prints 0" test "$(runuser -u sarah-admin -- sudo -n id -u)" = 0
}
# withdrawn N SLEEP: check N, that sarah-admin has lost her last source and
# the agent has reconciled, within 20 seconds.
withdrawn() {
	check "$1: the drop-in is gone" eventually test ! -e $dropin
	check "$1: the entry is locked (nologin)" eventually locked
	check "$1: the sudo sleep $2 in her session is gone" eventually no_process "$(sleep_cmd $2)"
	refused "$1: her admin key no longer logs in" login /root/p-admin sarah-admin true
}

echo "== protected host"
P=/srv/protected
mkdir -p $P
export E2E_DIR=$P
$e2e -test.run 'TestBundles/first' >/dev/null
anchor=$(cat $P/anchor)
enroll_status /root/p-enroll1.out 3 "enroll on tag:inference waits for an admin" \
	-anchor "$anchor" -bundle $P/bundle.json -name inf-2 -tags tag:inference -kind protected -wait 0

E2E_HOST_KEY=$(entry_field host_key /root/p-enroll1.out)
E2E_AGE_RECIPIENT=$(entry_field age_recipient /root/p-enroll1.out)
ssh-keygen -q -t ed25519 -N '' -C sarah -f /root/p-sarah
ssh-keygen -q -t ed25519 -N '' -C sarah-admin -f /root/p-admin
E2E_SARAH_KEY=$(cat /root/p-sarah.pub)
E2E_SARAH_ADMIN_KEY=$(cat /root/p-admin.pub)
export E2E_HOST_KEY E2E_AGE_RECIPIENT E2E_SARAH_KEY E2E_SARAH_ADMIN_KEY

# 1. Listed on inference, with sarah-admin and no ticket.
$e2e -test.run 'TestBundles/protected' >/dev/null
enroll_status /root/p-enroll2.out 0 "1: enroll sees the listing and serves it" \
	-anchor "$anchor" -bundle $P/bundle.json -name inf-2 -tags tag:inference -kind protected -wait 2m -retry 2s
entry=$(getent passwd sarah-admin || true)
case $entry in
"sarah-admin:"*":25042:"*":$admin_home:"*/nologin) pass "1: before a ticket: $entry" ;;
*) bad "1: getent passwd sarah-admin: $entry" ;;
esac
check "1: the key lookup gives sarah-admin nothing" test -z "$(lookup sarah-admin 25042)"
check "1: no sudo drop-in for sarah-admin" test ! -e $dropin
refused "1: her admin key does not log in" login /root/p-admin sarah-admin true

# 2. A ticket for sarah-admin on tag:inference.
E2E_SERIAL=9 E2E_TICKET_SECONDS=$ticket_seconds $e2e -test.run 'TestBundles/ticket' >/dev/null
expires=$(cat $P/ticket-expires)
check "2: bunkhoused tick takes the bundle with the ticket" bunkhoused tick
active 2 /root/p-admin 25042 "$expires"

# 3. sarah herself has no sudo here.
out=$(login /root/p-sarah sarah 'id -un; sudo -n true 2>/dev/null && echo sudo || echo no-sudo' 2>/root/ssh.err | tr '\n' ' ') || true
if [ "$out" = "sarah no-sudo " ]; then pass "3: sarah logs in with her key, and sudo -n true fails"; else
	bad "3: ssh as sarah: $out"; tail -5 /root/ssh.err; fi
out=$(sudo -l -U sarah 2>&1 || true)
case $out in *"not allowed to run sudo"*) pass "3: sudo -l -U sarah: $out" ;; *) bad "3: sudo -l -U sarah: $out" ;; esac
refused "3: sarah's key does not open sarah-admin" login /root/p-sarah sarah-admin true

# 4. The ticket expires.
check "4: sudo sleep 601 runs in her open admin session" sudo_sleep /root/p-admin 601
now=$(date +%s)
if [ "$now" -le "$expires" ]; then sleep $((expires - now + 1)); fi
check "4: after the expiry, the key lookup gives sarah-admin nothing" test -z "$(lookup sarah-admin 25042)"
refused "4: after the expiry, sudo refuses her" runuser -u sarah-admin -- sudo -n true
# The agent reconciles by itself a second after a ticket ends (daemon.wait),
# without a tick.
withdrawn "4, without a tick" 601
check "4: bunkhoused tick" bunkhoused tick
check "4: the entry stays locked" locked

# 5. A fresh ticket, then a snapshot that revokes it.
E2E_SERIAL=10 E2E_TICKET_SECONDS=600 $e2e -test.run 'TestBundles/ticket' >/dev/null
check "5: bunkhoused tick takes a second ticket" bunkhoused tick
check "5: sudo -n id -u prints 0 in her admin session again" test "$(login /root/p-admin sarah-admin 'sudo -n id -u')" = 0
check "5: sudo sleep 602 runs in an admin session whose connection has closed" sudo_sleep /root/p-admin 602 closed
E2E_SERIAL=11 $e2e -test.run 'TestBundles/revoked' >/dev/null
check "5: bunkhoused tick takes the bundle that revokes it" bunkhoused tick
check "5: at once, the key lookup gives sarah-admin nothing" test -z "$(lookup sarah-admin 25042)"
refused "5: sudo refuses her" runuser -u sarah-admin -- sudo -n true
withdrawn 5 602

check "unenroll exits 0" bunkhoused unenroll

# 6. The same with the commands: an organisation made with bunkhouse init in
# a local Git repository, a ticket made with bunkhouse approve, and the
# bundle published with bunkhouse build to a directory the host reads.
echo "== protected host, with the bunkhouse commands"
# A home is never removed, so the one sarah-admin had under UID 25042 is
# still there. The new organisation gives sarah another UID, and the agent
# takes a home it finds as the account's own whoever owns it, so the test
# removes it.
check "the unenrolled host keeps sarah-admin's home" test -d $admin_home
rm -rf $admin_home
git config --global user.name "Container test"
git config --global user.email test@example.invalid
(umask 077 && head -c 32 /dev/urandom | base64 >/root/bundle-key)
ssh-keygen -q -t ed25519 -N '' -C tim -f /root/tim-key
ssh-keygen -q -t ed25519 -N '' -C sarah -f /root/c-sarah
ssh-keygen -q -t ed25519 -N '' -C sarah-admin -f /root/c-admin
build() { bunkhouse build --bundle-key-file /root/bundle-key --publish dir:/srv/cmd-bundles "$@"; }
mkdir -p /srv/cmd-bundles
check "6: bunkhouse init --host git" bunkhouse init --host git --dir /srv/policy --admin tim=/root/tim-key.pub --key /root/tim-key \
	--bundle-key "build-1=$(bunkhouse build --print-public-key --bundle-key-file /root/bundle-key)" --yes
cd /srv/policy
check "6: bunkhouse person add sarah" bunkhouse person add sarah "Sarah Chen" --key /root/c-sarah.pub
mkdir -p machines people/admin-keys
printf 'schema: 1\nkind: protected\nlogin: [user:sarah]\n' >machines/inference.yaml
cp /root/c-admin.pub people/admin-keys/sarah.pub
check "6: bunkhouse sign: the protected tag inference and sarah-admin" bunkhouse sign --key /root/tim-key --yes
check "6: bunkhouse build --first-publish" build --first-publish
line=$(bunkhouse machine add --tags tag:inference --name inf-3 --bundle /srv/cmd-bundles/bundle.json | sed -n 's/^  sudo bunkhoused enroll //p')
# The line's words hold no spaces: split them.
# shellcheck disable=SC2086
enroll_status /root/c-enroll1.out 3 "6: the line bunkhouse machine add prints enrolls the host" $line -wait 0
check "6: bunkhouse machine accept" bunkhouse machine accept --from /root/c-enroll1.out --key /root/tim-key --yes
check "6: bunkhouse approve sarah-admin --tag inference --for 2m" \
	bunkhouse approve sarah-admin --tag inference --for 2m --reason "container test" --key /root/tim-key --yes
expires=$(sed -n 's/^ *"expires_at": \([0-9]*\),$/\1/p' approvals/apr-*.json)
check "6: bunkhouse build" build
# shellcheck disable=SC2086
enroll_status /root/c-enroll2.out 0 "6: enroll serves the bundle bunkhouse build published" $line -wait 2m -retry 2s
cd /
uid=$(getent passwd sarah-admin | cut -d: -f3)
active 6 /root/c-admin "$uid" "$expires"
check "6: unenroll exits 0" bunkhoused unenroll

summary
