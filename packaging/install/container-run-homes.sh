#!/bin/bash
# Runs inside a throwaway container that boots systemd (container-test-
# homes.sh), as root: a host with shared homes whose server does not answer.
# The container enrolls as dev-2, which mounts the homes export of files-01
# at /shared/home; files-01 is never enrolled, and its address, 127.0.0.2,
# refuses port 2049, then answers on a socket of systemd's, then drops what
# it gets. NFS and autofs cannot be mounted in a rootless container, so no
# home is ever mounted here: this checks what the agent and the session
# hook's homes check do with the units, what a login gets from logind,
# which is where the real host went wrong, and how long the check takes.
set -eu
. "$(dirname "$0")/container-lib.sh"

. /etc/os-release
echo "== $PRETTY_NAME, $(systemctl --version | head -1)"
install_bunkhouse

B=/srv/bundles
mkdir -p $B
E2E_DIR=$B /src/dist/install/e2e.test -test.run 'TestBundles/first' >/dev/null
anchor=$(cat $B/anchor)
bunkhoused enroll -anchor "$anchor" -bundle $B/bundle.json -name dev-2 -tags tag:dev -kind delegated -wait 0 >/root/enroll1.out 2>&1 || true
host_key=$(entry_field host_key /root/enroll1.out)
age_recipient=$(entry_field age_recipient /root/enroll1.out)
# files-01 gets a host key of its own, the 32 bytes of an OpenSSH key, and
# from the bundle maker a new age recipient.
ssh-keygen -q -t ed25519 -N '' -f /root/files-key
files_key=ed25519:$(cut -d' ' -f2 /root/files-key.pub | base64 -d | tail -c 32 | base64 -w0)
ssh-keygen -q -t ed25519 -N '' -f /root/sarah-key
server=127.0.0.2
E2E_DIR=$B E2E_SERIAL=9 E2E_NFS=off E2E_HOMES=on E2E_NETWORK=127.0.0.0/8 E2E_SERVER_ADDRESS=$server \
	E2E_HOST_KEY="$files_key" E2E_AGE_RECIPIENT= \
	E2E_CLIENT_HOST_KEY="$host_key" E2E_CLIENT_AGE_RECIPIENT="$age_recipient" E2E_SARAH_KEY="$(cat /root/sarah-key.pub)" \
	/src/dist/install/e2e.test -test.run 'TestBundles/nfs' >/root/e2e.out 2>&1 || { cat /root/e2e.out; exit 1; }
if bunkhoused enroll -anchor "$anchor" -bundle $B/bundle.json -name dev-2 -tags tag:dev -kind delegated -wait 3m -retry 2s >/root/enroll2.out 2>&1; then
	pass "enroll serves the bundle with the homes mount"
else
	bad "enroll"; tail -20 /root/enroll2.out
fi

wait_for() { # wait_for LABEL COMMAND...: up to 3 minutes, ticking the agent
	local label=$1
	shift
	for _ in $(seq 1 36); do
		if "$@" >/dev/null 2>&1; then pass "$label"; return 0; fi
		bunkhoused tick >/dev/null 2>&1 || true
		sleep 5
	done
	bad "$label (3 minutes)"
	journalctl -u bunkhoused --no-pager -o cat | tail -30 | sed 's/^/       /'
}
down=/run/bunkhouse/homes-down
check "sarah's home is in the homes mount" sh -c '[ "$(getent passwd sarah | cut -d: -f6)" = /shared/home/sarah ]'
check "the homes mount's unit does not start while $down is there" \
	grep -qx "ConditionPathExists=!$down" /etc/systemd/system/shared-home.mount
wait_for "the agent holds the homes mount back" test -f $down
check "$down names the server" grep -q "\"server\":\"$server\"" $down
refused "the homes automount is stopped" systemctl is-active shared-home.automount
check "bunkhouse status says so" sh -c \
	"bunkhouse status --host | grep -q 'shared homes at /shared/home: unavailable: $server has not answered on port 2049 since'"

# login_report LABEL: logs sarah in, and says how long it took and whether
# logind gave her a session.
login_report() {
	local start end
	start=$(date +%s%N)
	out=$(login /root/sarah-key sarah 'pwd; cat /proc/self/cgroup' 2>/root/login.err) || true
	end=$(date +%s%N)
	took=$(((end - start) / 1000000))
	echo "  $1: sarah's login took $took ms, in $(echo "$out" | sed -n 's|^0::||p')"
}
since=$(date '+%Y-%m-%d %H:%M:%S')
sleep 1
login_report "held back"
[ "$took" -le 10000 ] && pass "the login takes less than 10 seconds" || bad "the login took $took ms"
echo "$out" | head -1 | grep -qx / && pass "and starts in /" || bad "it starts in $(echo "$out" | head -1)"
echo "$out" | grep -Eq '^0::/user.slice/user-10042.slice/session-[^/]+\.scope$' &&
	pass "with a logind session, in sarah's user slice" || bad "with no logind session: $out"
check "sshd says it could not go to her home" grep -q 'Could not chdir to home directory /shared/home/sarah' /root/login.err
refused "no session failed on the homes mount" sh -c "journalctl --since '$since' --no-pager | grep -Ei 'Dependency failed for session|Failed to create session'"
out=$(login /root/sarah-key sarah 'bunkhoused session-open --notices' 2>/dev/null) || true
echo "$out" | grep -q "your home /shared/home/sarah is unavailable: its server, $server, has not answered since" &&
	pass "her login is told why: $out" || bad "the notice: $out"

# The homes check runs before pam_systemd, and the hook after it.
stack=/etc/pam.d/common-session
[ -e /etc/pam.d/password-auth ] && stack=/etc/pam.d/password-auth
check "in $stack the homes check comes before pam_systemd, and the hook after it" awk '
	/bunkhoused session-open --homes/ { h = NR }
	/pam_systemd\.so/ { if (!s) s = NR }
	/bunkhoused session-open *$/ { k = NR }
	END { exit !(h && s && k && h < s && s < k) }' $stack

# Without the agent's file and without the check, the homes mount is
# tried, fails, and fails the session with it: what both are there for.
cp $stack /root/stack.orig
sed -i --follow-symlinks 's|pam_exec.so quiet /usr/sbin/bunkhoused session-open --homes|pam_permit.so|' $stack
rm $down
since=$(date '+%Y-%m-%d %H:%M:%S')
sleep 1
login_report "neither the file nor the check"
echo "$out" | grep -Eq 'session-[^/]+\.scope$' && bad "a login without either has a session too: the test proves nothing" ||
	pass "without either, the homes mount fails the session"
check "and logind says so" sh -c "journalctl --since '$since' --no-pager | grep -qi 'Dependency failed for session'"
cat /root/stack.orig >$stack

# The check at login, before any tick: the file is gone and the server
# still refuses. The login holds the homes back itself, keeps its
# session, and wakes the agent, which then says so in status.
sleep 1
since=$(date '+%Y-%m-%d %H:%M:%S')
sleep 1
login_report "checked at login"
[ "$took" -le 5000 ] && pass "the login takes less than 5 seconds" || bad "the login took $took ms"
echo "$out" | grep -Eq '^0::/user.slice/user-10042.slice/session-[^/]+\.scope$' &&
	pass "with a logind session, in sarah's user slice" || bad "with no logind session: $out"
check "the check wrote $down" test -f $down
refused "no session failed on the homes mount" sh -c "journalctl --since '$since' --no-pager | grep -Ei 'Dependency failed for session|Failed to create session'"
woke=0
for _ in $(seq 1 30); do
	if journalctl -u bunkhoused --since "$since" --no-pager -o cat | grep -q 'woken'; then woke=1; break; fi
	sleep 1
done
[ $woke = 1 ] && pass "the check woke the agent" || bad "the agent was not woken within 30 seconds"
check "status lists the homes" sh -c "bunkhouse status --host | grep -q 'shared homes at /shared/home: unavailable: $server has not answered'"
refused "the agent found the file in place, and wrote none" sh -c "journalctl -u bunkhoused --since '$since' --no-pager -o cat | grep -q 'nfs homes held back'"

# hook_ms: runs the check as pam_exec does, and says how long it took.
hook_ms() {
	local start
	start=$(date +%s%N)
	PAM_TYPE=open_session PAM_USER=sarah bunkhoused session-open --homes
	echo $((($(date +%s%N) - start) / 1000000))
}
echo "  the check with the homes held back already: $(hook_ms) ms"

# The server answers again: a socket of systemd's on its port 2049.
printf '[Socket]\nListenStream=%s:2049\nAccept=yes\n' $server >/etc/systemd/system/fake-nfs.socket
printf '[Service]\nExecStart=/bin/true\nStandardInput=socket\n' >/etc/systemd/system/fake-nfs@.service
systemctl daemon-reload
systemctl start fake-nfs.socket
since=$(date '+%Y-%m-%d %H:%M:%S')
wait_for "once the server answers, the agent removes the file" sh -c "! test -e $down"
check "and starts the automount again" sh -c "journalctl --since '$since' --no-pager | grep -q 'shared-home.automount'"
check "status no longer lists the homes" sh -c '! bunkhouse status --host | grep -q "shared homes at"'

# With the server up the check dials and leaves the homes alone. The fake
# server is no NFS server, so the mount fails and the session with it: this
# is only what the check costs.
systemctl reset-failed shared-home.automount shared-home.mount 2>/dev/null || true
echo "  the check with the server answering: $(hook_ms) ms"
check "the check leaves the homes alone while the server answers" sh -c "! test -e $down"
login_report "server answering"

# systemd giving up on the automount is not checked here: this systemd
# finds no autofs and does not start an automount at all. The Go tests
# and the droplets check it.

# The server drops what it gets on port 2049, as a server that is down or
# cut off: a socket nobody accepts on, whose one queued connection fills
# its backlog, so that a new one waits for an answer that never comes.
systemctl stop fake-nfs.socket
cat >/root/blackhole.c <<'C'
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
	int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(2049)};
	a.sin_addr.s_addr = inet_addr(argv[1]);
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 0)) return 1;
	pause();
}
C
gcc -o /root/blackhole /root/blackhole.c
/root/blackhole $server &
blackhole=$!
sleep 0.5
for _ in 1 2; do timeout 60 bash -c "exec 3<>/dev/tcp/$server/2049; sleep 60" >/dev/null 2>&1 & done
sleep 1
start=$(date +%s%N)
timeout 5 bash -c "exec 3<>/dev/tcp/$server/2049" >/dev/null 2>&1 && answered=yes || answered=no
waited=$((($(date +%s%N) - start) / 1000000))
[ $answered = no ] && [ $waited -ge 4000 ] && pass "the server's port now drops new connections" ||
	bad "the port answered ($answered) after $waited ms: the drop is not in place"
systemctl reset-failed shared-home.automount 2>/dev/null || true
echo "  the check with the server dropping: $(hook_ms) ms"
check "the check held the homes back" test -f $down
rm -f $down
systemctl reset-failed shared-home.automount 2>/dev/null || true
sleep 1
since=$(date '+%Y-%m-%d %H:%M:%S')
sleep 1
login_report "server dropping, checked at login"
[ "$took" -le 5000 ] && pass "the login takes less than 5 seconds" || bad "the login took $took ms"
echo "$out" | grep -Eq '^0::/user.slice/user-10042.slice/session-[^/]+\.scope$' &&
	pass "with a logind session, in sarah's user slice" || bad "with no logind session: $out"
check "the check wrote $down" test -f $down
refused "no session failed on the homes mount" sh -c "journalctl --since '$since' --no-pager | grep -Ei 'Dependency failed for session|Failed to create session'"

# Unenrolled while down: the file goes with the units.
bunkhoused unenroll >/root/unenroll.out 2>&1 && pass "unenroll exits 0" || { bad "unenroll"; cat /root/unenroll.out; }
check "unenroll removes $down" sh -c "! test -e $down"
check "and the homes units" sh -c '! test -e /etc/systemd/system/shared-home.mount && ! test -e /etc/systemd/system/shared-home.automount'
check "and the homes check from $stack" sh -c "! grep -q 'session-open --homes' $stack"
kill $blackhole 2>/dev/null || true
summary
