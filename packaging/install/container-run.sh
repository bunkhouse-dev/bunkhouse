#!/bin/bash
# Runs inside a throwaway container that boots systemd (container-test.sh),
# as root: installs Bunkhouse with the Makefile, enrolls the container
# against a bundle in a local directory, has the bundle list it, checks the
# login path, enrolls again, and unenrolls.
set -eu
. "$(dirname "$0")/container-lib.sh"

. /etc/os-release
echo "== $PRETTY_NAME, $(sshd -V 2>&1 | head -1)"

# Install: the Go programs built outside, the module built here.
mkdir -p /work/build
cp /src/dist/install/bunkhoused /src/dist/install/bunkhouse /src/dist/install/bunkhouse-authorized-keys /work/build/
make -s -C /src/packaging/install module BUILD=/work/build CC=gcc >/dev/null
make -s -C /src/packaging/install install BUILD=/work/build CC=gcc >/dev/null
# The RHEL family: logins through authselect, the module in /usr/lib64.
rhel=0
case " ${ID_LIKE:-} $ID " in *" rhel "* | *" fedora "* | *" amzn "*) rhel=1 ;; esac
libdir=/usr/lib64
[ $rhel = 1 ] || libdir=/usr/lib/$(gcc -print-multiarch)
check "installed where C4 puts it" test -x /usr/sbin/bunkhoused -a -x /usr/libexec/bunkhouse/authorized-keys \
	-a -f "$libdir/libnss_bunkhouse.so.2"

cp /etc/nsswitch.conf /root/nsswitch.before
# The PAM files, as each resolves, and authselect's state.
pam_state() {
	for f in /etc/pam.d/*; do printf '%s -> %s %s\n' "$f" "$(readlink "$f")" "$(sha256sum <"$f" | cut -c1-16)"; done
	if [ $rhel = 1 ]; then authselect current --raw 2>&1 || true; fi
}
pam_state >/root/pam.before
[ $rhel = 0 ] || echo "  (authselect before enrolling: $(authselect current --raw 2>&1 | head -1))"
# A local sub-ID range of the host's own, which the agent leaves as it is.
echo 'subidlocal:100000:65536' >>/etc/subuid
echo 'subidlocal:100000:65536' >>/etc/subgid
# A directory where a shared folder's mount would be, with nothing mounted,
# and two roots of shared folders; /shared comes after the service starts.
mkdir -p /mnt/nas /data /scratch
cp /etc/subuid /root/subuid.before
cp /etc/subgid /root/subgid.before
ls /etc/ssh/sshd_config.d/ >/root/dropins.before
root_cfg() { sshd -T -C user=root,host=127.0.0.1,addr=127.0.0.1; }
# Where a socket starts sshd (Ubuntu 24.04), /run/sshd, without which sshd
# checks nothing, exists only once ssh.service has run. It is made for the
# baseline here and taken away again, so that enroll meets it missing.
made_run=0
if [ ! -d /run/sshd ]; then mkdir /run/sshd; made_run=1; fi
root_cfg >/root/root.before
if [ $made_run = 1 ]; then rmdir /run/sshd; echo "  (no /run/sshd before enrolling)"; fi

# A local directory of bundles, readable by the service.
B=/srv/bundles
mkdir -p $B
E2E_DIR=$B /src/dist/install/e2e.test -test.run 'TestBundles/first' >/dev/null
anchor=$(cat $B/anchor)

# Enroll without waiting: the host is set up and waits for an admin.
set +e
bunkhoused enroll -anchor "$anchor" -bundle $B/bundle.json -name dev-2 -tags tag:dev -kind delegated -wait 0 >/root/enroll1.out 2>&1
code=$?
set -e
if [ $code = 3 ]; then pass "enroll waits for an admin (status 3)"; else
	bad "enroll exited with $code"; cat /root/enroll1.out
fi
sed 's/^/       /' /root/enroll1.out
check "the agent's service is active" systemctl is-active bunkhoused.service
sandboxed() { # the service has its own mount namespace, in which /usr and /root are read-only
	pid=$(systemctl show -p MainPID --value bunkhoused.service)
	[ "$(readlink /proc/1/ns/mnt)" != "$(readlink /proc/$pid/ns/mnt)" ] &&
		! nsenter -t "$pid" -m touch /usr/bunkhouse-probe 2>/dev/null &&
		! nsenter -t "$pid" -m touch /root/bunkhouse-probe 2>/dev/null &&
		nsenter -t "$pid" -m test -r /root
}
check "the service runs in its sandbox, with /usr and /root read-only to it" sandboxed
check "the service is enabled" systemctl is-enabled bunkhoused.service
check "nsswitch.conf lists the module after files" grep -Eq '^passwd:[[:space:]]+(sss )?files bunkhouse' /etc/nsswitch.conf
if [ $rhel = 1 ]; then
	check "authselect selects custom/bunkhouse" sh -c 'authselect current --raw | grep -q "^custom/bunkhouse"'
	check "authselect check passes" authselect check
	check "system-auth and password-auth run the session hook" sh -c \
		'grep -q "pam_exec.so.*bunkhoused" /etc/pam.d/system-auth && grep -q "pam_exec.so.*bunkhoused" /etc/pam.d/password-auth'
fi
check "the drop-in is there" test -f /etc/ssh/sshd_config.d/00-bunkhouse.conf
check "sshd -T: a managed name gets the key lookup" sh -c \
	'sshd -T -C user=sarah,host=10.1.2.3,addr=10.1.2.3 | grep -qx "authorizedkeyscommand /usr/libexec/bunkhouse/authorized-keys %u %U"'
check "sshd -T: a managed name gets publickey only" sh -c \
	'sshd -T -C user=sarah,host=10.1.2.3,addr=10.1.2.3 | grep -qx "authenticationmethods publickey"'
root_cfg >/root/root.after
check "sshd -T: root's configuration is unchanged" cmp /root/root.before /root/root.after

# The host key and the age recipient, from the entry enroll printed.
host_key=$(sed -n 's/^    host_key: "\(.*\)"$/\1/p' /root/enroll1.out)
age_recipient=$(sed -n 's/^    age_recipient: \(.*\)$/\1/p' /root/enroll1.out)

# An admin lists the host; sarah's key is one made here, to log in with.
ssh-keygen -q -t ed25519 -N '' -f /root/sarah-key
E2E_DIR=$B E2E_HOST_KEY="$host_key" E2E_AGE_RECIPIENT="$age_recipient" E2E_SARAH_KEY="$(cat /root/sarah-key.pub)" \
	/src/dist/install/e2e.test -test.run 'TestBundles/listed' >/dev/null
set +e
bunkhoused enroll -anchor "$anchor" -bundle $B/bundle.json -name dev-2 -tags tag:dev -kind delegated -wait 2m -retry 2s >/root/enroll2.out 2>&1
code=$?
set -e
if [ $code = 0 ]; then pass "enroll sees the listing and serves it (status 0)"; else
	bad "enroll exited with $code"; cat /root/enroll2.out
fi

out=$(getent passwd sarah) && pass "getent passwd sarah: $out" || bad "getent passwd sarah"
out=$(id sarah) && pass "id sarah: $out" || bad "id sarah"
out=$(runuser -u _bunkhouse-keys -- /usr/libexec/bunkhouse/authorized-keys sarah 10042) &&
	[ "$out" = "$(cut -d' ' -f1,2 /root/sarah-key.pub)" ] &&
	pass "key lookup for sarah: ${out:0:40}..." || { bad "key lookup for sarah: $out"; journalctl -u bunkhoused --no-pager -o cat | tail -60; }
out=$(timeout 30 ssh -i /root/sarah-key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	sarah@127.0.0.1 'id -un; pwd' 2>/root/ssh.err | tr '\n' ' ') &&
	[ "$out" = "sarah /home/sarah " ] && pass "ssh sarah@127.0.0.1 with her policy key: $out" ||
	{ bad "ssh as sarah: $out"; tail -5 /root/ssh.err; }
# Per-person limits (C3): the tag dev sets 2G, 1.5 CPUs and 512 tasks.
# sarah's slice holds them while she is logged in, and so does sudo from
# her session. A drop-in taken away under a running session comes back at
# the next tick. Up to systemd 255 the reload changes the running slice
# both times; from 256 a running slice keeps what it started with.
printf '%s\n' "# Written by the Bunkhouse agent: the per-person limits of this host's tags." \
	'[Slice]' MemoryMax=2147483648 CPUQuota=150% TasksMax=512 >/root/limits.want
limits=/etc/systemd/system/user-10042.slice.d/50-bunkhouse.conf
check "limits: sarah's drop-in" cmp /root/limits.want $limits
check "limits: priya and tim have theirs" test -f /etc/systemd/system/user-10007.slice.d/50-bunkhouse.conf \
	-a -f /etc/systemd/system/user-10001.slice.d/50-bunkhouse.conf
cg=/sys/fs/cgroup/user.slice/user-10042.slice
out=$(login /root/sarah-key sarah \
	"systemctl show user-10042.slice -p MemoryMax -p CPUQuotaPerSecUSec -p TasksMax | sort | tr '\n' ' '; cat $cg/memory.max $cg/pids.max | tr '\n' ' '" || true)
[ "$out" = "CPUQuotaPerSecUSec=1.500000s MemoryMax=2147483648 TasksMax=512 2147483648 512 " ] &&
	pass "limits: sarah's slice in her session: $out" || bad "limits: sarah's slice in her session: $out"
out=$(login /root/sarah-key sarah 'sudo -n cat /proc/self/cgroup' || true)
case $out in */user.slice/user-10042.slice/session-*.scope) pass "limits: sudo from her session stays in her slice: $out" ;;
*) bad "limits: sudo from her session: $out" ;; esac
login_timeout=60 login /root/sarah-key sarah 'sleep 45' &
held=$!
sleep 3
systemd_version=$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
rm $limits
systemctl daemon-reload
out=$(cat $cg/memory.max)
if [ "$systemd_version" -lt 256 ]; then
	[ "$out" = max ] && pass "limits: systemd $systemd_version, without the drop-in her running slice has memory.max $out" ||
		bad "limits: systemd $systemd_version, without the drop-in: $out"
else
	[ "$out" = 2147483648 ] && pass "limits: systemd $systemd_version, her running slice keeps memory.max $out" ||
		bad "limits: systemd $systemd_version, without the drop-in: $out"
fi
check "limits: bunkhoused tick" bunkhoused tick
check "limits: the tick writes it again" cmp /root/limits.want $limits
out=$(cat $cg/memory.max $cg/pids.max | tr '\n' ' ')
[ "$out" = "2147483648 512 " ] && pass "limits: her running session is held: $out" || bad "limits: after the tick: $out"
kill $held 2>/dev/null || true
wait $held 2>/dev/null || true

# Sub-IDs: sarah's block follows the host's own lines in both files, and
# newuidmap, run as sarah, allows her that block and no other. This
# container maps only 65,536 IDs, so the kernel then refuses the write
# itself ("write to uid_map failed"); "not allowed" is newuidmap's own
# refusal, from /etc/subuid.
for f in subuid subgid; do
	check "sub-IDs: /etc/$f starts with its local lines, as they were" sh -c \
		"cmp -n \$(stat -c %s /root/$f.before) /root/$f.before /etc/$f"
	check "sub-IDs: /etc/$f then has sarah's block" grep -qx sarah:1881800704:65536 /etc/$f
	check "sub-IDs: /etc/$f has nothing else after them but blocks of the pool" sh -c \
		"tail -c +\$((\$(stat -c %s /root/$f.before) + 1)) /etc/$f | grep -vqE '^[a-z_][a-z0-9_-]*:[0-9]{10}:65536\$' && exit 1 || exit 0"
done
map_as_sarah() { # map_as_sarah START: newuidmap for a new user namespace of sarah's
	login /root/sarah-key sarah "unshare --user sleep 20 & pid=\$!; sleep 1; newuidmap \$pid 0 $1 1 2>&1; kill \$pid"
}
out=$(map_as_sarah 1881800704 || true)
case $out in *"not allowed"*) bad "newuidmap refuses sarah her own block: $out" ;;
*) pass "newuidmap allows sarah her block: ${out:-mapped}" ;; esac
out=$(map_as_sarah 1879506944 || true)
case $out in *"not allowed"*) pass "newuidmap refuses sarah priya's block" ;;
*) bad "newuidmap allows sarah another block: $out" ;; esac
mkdir -p /home/sarah/.ssh && ssh-keygen -q -t ed25519 -N '' -f /root/planted && cp /root/planted.pub /home/sarah/.ssh/authorized_keys
if timeout 30 ssh -i /root/planted -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	sarah@127.0.0.1 true 2>/dev/null; then bad "a key in sarah's own authorized_keys logs in"; else
	pass "a key in sarah's own authorized_keys is refused (R13)"; fi
rm -rf /home/sarah/.ssh

# Shared folders (C3): /srv/ml-research is made for ml-research, priya and
# sarah, read-only for oncall, tim. Each works with umask 022 and the other
# can still edit what they made; tim reads and cannot write; nobody else
# enters. /mnt/nas is a directory and no mount, so nothing is made in it.
run_as() { runuser -u "$1" -- sh -c "cd / && umask 022 && $2"; }
check "shared folder: root:ml-research, mode 2770, with an ACL" sh -c \
	'[ "$(stat -c %U:%G:%a /srv/ml-research)" = root:ml-research:2770 ] && ls -ld /srv/ml-research | grep -q "^drwxrws---+"'
check "shared folder: priya makes a file and a directory" run_as priya \
	'echo one >/srv/ml-research/notes && mkdir /srv/ml-research/runs && echo a >/srv/ml-research/runs/a'
check "shared folder: sarah edits priya's file, and in her directory" run_as sarah \
	'echo two >>/srv/ml-research/notes && echo b >>/srv/ml-research/runs/a && echo c >/srv/ml-research/runs/c'
check "shared folder: priya edits sarah's file" run_as priya 'echo d >>/srv/ml-research/runs/c'
check "shared folder: what they made is ml-research's and group-writable" sh -c \
	'[ "$(stat -c %G /srv/ml-research/notes /srv/ml-research/runs | sort -u)" = ml-research ] &&
	 ls -ld /srv/ml-research/notes | grep -q "^-rw-rw----+" && ls -ld /srv/ml-research/runs | grep -q "^drwxrws---+"'
check "shared folder: tim, read-only, reads it" run_as tim 'cat /srv/ml-research/notes /srv/ml-research/runs/c >/dev/null'
refused "shared folder: tim cannot change a file in it" run_as tim 'echo e >>/srv/ml-research/notes'
refused "shared folder: tim cannot make a file in it" run_as tim 'touch /srv/ml-research/t'
refused "shared folder: nobody else enters it" runuser -u nobody -- ls /srv/ml-research
refused "shared folder: nothing is made under /mnt/nas, which is no mount" test -e /mnt/nas/ml
check "shared folder: that is reported" sh -c 'journalctl -u bunkhoused.service -o cat | grep -q "shared folder is left alone.*/mnt/nas"'

# The service writes under /run: an account's view, taken away, comes back.
check "sarah's view is in /run/bunkhouse/accounts" test -f /run/bunkhouse/accounts/sarah.json
rm -f /run/bunkhouse/accounts/sarah.json
check "the service writes sarah's view in /run/bunkhouse/accounts again" sh -c \
	'bunkhoused tick && test -f /run/bunkhouse/accounts/sarah.json'

# Shared folders the running service keeps. Enroll, which runs outside the
# service's sandbox, made the two above; a bundle now adds three more, and
# the service makes and mends them itself (C3, "Shared folders").
folder_set() { [ "$(stat -c %U:%G:%a "$1")" = root:ml-research:2770 ] && ls -ld "$1" | grep -q "^drwxrws---+"; }
E2E_DIR=$B E2E_SERIAL=9 E2E_HOST_KEY="$host_key" E2E_AGE_RECIPIENT="$age_recipient" E2E_SARAH_KEY="$(cat /root/sarah-key.pub)" \
	/src/dist/install/e2e.test -test.run 'TestBundles/folders' >/dev/null
check "service's folders: bunkhoused tick takes the bundle with three more" bunkhoused tick
for d in /data/ml-research /scratch/ml-research; do
	check "service's folders: it makes $d root:ml-research, mode 2770, with an ACL" folder_set $d
done
check "service's folders: /shared/ml-research, with no /shared, is reported" sh -c \
	'journalctl -u bunkhoused.service -o cat | grep -q "shared folder is left alone.*/shared"'
check "service's folders: chmod 0770 by hand" chmod 0770 /srv/ml-research /scratch/ml-research
check "service's folders: bunkhoused tick after a chmod 0770" bunkhoused tick
for d in /srv/ml-research /scratch/ml-research; do
	check "service's folders: it sets $d back to 2770" folder_set $d
done
# A root made after the service started is read-only to it until it starts
# again.
mkdir /shared
refused "service's folders: a tick fails while /shared is newer than the service" bunkhoused tick
refused "service's folders: so /shared/ml-research is not made" test -e /shared/ml-research
check "service's folders: systemctl restart bunkhoused" systemctl restart bunkhoused.service
check "service's folders: bunkhoused tick after the restart" bunkhoused tick
check "service's folders: it makes /shared/ml-research" folder_set /shared/ml-research

# C3, condition 7, after enrollment: a file that sshd reads before the
# drop-in opens a way around the key lookup. The agent sees it at its next
# reconcile, though its own drop-in is unchanged, and publishes no keys.
journal_has() { journalctl -u bunkhoused.service -o cat | grep -q "$1"; }
printf 'Match User sarah\n\tAuthorizedKeysFile .ssh/authorized_keys\n' >/etc/ssh/sshd_config.d/00-aaa.conf
check "condition 7: bunkhoused tick" bunkhoused tick
check "condition 7: no keys are published" sh -c '! test -e /var/lib/bunkhouse/keys/sarah'
check "condition 7: the key lookup gives sarah no key" sh -c "[ -z \"\$(runuser -u _bunkhouse-keys -- /usr/libexec/bunkhouse/authorized-keys sarah 10042)\" ]"
check "condition 7: sarah still resolves" getent passwd sarah
check "condition 7: reported with the fix" journal_has "condition 7.*Fix:"
rm /etc/ssh/sshd_config.d/00-aaa.conf
check "condition 7 closed: bunkhoused tick" bunkhoused tick
check "condition 7 closed: the key lookup gives sarah her key again" sh -c '[ "$(runuser -u _bunkhouse-keys -- /usr/libexec/bunkhouse/authorized-keys sarah 10042)" = "$(cut -d" " -f1,2 /root/sarah-key.pub)" ]'

# C3, condition 3, after enrollment: a sudo rule of the host's own for a
# managed account. The account is not served until the rule is gone.
printf 'sarah ALL=(ALL) NOPASSWD: ALL\n' >/etc/sudoers.d/zz-local
chmod 0440 /etc/sudoers.d/zz-local
check "condition 3: bunkhoused tick" bunkhoused tick
check "condition 3: sarah is a locked entry" sh -c 'getent passwd sarah | grep -q ":/usr/sbin/nologin$"'
check "condition 3: the key lookup gives sarah no key" sh -c '[ -z "$(runuser -u _bunkhouse-keys -- /usr/libexec/bunkhouse/authorized-keys sarah 10042)" ]'
check "condition 3: reported with the fix" journal_has "condition 3.*Fix:"
check "condition 3: status names sarah, why and the fix" sh -c \
	'bunkhouse status --host | grep -A1 "^  account sarah (10042): not served: sudo on this host grants it" | grep -q "^    To fix: remove that rule"'
check "condition 3: root still uses sudo" sudo -n true
rm /etc/sudoers.d/zz-local
check "condition 3 closed: bunkhoused tick" bunkhoused tick
check "condition 3 closed: sarah is served again" sh -c '! getent passwd sarah | grep -q ":/usr/sbin/nologin$"'
check "condition 3 closed: status no longer names sarah" sh -c '! bunkhouse status --host | grep -q "account sarah"'
check "condition 3 closed: the key lookup gives sarah her key again" sh -c '[ -n "$(runuser -u _bunkhouse-keys -- /usr/libexec/bunkhouse/authorized-keys sarah 10042)" ]'

# Enrolling again changes nothing.
snap() { find /etc/bunkhouse /etc/ssh/sshd_config.d /etc/nsswitch.conf /etc/nsswitch.conf.bunkhouse-orig \
	/etc/systemd/system/bunkhoused.service /etc/passwd /etc/group /etc/subuid /etc/subgid -type f -exec sha256sum {} + | sort; }
snap >/root/snap.before
bunkhoused enroll -anchor "$anchor" -bundle $B/bundle.json -name dev-2 -tags tag:dev -kind delegated -wait 0 >/root/enroll3.out 2>&1 &&
	pass "a third enroll exits 0" || { bad "a third enroll"; cat /root/enroll3.out; }
snap >/root/snap.after
check "a third enroll changes no file" cmp /root/snap.before /root/snap.after

# Unenroll puts the host back.
bunkhoused unenroll >/root/unenroll.out 2>&1 && pass "unenroll exits 0" || { bad "unenroll"; cat /root/unenroll.out; }
sed 's/^/       /' /root/unenroll.out
check "sarah no longer resolves" sh -c '! getent passwd sarah'
check "/etc/subuid is as it was, its local line included" cmp /root/subuid.before /etc/subuid
check "/etc/subgid is as it was, its local line included" cmp /root/subgid.before /etc/subgid
check "nsswitch.conf is as it was" cmp /root/nsswitch.before /etc/nsswitch.conf
pam_state >/root/pam.after
check "the PAM files and authselect are as they were" diff /root/pam.before /root/pam.after
ls /etc/ssh/sshd_config.d/ >/root/dropins.after
check "the drop-ins are as they were" cmp /root/dropins.before /root/dropins.after
root_cfg >/root/root.after
check "root's sshd configuration is as it was" cmp /root/root.before /root/root.after
check "the service is gone" sh -c '! systemctl is-enabled bunkhoused.service'
check "no _bunkhouse-keys account" sh -c '! getent passwd _bunkhouse-keys'
check "no /etc/bunkhouse or /var/lib/bunkhouse" sh -c '! test -e /etc/bunkhouse -o -e /var/lib/bunkhouse'
check "no per-person limits are left" sh -c '! ls -d /etc/systemd/system/user-*.slice.d 2>/dev/null | grep -q .'
check "unenroll says so" grep -q "Removed the per-person limits of 3 accounts" /root/unenroll.out
check "sarah's home is left" test -d /home/sarah
check "the shared folder is left, with its files" test -f /srv/ml-research/runs/c

summary
