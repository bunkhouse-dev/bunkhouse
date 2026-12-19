#!/bin/bash
# Runs inside a throwaway container (container-test-migrate.sh), as root:
# seeds local accounts as a machine people already use would have them,
# then runs bunkhouse migrate scan from /src/dist/migrate-test over real
# ssh to this machine, with --local, and against a machine that cannot be
# reached, compared with the access fixture's policy (sarah is 10002,
# ml-research 40101). Then it checks the reports, and that every file of
# the machine is byte for byte as it was, with the same owner, mode and
# change time: the scan changed nothing. sshd's own login records are left
# out of that comparison.
set -eu
. "$(dirname "$0")/container-lib.sh"
. /etc/os-release
echo "   $PRETTY_NAME"

if command -v apt-get >/dev/null; then
	apt-get update -qq >/dev/null
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server openssh-client sudo >/dev/null 2>&1
	admins=sudo
	sshd_options=
else
	# diffutils is the harness's, for diff; the scan does not use it.
	dnf install -y -q openssh-server openssh-clients sudo diffutils >/dev/null 2>&1
	admins=wheel
	# The RHEL family's PAM account check refuses every login in a
	# rootless container, so sshd runs without PAM there.
	sshd_options="-o UsePAM=no"
fi
B=/src/dist/migrate-test/bunkhouse
H=/harness
mkdir -p $H

# The machine as people left it. sarah, who is 10002 in the policy, has a
# local account with a password and files under /data, some of them on
# another file system. ubuntu, a cloud image's account, has two keys and
# sudo. lou's UID is in Bunkhouse's range, and his sub-IDs are in its pool.
# docker lists priya, who has no account here, and ml-research is a local
# group with a managed group's name.
id ubuntu >/dev/null 2>&1 || useradd -m -u 1000 -s /bin/bash ubuntu
usermod -aG $admins ubuntu
echo 'ubuntu ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/90-cloud-init-users
chmod 0440 /etc/sudoers.d/90-cloud-init-users
mkdir -p /home/ubuntu/.ssh
ssh-keygen -q -t ed25519 -N '' -f $H/one
ssh-keygen -q -t ed25519 -N '' -f $H/two
cat $H/one.pub $H/two.pub >/home/ubuntu/.ssh/authorized_keys
useradd -m -u 1001 -s /bin/bash sarah
echo 'sarah:a-made-up-password-1' | chpasswd
mkdir -p /data/sarah
head -c 1000 /dev/zero >/data/sarah/a
head -c 2000 /dev/zero >/data/sarah/b
head -c 3000 /dev/zero >/data/sarah/c
chown -R sarah:sarah /data/sarah
for i in 1 2 3 4 5; do echo "$i" >/data/other/$i; done
chown sarah:sarah /data/other/*
useradd -m -u 20000 -s /bin/bash lou
echo 'lou:1879048192:65536' >>/etc/subuid
echo 'docker:x:1500:priya' >>/etc/group
groupadd -g 1600 ml-research
cp -r /src/internal/policy/testdata/access $H/policy

# root logs in with its own key, as an admin's laptop would.
ssh-keygen -q -t ed25519 -N '' -f $H/id
mkdir -p /root/.ssh
cat $H/id.pub >>/root/.ssh/authorized_keys
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
/usr/sbin/sshd $sshd_options
for _ in $(seq 1 50); do ssh-keyscan -T 2 127.0.0.1 >$H/known_hosts 2>/dev/null && [ -s $H/known_hosts ] && break; sleep 0.2; done
cat >/root/.ssh/config <<EOF
Host 127.0.0.1
	IdentityFile $H/id
	UserKnownHostsFile $H/known_hosts
	StrictHostKeyChecking yes
	BatchMode yes
EOF
# A first login, as the admin's own would have been long before: Ubuntu's
# PAM writes ~/.cache/motd.legal-displayed at a user's first ssh login,
# which is sshd's doing and not the scan's.
ssh root@127.0.0.1 true

# Every file but /proc, /sys, /dev, /run, the harness and sshd's login
# records: path, mode, owner, group, size, change time and content.
manifest() {
	find / /data/other -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path $H -o -path /src \
		-o -path /var/log/wtmp -o -path /var/log/btmp -o -path /var/log/lastlog -o -path /var/lib/lastlog \) -prune \
		-o -printf '%p %m %U %G %s %C@ %l\n' | sort
	find / /data/other -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path $H -o -path /src \
		-o -path /var/log/wtmp -o -path /var/log/btmp -o -path /var/log/lastlog -o -path /var/lib/lastlog \) -prune \
		-o -type f -print0 | sort -z | xargs -0 sha256sum
}
manifest >$H/before

# The scans. Their output goes to the harness, and nothing is checked
# until the machine has been read again.
set +e
$B migrate scan --ssh root@127.0.0.1 --dir $H/policy --path /data --path /home >$H/ssh.out 2>$H/ssh.err
echo $? >$H/ssh.code
$B migrate scan --ssh root@127.0.0.1 --dir $H/policy --path /data --json >$H/json.out 2>$H/json.err
echo $? >$H/json.code
$B migrate scan --local --dir $H/policy --path /data >$H/local.out 2>$H/local.err
echo $? >$H/local.code
$B migrate scan --ssh root@no-such-machine.invalid --ssh root@127.0.0.1 --dir $H/policy --path /data >$H/gone.out 2>$H/gone.err
echo $? >$H/gone.code
set -e
manifest >$H/after

check "the scan changed no file on the machine" diff $H/before $H/after
said() { # said LABEL FILE TEXT: FILE holds the line TEXT
	check "$1" grep -qF -- "$3" "$2"
}
check "over ssh, it exits 0 with findings" test "$(cat $H/ssh.code)" = 0
said "  sarah clashes" $H/ssh.out "    sarah (person): local UID 1001, Bunkhouse UID 10002, "
said "  and what that means for her" $H/ssh.out "sarah keeps the local account here, and Bunkhouse does not serve sarah on this machine"
said "  lou's UID is in Bunkhouse's range" $H/ssh.out "    UID 20000 (lou): "
said "  his sub-IDs overlap Bunkhouse's pool" $H/ssh.out "    lou in /etc/subuid: 1879048192-1879113727"
said "  docker lists priya" $H/ssh.out "    docker (GID 1500) lists priya"
said "  the local ml-research" $H/ssh.out "    ml-research: local GID 1600, the policy's group has GID 40101"
said "  ubuntu has two keys and sudo" $H/ssh.out "    ubuntu (UID 1000): 2 authorized keys, sudo ("
said "  from cloud-init's sudoers file" $H/ssh.out "/etc/sudoers.d/90-cloud-init-users"
said "  and from $admins" $H/ssh.out "group $admins)"
said "  root has its key" $H/ssh.out "    root (UID 0): 1 authorized key"
said "  the system" $H/ssh.out "$PRETTY_NAME"
said "  Bunkhouse is not installed" $H/ssh.out ". Bunkhouse is not installed."
said "  it says nothing was changed" $H/ssh.out "Nothing was changed."
check "--json exits 0" test "$(cat $H/json.code)" = 0
said "  sarah's local UID" $H/json.out '"local_uid": 1001,'
said "  her 4 files" $H/json.out '"files": 4,'
said "  the UID Bunkhouse will use" $H/json.out '"policy_uid": 10002,'
check "--local exits 0" test "$(cat $H/local.code)" = 0
said "  sarah's files under /data, none on the other file system" $H/local.out "    sarah (person): local UID 1001, Bunkhouse UID 10002, 4 files"
check "  with the same findings as over ssh" sh -c "grep -F -e 'sarah (person)' -e 'lists priya' -e 'ubuntu (UID 1000)' $H/local.out | wc -l | grep -qx 3"
check "a machine that cannot be reached exits 1" test "$(cat $H/gone.code)" = 1
said "  saying so" $H/gone.out "root@no-such-machine.invalid could not be scanned: "
said "  and the other is still reported" $H/gone.out "Summary: 1 machine scanned, 1 not;"
if [ $fails != 0 ]; then
	for f in ssh local gone; do echo "   --- $f"; sed 's/^/   /' $H/$f.out $H/$f.err | head -60; done
	diff $H/before $H/after | head -20
fi
summary
