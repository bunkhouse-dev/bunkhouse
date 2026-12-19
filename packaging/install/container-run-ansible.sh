#!/bin/bash
# Runs inside a throwaway container that boots systemd
# (container-test-ansible.sh), as root, with ansible-core installed: runs
# the role bunkhouse_agent against this container, connection local, with
# the package and the signed SHA256SUMS in /src/dist/ansible-test/out.
# Checks that a tampered package and a SHA256SUMS signed by another key are
# refused; that the role installs and enrolls and prints the entry; that a
# second run changes nothing; that other tags and another kind are refused
# and change nothing; that state absent removes the package, which
# unenrolls. Also checks that Ansible reads the inventory that bunkhouse
# ansible inventory prints, from its test's expected output.
set -eu
. "$(dirname "$0")/container-lib.sh"

. /etc/os-release
echo "== $PRETTY_NAME, the Ansible role ($(ansible --version | head -1))"
t=/src/dist/ansible-test
rhel=0
case " ${ID_LIKE:-} $ID " in *" rhel "* | *" fedora "* | *" amzn "*) rhel=1 ;; esac
if [ $rhel = 1 ]; then
	pkg=bunkhouse-$(uname -m).rpm
	installed() { rpm -q bunkhouse; }
else
	pkg=bunkhouse-$(dpkg --print-architecture).deb
	installed() { dpkg-query -W -f='${db:Status-Status}' bunkhouse | grep -qx installed; }
fi
export ANSIBLE_ROLES_PATH=/src/packaging/ansible/roles ANSIBLE_NOCOLOR=1 ANSIBLE_RETRY_FILES_ENABLED=0 \
	ANSIBLE_LOCALHOST_WARNING=0 ANSIBLE_INVENTORY_UNPARSED_WARNING=0

# said LABEL PATTERN: the output of the last check or refused that printed
# something holds PATTERN. A said prints nothing, so several in a row look
# at the same output.
said() {
	if [ -s /tmp/check.out ]; then cp /tmp/check.out /root/said.out; fi
	check "$1" grep -q -- "$2" /root/said.out
}

# recap N: the last play's recap says changed=N and failed=0, or with
# FAILED=1 set, failed=1.
recap() {
	grep -Eq "^localhost +: ok=[0-9]+ +changed=$1 +unreachable=0 +failed=${FAILED:-0} " /root/last.out
}

# flip FILE: changes one byte in the middle of FILE.
flip() {
	local size
	size=$(stat -c %s "$1")
	printf '\001' | dd of="$1" bs=1 seek=$((size / 2)) conv=notrunc status=none
}

w=/root/ansible
mkdir -p $w
cp -r $t/out $w/good
cp -r $t/out $w/bad-pkg && flip $w/bad-pkg/$pkg
ssh-keygen -q -t ed25519 -N '' -f $w/other-key
echo "bunkhouse_allowed_signers: 'bunkhouse-release namespaces=\"bunkhouse-release\" $(cut -d' ' -f1,2 $w/other-key.pub)'" >$w/other-signers.yml

B=/srv/bundles
mkdir -p $B
E2E_DIR=$B $t/e2e.test -test.run 'TestBundles/first' >/dev/null
anchor=$(cat $B/anchor)

cat >$w/site.yml <<'EOF'
- hosts: localhost
  connection: local
  gather_facts: false
  roles:
    - bunkhouse_agent
EOF
cat >$w/vars.yml <<EOF
bunkhouse_release_dir: $w/good
bunkhouse_allowed_signers: '$(cat $t/allowed_signers)'
bunkhouse_anchor: '$anchor'
bunkhouse_bundle: $B/bundle.json
bunkhouse_name: dev-2
bunkhouse_tags: [tag:dev]
bunkhouse_kind: delegated
EOF
# play ARGS: runs the playbook, keeping its output for recap.
play() {
	local s=0
	ansible-playbook -i localhost, "$w/site.yml" -e "@$w/vars.yml" "$@" >/root/last.out 2>&1 || s=$?
	cat /root/last.out
	return $s
}
fact=/etc/ansible/facts.d/bunkhouse.fact

# What decides logins, before anything is installed.
mkdir -p /run/sshd
logins() {
	cat /etc/nsswitch.conf
	ls -1A /etc/ssh/sshd_config.d /etc/sudoers.d /etc/pam.d
	cat /etc/passwd /etc/group
	if [ $rhel = 1 ]; then
		authselect current --raw 2>&1 || true
		for f in /etc/pam.d/*; do printf '%s -> %s %s\n' "$f" "$(readlink "$f")" "$(sha256sum <"$f" | cut -c1-16)"; done
	fi
}
logins >/root/logins.before

refused "a tampered package is refused" play -e bunkhouse_release_dir=$w/bad-pkg
said "  saying so" "is not the file SHA256SUMS lists"
refused "SHA256SUMS signed by another key is refused" play -e "@$w/other-signers.yml"
said "  saying so" "not signed by Bunkhouse's release key"
refused "  and nothing is installed" installed
refused "no kind is refused" play -e bunkhouse_kind=
said "  saying what the role needs" "bunkhouse_kind (protected or"

check "the role installs and enrolls" play
cp /tmp/check.out /root/run1.out
said "  and prints the entry" "host_key: "
check "  the package is installed" installed
check "  the machine is enrolled" test -f /etc/bunkhouse/agent.json
check "  the agent's service is running" systemctl is-active --quiet bunkhoused.service
check "  the record has the entry" python3 -c "
import json, sys
r = json.load(open('$fact'))
assert r['name'] == 'dev-2' and r['tags'] == ['tag:dev'] and r['kind'] == 'delegated', r
assert r['entry'].startswith('  dev-2:\n    host_key: '), r['entry']
open('/root/entry.txt', 'w').write(r['entry'] + '\n')
"

# An admin accepts the entry: the next bundle lists the machine.
host_key=$(entry_field host_key /root/entry.txt)
age_recipient=$(entry_field age_recipient /root/entry.txt)
ssh-keygen -q -t ed25519 -N '' -f /root/sarah-key
E2E_DIR=$B E2E_HOST_KEY="$host_key" E2E_AGE_RECIPIENT="$age_recipient" E2E_SARAH_KEY="$(cat /root/sarah-key.pub)" \
	$t/e2e.test -test.run 'TestBundles/listed' >/dev/null
check "once accepted, the agent serves the machine" bunkhoused enroll -anchor "$anchor" -bundle $B/bundle.json -name dev-2 -tags tag:dev -kind delegated -wait 2m -retry 2s
check "  sarah resolves" getent passwd sarah
out=$(login /root/sarah-key sarah 'id -un' 2>/dev/null) && [ "$out" = sarah ] && pass "  ssh as sarah with her policy key" || bad "ssh as sarah: $out"

check "a second run" play
check "  changes nothing" recap 0
refused "other tags are refused" play -e '{"bunkhouse_tags": ["tag:gpu"]}'
said "  saying so" "The role does not change tags"
FAILED=1 check "  and change nothing" recap 0
refused "another kind is refused" play -e bunkhouse_kind=protected
said "  saying so" "A machine keeps its kind for life"
FAILED=1 check "  and changes nothing" recap 0
check "new tags signed in the policy are recorded with bunkhouse_retag" play -e '{"bunkhouse_tags": ["dev", "tag:web"], "bunkhouse_retag": true}'
check "  one change" recap 1
check "  the record has them" python3 -c "import json; assert json.load(open('$fact'))['tags'] == ['tag:dev', 'tag:web']"
check "  and the next run changes nothing" play -e '{"bunkhouse_tags": ["tag:web", "tag:dev"]}'
check "  changes nothing" recap 0
check "  sarah still resolves" getent passwd sarah

check "state absent" play -e bunkhouse_state=absent
refused "  the package is gone" installed
check "  the machine is unenrolled" test ! -e /etc/bunkhouse/agent.json
check "  sarah no longer resolves" sh -c '! getent passwd sarah'
check "  sarah's home is left" test -d /home/sarah
check "  the record is gone" test ! -e $fact
logins >/root/logins.removed
check "  the host's logins are as they were" diff /root/logins.before /root/logins.removed
check "state absent again" play -e bunkhouse_state=absent
check "  changes nothing" recap 0

# The inventory: Ansible reads what bunkhouse ansible inventory prints, as
# its test expects it, through an inventory script.
cat >$w/inventory <<'EOF'
#!/bin/sh
case $1 in
--list) cat /src/internal/ansible/testdata/list.json ;;
*) echo '{}' ;;
esac
EOF
chmod 0755 $w/inventory
check "ansible-inventory reads the inventory" ansible-inventory -i $w/inventory --host gpu-4
said "  gpu-4 has the kind of its tags" '"bunkhouse_kind": "protected"'
said "  and its tags" '"inference"'
check "ansible lists the protected machines" ansible -i $w/inventory bunkhouse_protected --list-hosts
said "  gpu-3" "gpu-3"
said "  gpu-4" "gpu-4"
said "  inf-1" "inf-1"
check "  and not dev-1" sh -c '! grep -q dev-1 /root/said.out'
check "ansible lists a tag's machines" ansible -i $w/inventory inference --list-hosts
said "  gpu-4" "gpu-4"
check "  and not gpu-3" sh -c '! grep -q gpu-3 /root/said.out'

summary
