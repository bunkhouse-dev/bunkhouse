#!/bin/bash
# Runs on the laptop container of container-test-secrets.sh, as root: the
# secrets and dotfiles of PLAN.md section 7, and a secret handed to services
# (container-run-services.sh), with the real commands. The
# laptop has an account for each person, tim (an admin), sarah and priya,
# with their SSH keys and their working copy of the policy, which they push
# to a local Git repository; root here is the build job, which builds the
# accepted policy and publishes the bundle into the directory the hosts
# read. gpu-1 and gpu-2 are on the protected tag gpu, inf-1 on the
# admin-only tag inference, and dev-1, which only the part on service
# accounts uses, on the delegated tag dev. Each check looks at what a
# person sees (the commands' summaries and next steps, the error messages,
# the login notices) as well as at what the machines hold.
set -u
here=$(dirname "$0")
. "$here/container-lib.sh"

e2e=/src/dist/install/e2e.test
B=/srv/shared/bundles
# What the commands print, readable by the people too.
O=/srv/out
mkdir -p -m 755 $B $O

ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)
# on HOST COMMAND: runs COMMAND as root on HOST.
on() {
	local h=$1
	shift
	timeout 180 ssh "${ssh_opts[@]}" "root@$h" "$@"
}
# as PERSON COMMAND...: runs COMMAND on the laptop as PERSON, in their working
# copy of the policy.
as() {
	local p=$1
	shift
	runuser -u "$p" -- bash -c 'cd ~/policy 2>/dev/null || cd; exec "$@"' as "$@"
}
# login ACCOUNT HOST COMMAND: runs COMMAND over SSH as ACCOUNT, from the
# laptop account of its person: tim-admin logs in with tim's admin key.
login() {
	local acct=$1 h=$2
	shift 2
	timeout 60 runuser -u "${acct%-admin}" -- ssh "$acct@$h" "$@"
}
# shell ACCOUNT HOST INPUT: an interactive login shell over SSH, as a person
# gets with `ssh HOST`, with INPUT typed into it; its output.
shell() {
	printf '%s\nexit\n' "$3" | timeout 60 runuser -u "${1%-admin}" -- ssh -tt "$1@$2" 2>&1 | tr -d '\r'
}
# says LABEL FILE TEXT: passes when FILE holds the line part TEXT.
says() {
	if grep -qF -- "$3" "$2"; then pass "$1"; else
		bad "$1: no \"$3\" in"; sed 's/^/       /' "$2" | tail -25
	fi
}
# lacks LABEL FILE TEXT: passes when FILE does not hold TEXT.
lacks() {
	if grep -qF -- "$3" "$2"; then
		bad "$1: \"$3\" in"; sed 's/^/       /' "$2" | tail -25
	else pass "$1"; fi
}
# ran LABEL OUT COMMAND...: runs COMMAND with its output in OUT, and passes
# when it succeeds.
ran() {
	local label=$1 out=$2
	shift 2
	if "$@" >"$out" 2>&1; then pass "$label"; else
		bad "$label (status $?)"; sed 's/^/       /' "$out" | tail -25
	fi
}
# failed LABEL OUT COMMAND...: the same, passing when it fails.
failed() {
	local label=$1 out=$2
	shift 2
	if "$@" >"$out" 2>&1; then
		bad "$label: it succeeded"; sed 's/^/       /' "$out" | tail -25
	else pass "$label"; fi
}
# is LABEL WANT COMMAND...: passes when COMMAND prints WANT.
is() {
	local label=$1 want=$2 got
	shift 2
	got=$("$@" 2>&1)
	if [ "$got" = "$want" ]; then pass "$label: $want"; else bad "$label: \"$got\", want \"$want\""; fi
}
mode() { on "$1" "stat -c '%U:%G %a' $2 2>&1"; }
# eventually COMMAND...: the command passes within 20 seconds.
eventually() {
	for _ in $(seq 1 40); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 0.5
	done
	"$@"
}
# branch OUT: the branch a person's command pushed, from what it said.
branch() { sed -n 's/^Pushed the branch \([^:]*\): open a pull request.*/\1/p' "$1" | tail -1; }
# merge BRANCH: tim reviews and merges a branch someone pushed.
merge() {
	as tim git fetch -q origin && as tim git merge -q --no-edit "origin/$1" && as tim git push -q origin main
}
# publish [OPTIONS]: the build job builds the accepted policy and publishes
# it, and every enrolled host takes it.
enrolled=""
publish() {
	git -C /srv/build pull -q --ff-only origin main &&
		bunkhouse build --policy /srv/build --anchor "$anchor" --bundle-key-file /root/bundle-key --publish "dir:$B" "$@" >$O/build.out 2>&1 ||
		{ bad "bunkhouse build"; sed 's/^/       /' $O/build.out | tail -20; return 1; }
	tick
}
# tick: every enrolled host takes the published bundle.
tick() {
	local h
	for h in $enrolled; do
		on "$h" bunkhoused tick >"$O/tick-$h.out" 2>&1 || { bad "bunkhoused tick on $h"; tail -5 "$O/tick-$h.out"; }
	done
}
# log HOST: the agent's log there since the last call for HOST.
log() { on "$1" "journalctl -q -u bunkhoused --no-pager --cursor-file=/root/log.cursor"; }

. /etc/os-release
echo "== secrets and dotfiles, $PRETTY_NAME"

# ---------------------------------------------------------------------------
echo "-- the laptop, the organisation and the machines"
git config --system --add safe.directory '*'
git config --system init.defaultBranch main
groupadd team-laptop
mkdir -p /laptop
for p in tim sarah priya; do
	useradd -m -d /laptop/$p -s /bin/bash -G team-laptop $p
	as $p ssh-keygen -q -t ed25519 -N '' -C $p -f /laptop/$p/.ssh/id_ed25519
	as $p git config --global user.name "$p"
	as $p git config --global user.email "$p@example.invalid"
	cp /laptop/$p/.ssh/id_ed25519.pub $O/$p.pub
	printf 'Host *\n  BatchMode yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n  IdentityFile ~/.ssh/id_ed25519\n' >/laptop/$p/.ssh/config
done
as tim ssh-keygen -q -t ed25519 -N '' -C tim-admin -f /laptop/tim/.ssh/admin
echo '  IdentityFile ~/.ssh/admin' >>/laptop/tim/.ssh/config
(umask 077 && head -c 32 /dev/urandom | base64 >/root/bundle-key)
pubkey=$(bunkhouse build --print-public-key --bundle-key-file /root/bundle-key)
ran "tim: bunkhouse init --host git" $O/init.out as tim bunkhouse init --host git --no-starter-tag --dir /laptop/tim/policy \
	--admin tim=/laptop/tim/.ssh/id_ed25519.pub --key /laptop/tim/.ssh/id_ed25519 --name "Ana Okafor" \
	--bundle-key "build-1=$pubkey" --yes
anchor=$(grep -m1 '^bha1:' $O/init.out)
install -d -o tim -g team-laptop -m 2775 /srv/policy.git
as tim git init -q --bare --shared=group /srv/policy.git
as tim git remote add origin /srv/policy.git
as tim git push -q -u origin main
git clone -q /srv/policy.git /srv/build
ran "tim: bunkhouse person add sarah" $O/person.out \
	as tim bunkhouse person add sarah "Sarah Chen" --key /srv/out/sarah.pub --group ml-research
ran "tim: bunkhouse person add priya" $O/person.out \
	as tim bunkhouse person add priya "Priya Patel" --key /srv/out/priya.pub --group infra
# Groups, tags, tim's admin key and sarah's shell are edited by hand: no
# command writes them.
P=/laptop/tim/policy
sed -i 's/members: \[user:sarah\]/members: [user:sarah, user:tim]/; s/members: \[user:priya\]/members: [user:priya, user:tim]/' $P/groups.yaml
printf '  team:\n    gid: 40102\n    members: [user:priya, user:sarah, user:tim]\n' >>$P/groups.yaml
echo "gid 40102 team $(date -u +%F)" >>$P/retired-ids
mkdir -p $P/machines $P/people/admin-keys
printf 'schema: 1\nkind: protected\nlogin: [group:team]\nstanding_admins: [user:tim]\n' >$P/machines/gpu.yaml
printf 'schema: 1\nkind: protected\nadmin_only: true\nstanding_admins: [user:tim]\n' >$P/machines/inference.yaml
# A tag that no machine has yet.
printf 'schema: 1\nkind: protected\nstanding_admins: [user:tim]\n' >$P/machines/batch.yaml
cp /laptop/tim/.ssh/admin.pub $P/people/admin-keys/tim.pub
printf 'schema: 1\npeople:\n  sarah:\n    shell: /usr/bin/zsh\n' >$P/people/extras.yaml
chown -R tim: $P
as tim git add -A
as tim git commit -q -m "The tags gpu and inference, the group team, tim-admin, sarah's shell"
ran "tim: bunkhouse sign" $O/sign.out as tim bunkhouse sign --yes
for p in sarah priya; do
	as $p git clone -q /srv/policy.git /laptop/$p/policy
	ran "$p: bunkhouse sign --trust-anchor (the anchor tim gave out)" $O/trust.out as $p bunkhouse sign --trust-anchor "$anchor"
done
ran "the build job: bunkhouse build --first-publish" $O/build.out bash -c "git -C /srv/build pull -q --ff-only &&
	bunkhouse build --policy /srv/build --anchor '$anchor' --bundle-key-file /root/bundle-key --publish dir:$B --first-publish"

# enroll HOST TAG: the line bunkhouse machine add prints, run on HOST; the
# entry it printed is in $O/enroll-HOST.out.
enroll() {
	local h=$1 t=$2 line
	line=$(as tim bunkhouse machine add --tags "tag:$t" --name "$h" --bundle $B/bundle.json | sed -n 's/^  sudo bunkhoused enroll //p')
	# shellcheck disable=SC2086
	on "$h" bunkhoused enroll $line -wait 0 >"$O/enroll-$h.out" 2>&1
	is "$h: the line bunkhouse machine add prints enrolls it and waits for an admin (status 3)" 3 echo $?
}
# zsh's profile: /etc/zsh/zprofile on Debian and Ubuntu, /etc/zprofile on
# the RHEL family.
zp=$(on gpu-1 'if [ -d /etc/zsh ]; then echo /etc/zsh/zprofile; else echo /etc/zprofile; fi')
on gpu-1 cp $zp /root/zprofile.before
enroll gpu-1 gpu
enroll inf-1 inference
says "gpu-1: enroll says it added the line for zsh" $O/enroll-gpu-1.out \
	"Added a line to $zp so that zsh login shells read /etc/profile.d/bunkhouse.sh."
check "gpu-1: $zp has the line" on gpu-1 "grep -q 'emulate sh -c' $zp"
for h in gpu-1 inf-1; do
	ran "tim: bunkhouse machine accept $h" $O/accept-$h.out as tim bunkhouse machine accept --from "$O/enroll-$h.out" --yes
done
enrolled="gpu-1 inf-1"
publish
is "gpu-1: sarah's account" "sarah:*:10001:10001:Sarah Chen:/home/sarah:/usr/bin/zsh" on gpu-1 getent passwd sarah
is "inf-1, admin-only: no sarah, and tim-admin" "tim-admin" on inf-1 "getent passwd sarah tim-admin | cut -d: -f1"
ran "tim: bunkhouse secret key" $O/key-tim.out as tim bunkhouse secret key
says "tim's key: where it is, and that it is proposed" $O/key-tim.out "Proposed its public half in people/keys/tim.age"
ran "sarah: bunkhouse secret key" $O/key-sarah.out as sarah bunkhouse secret key
says "sarah's key: a file readable by her alone" $O/key-sarah.out "readable by you alone"
b=$(branch $O/key-sarah.out)
check "tim merges sarah's key ($b)" merge "$b"
check "the laptop key is a file 0600" test "$(stat -c %a /laptop/sarah/.config/bunkhouse/age/*.key)" = 600

# ---------------------------------------------------------------------------
echo "-- 1. a secret for a group, as an environment variable"
ran "tim: bunkhouse secret add hf-token --tags gpu --group ml-research --env HF_TOKEN, the value on stdin" $O/1.out \
	as tim bash -c 'echo hf-value-1 | bunkhouse secret add hf-token --tags gpu --group ml-research --env HF_TOKEN --yes'
says "1: the summary names the machines" $O/1.out "Machines: gpu-1 (tag:gpu)"
says "1: the summary names the readers" $O/1.out "Readers: root, and the group ml-research: sarah, tim"
says "1: the summary names the laptop keys" $O/1.out "Laptop keys: sarah, tim"
says "1: the summary names the variable" $O/1.out "Variable: HF_TOKEN, in the readers' login shells"
says "1: one flow: signed and written" $O/1.out "hf-token is signed and its value written."
says "1: what happens next" $O/1.out "The next build publishes it, and the machines pick it up within minutes."
lacks "1: the value is never shown" $O/1.out "hf-value-1"
publish
is "1: gpu-1 has /run/bunkhouse/secrets/hf-token" "root:ml-research 440" mode gpu-1 /run/bunkhouse/secrets/hf-token
is "1: the secrets directory" "root:root 711" mode gpu-1 /run/bunkhouse/secrets
is "1: inf-1 does not have it" "no" on inf-1 'test -e /run/bunkhouse/secrets/hf-token && echo yes || echo no'
is "1: sarah (in ml-research) reads it" "hf-value-1" login sarah gpu-1 cat /run/bunkhouse/secrets/hf-token
# zsh asks a new user to set it up when there is no ~/.zshrc.
login sarah gpu-1 touch .zshrc
shell sarah gpu-1 'echo "shell=$0 HF=$HF_TOKEN"' >$O/1-sarah.out
says "1: sarah's zsh login shell has HF_TOKEN" $O/1-sarah.out "shell=-zsh HF=hf-value-1"
shell tim gpu-1 'echo "shell=$0 HF=$HF_TOKEN"' >$O/1-tim.out
says "1: tim's bash login shell has HF_TOKEN" $O/1-tim.out "shell=-bash HF=hf-value-1"
is "1: ssh gpu-1 COMMAND is no login shell: no HF_TOKEN (decision 8)" "HF=" login sarah gpu-1 'echo HF=$HF_TOKEN'
failed "1: priya (not in ml-research) cannot read it" $O/1-priya.out login priya gpu-1 cat /run/bunkhouse/secrets/hf-token
says "1: priya is refused by the file's mode" $O/1-priya.out "Permission denied"
shell priya gpu-1 'echo "shell=$0 HF=[$HF_TOKEN]"' >$O/1-priya.out
says "1: priya's login shell has no HF_TOKEN" $O/1-priya.out "shell=-bash HF=[]"
ran "1: sarah: bunkhouse secret list on gpu-1" $O/1-list.out login sarah gpu-1 bunkhouse secret list
says "1: sarah's list: the path" $O/1-list.out "Path: /run/bunkhouse/secrets/hf-token"
says "1: sarah's list: she reads it" $O/1-list.out "You can read it."
says "1: sarah's list: the variable" $O/1-list.out "Variable: HF_TOKEN, in login shells"
ran "1: priya: bunkhouse secret list on gpu-1" $O/1-list.out login priya gpu-1 bunkhouse secret list
says "1: priya's list" $O/1-list.out "No secret on this machine is for priya."
# The hook prints nothing into a session without a terminal.
login sarah gpu-1 'printf "data\n" >~/scp-me'
check "1: scp from sarah's home works and brings exactly the file" sh -c \
	"runuser -u sarah -- scp -q sarah@gpu-1:scp-me /tmp/scp-got && test \"\$(cat /tmp/scp-got)\" = data"
is "1: sftp as sarah prints only the file list" "scp-me" sh -c "echo 'ls -1' | runuser -u sarah -- sftp -q -b - sarah@gpu-1 | grep -v '^sftp>'"
ran "1: tim: bunkhouse secret list on the laptop" $O/1-list.out as tim bunkhouse secret list
says "1: the laptop's list names the machines and readers" $O/1-list.out "gpu-1"

# ---------------------------------------------------------------------------
echo "-- 2. a root-only secret on the admin-only tag"
ran "tim: bunkhouse secret add models-deploy-key --tags inference" $O/2.out \
	as tim bash -c 'echo deploy-value-1 | bunkhouse secret add models-deploy-key --tags inference --yes'
says "2: the summary: root only" $O/2.out "Readers: root on those machines only"
says "2: the summary: inf-1 gains it" $O/2.out "Machines that gain it: inf-1"
ran "tim: bunkhouse secret add gpu-svc-key --tags gpu (root only)" $O/2b.out \
	as tim bash -c 'echo svc-value-1 | bunkhouse secret add gpu-svc-key --tags gpu --yes'
publish
is "2: inf-1 has models-deploy-key" "root:root 400" mode inf-1 /run/bunkhouse/secrets/models-deploy-key
is "2: tim-admin reads it with sudo" "deploy-value-1" login tim-admin inf-1 sudo -n cat /run/bunkhouse/secrets/models-deploy-key
failed "2: tim-admin cannot read it without sudo" $O/2-read.out login tim-admin inf-1 cat /run/bunkhouse/secrets/models-deploy-key
is "2: gpu-1 has gpu-svc-key" "root:root 400" mode gpu-1 /run/bunkhouse/secrets/gpu-svc-key
failed "2: nobody reads a root-only secret on a laptop" $O/2-get.out as tim bunkhouse secret get models-deploy-key
says "2: and the error says what to do" $O/2-get.out "nobody away from its machines can read"

# ---------------------------------------------------------------------------
echo "-- 3. a process that holds a group's GID ends before the group's secret arrives"
# A sleep's command line is "sleep 993" on Debian and "/usr/bin/coreutils
# --coreutils-prog-shebang=sleep /bin/sleep 993" on the RHEL family, whose
# coreutils is one program: the checks match both.
login priya gpu-1 'setsid nohup sg infra -c "exec sleep 993" </dev/null >/dev/null 2>&1 &'
check "3: priya's sleep 993 runs with the GID of infra" eventually on gpu-1 \
	'pid=$(pgrep -f "(^|/)sleep 993$") && grep -q "^Gid:.*40101" /proc/$pid/status'
sed -i 's/members: \[user:priya, user:tim\]/members: [user:tim]/' /laptop/tim/policy/groups.yaml
as tim git commit -q -a -m "priya leaves infra"
as tim git push -q origin main
publish
check "3: priya left infra; no secret of infra, so her sleep goes on" on gpu-1 'pgrep -f "(^|/)sleep 993$"'
ran "tim: bunkhouse secret add infra-token --tags gpu --group infra" $O/3.out \
	as tim bash -c 'echo infra-value-1 | bunkhouse secret add infra-token --tags gpu --group infra --yes'
says "3: the summary names the readers" $O/3.out "Readers: root, and the group infra: tim"
log gpu-1 >/dev/null
publish
check "3: priya's process with the GID is ended" eventually on gpu-1 '! pgrep -f "(^|/)sleep 993$"'
is "3: then infra-token is delivered" "root:infra 440" mode gpu-1 /run/bunkhouse/secrets/infra-token
log gpu-1 >$O/3-log.out
says "3: the agent says which process it ended" $O/3-log.out \
	"ending a process that holds a reader group's GID before the secret is delivered\" secret=infra-token gid=40101 pid="
says "3: and that it was priya's sleep" $O/3-log.out "uid=10002 process=sleep"

# ---------------------------------------------------------------------------
echo "-- 4. bunkhouse secret edit"
cat >/usr/local/bin/fake-editor <<'EOF'
#!/bin/sh
# An editor for the test: it records where the file is, and how it is kept,
# and puts the new value in.
{
	echo "file=$1"
	stat -c 'file=%a %U' "$1"
	stat -c 'dir=%a %U' "$(dirname "$1")"
	stat -f -c 'fs=%T' "$1"
} >/tmp/editor.seen
echo hf-value-2 >"$1"
EOF
chmod 755 /usr/local/bin/fake-editor
ran "4: tim: EDITOR=fake-editor bunkhouse secret edit hf-token" $O/4.out as tim env EDITOR=/usr/local/bin/fake-editor bunkhouse secret edit hf-token
says "4: the private file was 0600 and tim's" /tmp/editor.seen "file=600 tim"
says "4: in a directory 0700 of tim's" /tmp/editor.seen "dir=700 tim"
says "4: on tmpfs" /tmp/editor.seen "fs=tmpfs"
check "4: the private file is gone" test ! -e "$(sed -n 's/^file=\(\/.*\)/\1/p' /tmp/editor.seen)"
says "4: edit warns about the editor's own copies" $O/4.out "swap"
publish
is "4: gpu-1 has the new value" "hf-value-2" login sarah gpu-1 cat /run/bunkhouse/secrets/hf-token
is "4: tim reads it on the laptop" "hf-value-2" as tim bunkhouse secret get hf-token

# ---------------------------------------------------------------------------
echo "-- 5. revoke and grant a group"
(login sarah gpu-1 'sleep 611' >/dev/null 2>&1 &)
check "5: sarah has a session with sleep 611 on gpu-1" eventually on gpu-1 'pgrep -u sarah -f "(^|/)sleep 611$"'
ran "5: tim: bunkhouse secret revoke hf-token group:ml-research" $O/5.out \
	as tim bunkhouse secret revoke hf-token group:ml-research --yes
says "5: the summary: who loses it" $O/5.out "People who lose it: sarah, tim"
says "5: that their sessions end" $O/5.out "Their sessions on gpu-1 end when that machine applies this change."
says "5: and says to rotate" $O/5.out "may have kept a copy: bunkhouse secret rotate hf-token"
log gpu-1 >/dev/null
publish
is "5: gpu-1 holds it root-only" "root:root 400" mode gpu-1 /run/bunkhouse/secrets/hf-token
check "5: sarah's session is torn down (R14 event 2)" eventually on gpu-1 '! pgrep -u sarah -f "(^|/)sleep 611$"'
log gpu-1 >$O/5-log.out
says "5: the agent says why" $O/5-log.out 'reason="it no longer reads the secret hf-token on this host"'
failed "5: sarah cannot read it" $O/5-read.out login sarah gpu-1 cat /run/bunkhouse/secrets/hf-token
# Root-only now: no laptop can read it, so grant takes the value again.
echo hf-value-2 >/tmp/hf-value
chmod 644 /tmp/hf-value
ran "5: tim: bunkhouse secret grant hf-token group:ml-research --from-file" $O/5g.out \
	as tim bunkhouse secret grant hf-token group:ml-research --from-file /tmp/hf-value --yes
says "5: the summary: who gains it" $O/5g.out "People who gain it: sarah, tim"
publish
is "5: gpu-1 has it for ml-research again" "root:ml-research 440" mode gpu-1 /run/bunkhouse/secrets/hf-token
is "5: sarah reads it again" "hf-value-2" login sarah gpu-1 cat /run/bunkhouse/secrets/hf-token

# ---------------------------------------------------------------------------
echo "-- 8. the errors of the secret commands"
# 900 KiB: under the 1 MiB of a file, over what fits with its recipients.
head -c 921600 /dev/zero | tr '\0' a >/tmp/too-big
chmod 644 /tmp/too-big
failed "8: a value too big" $O/8-big.out as tim bunkhouse secret set hf-token --from-file /tmp/too-big
says "8: too big: the largest value that fits" $O/8-big.out \
	"the value of hf-token is 900 KiB; with 3 recipients the largest value that fits a 1 MiB file is"
failed "8: a group that does not exist" $O/8-typo.out as tim bunkhouse secret add typo --tags gpu --group ml-reserch --from-file /tmp/hf-value --yes
says "8: did you mean" $O/8-typo.out "there is no group ml-reserch; did you mean ml-research?"
failed "8: a host where a tag is needed" $O/8-host.out as tim bunkhouse secret add hosted --tags gpu-1 --from-file /tmp/hf-value --yes
says "8: secrets go to tags" $O/8-host.out "secrets go to tags, not machines. gpu-1 has tag gpu"
failed "8: a second reader group" $O/8-second.out as tim bunkhouse secret grant hf-token group:infra --yes
says "8: one reader group" $O/8-second.out \
	"hf-token is read by the group ml-research, and a secret has one reader group: revoke it first"
failed "8: a tag no machine has, root only" $O/8-lonely.out as tim bunkhouse secret add lonely --tags batch --from-file /tmp/hf-value --yes
says "8: nobody could read it" $O/8-lonely.out \
	"no machine has tag batch yet and the secret is root-only, so nobody could read lonely: enroll a machine with that tag first"
failed "8: a tag that does not exist" $O/8-none.out as tim bunkhouse secret add lonely --tags nothing --from-file /tmp/hf-value --yes
says "8: no such tag" $O/8-none.out "there is no tag nothing: no file machines/nothing.yaml"
# A non-admin adds a secret: she proposes the entry, an admin signs, then
# she gives the value.
ran "8: sarah: bunkhouse secret add sarah-token --tags gpu --group ml-research" $O/8s.out \
	as sarah bunkhouse secret add sarah-token --tags gpu --group ml-research --env SARAH_TOKEN --yes
says "8: sarah is told an admin signs, then set" $O/8s.out "bunkhouse secret set sarah-token"
b=$(branch $O/8s.out)
failed "8: sarah: bunkhouse secret set before the signature" $O/8-unsigned.out as sarah bash -c "git checkout -q $b && bunkhouse secret set sarah-token --from-file /tmp/hf-value"
says "8: the entry is not signed" $O/8-unsigned.out "sarah-token's entry changed and is not signed: run bunkhouse sign, or ask an admin"
ran "8: tim signs sarah's branch" $O/8t.out as tim bash -c "git fetch -q origin && git checkout -q $b && bunkhouse sign --yes && git checkout -q main"
ran "8: sarah: bunkhouse secret set sarah-token, once signed" $O/8-set.out as sarah bash -c "git pull -q origin $b && bunkhouse secret set sarah-token --from-file /tmp/hf-value"
as sarah git checkout -q main
check "8: tim merges it" merge "$b"
publish
is "8: sarah reads sarah-token on gpu-1" "hf-value-2" login sarah gpu-1 cat /run/bunkhouse/secrets/sarah-token

# ---------------------------------------------------------------------------
echo "-- 7. a planted file, and a file of an earlier generation"
ran "tim: bunkhouse secret add wandb-key --tags gpu --group ml-research --link .config/wandb/key" $O/7.out \
	as tim bash -c 'echo wandb-value-1 | bunkhouse secret add wandb-key --tags gpu --group ml-research --link .config/wandb/key --yes'
publish
login sarah gpu-1 true
is "7: sarah's link to wandb-key" "/run/bunkhouse/secrets/wandb-key" login sarah gpu-1 readlink .config/wandb/key
is "7: and it reads" "wandb-value-1" login sarah gpu-1 cat .config/wandb/key
# priya proposes wandb-key's file under the name hf-token, and it is merged:
# file content is not signed.
as priya git pull -q
as priya git checkout -q -b planted
as priya cp secrets/wandb-key.sops.yaml secrets/hf-token.sops.yaml
as priya git commit -q -a -m "A planted file"
as priya git push -q origin planted
merge planted
log gpu-1 >/dev/null
publish
check "7: the planted file is not delivered: hf-token is gone from gpu-1" eventually on gpu-1 test ! -e /run/bunkhouse/secrets/hf-token
log gpu-1 >$O/7-log.out
says "7: the agent reports it" $O/7-log.out 'msg="secret not delivered" secret=hf-token reason="its file was written for another scope'
says "7: with the command that puts it right" $O/7-log.out "write it again with bunkhouse secret set hf-token"
ran "7: tim: bunkhouse secret set hf-token puts it right" $O/7s.out as tim bunkhouse secret set hf-token --from-file /tmp/hf-value
publish
is "7: hf-token is back" "root:ml-research 440" mode gpu-1 /run/bunkhouse/secrets/hf-token
old=$(as tim git rev-parse HEAD)
echo hf-value-3 >/tmp/hf-value
ran "7: tim: bunkhouse secret rotate hf-token" $O/7r.out as tim bunkhouse secret rotate hf-token --from-file /tmp/hf-value --yes
publish
is "7: the new generation's value" "hf-value-3" login sarah gpu-1 cat /run/bunkhouse/secrets/hf-token
as priya git checkout -q main
as priya git pull -q
as priya git checkout -q -b earlier
as priya bash -c "git show $old:secrets/hf-token.sops.yaml >secrets/hf-token.sops.yaml"
as priya git commit -q -a -m "The file of generation 1"
as priya git push -q origin earlier
merge earlier
log gpu-1 >/dev/null
publish
check "7: the earlier generation's file is not delivered: hf-token is gone" eventually on gpu-1 test ! -e /run/bunkhouse/secrets/hf-token
log gpu-1 >$O/7-log.out
says "7: the agent reports it" $O/7-log.out 'msg="secret not delivered" secret=hf-token reason="its file was written for another scope'
says "7: with the command that puts it right" $O/7-log.out "write it again with bunkhouse secret set hf-token"
ran "7: tim: bunkhouse secret set hf-token puts it right" $O/7s.out as tim bunkhouse secret set hf-token --from-file /tmp/hf-value
publish
is "7: hf-token is back" "hf-value-3" login sarah gpu-1 cat /run/bunkhouse/secrets/hf-token

# ---------------------------------------------------------------------------
echo "-- 9. the team's .bashrc"
printf '# the team bashrc, version 1\nexport TEAM=1\n' >/laptop/tim/.bashrc
ran "9: tim: bunkhouse dotfiles push --team .bashrc" $O/9.out as tim bunkhouse dotfiles push --team .bashrc --yes
says "9: it says who it reaches" $O/9.out \
	"reach every normal account on every machine where it may log in: 3 people (tim, sarah, priya)"
publish
is "9: it arrives in sarah's home at her next login" "# the team bashrc, version 1" login sarah gpu-1 head -1 .bashrc
check "9: the copy /etc/skel had put there is kept" on gpu-1 'cmp /etc/skel/.bashrc /home/sarah/.local/state/bunkhouse/backup/*/.bashrc'
login sarah gpu-1 'echo "alias ll=\"ls -l\"   # sarah" >>.bashrc'
printf '# the team bashrc, version 2\nexport TEAM=2\n' >/laptop/tim/.bashrc
ran "9: tim: version 2" $O/9.out as tim bunkhouse dotfiles push --team .bashrc --yes
publish
login sarah gpu-1 true
is "9: version 2 does not overwrite sarah's edit" "alias ll=\"ls -l\"   # sarah" login sarah gpu-1 tail -1 .bashrc
shell sarah gpu-1 'true' >$O/9-login.out
says "9: her login shell prints one line" $O/9-login.out \
	"bunkhouse: .bashrc differs from the team's version (bunkhouse dotfiles diff .bashrc)"
ran "9: sarah: bunkhouse dotfiles status on gpu-1" $O/9-status.out login sarah gpu-1 bunkhouse dotfiles status
says "9: status says she changed it" $O/9-status.out ".bashrc"
ran "9: sarah: bunkhouse dotfiles diff .bashrc on gpu-1" $O/9-diff.out login sarah gpu-1 bunkhouse dotfiles diff .bashrc
says "9: diff shows the team's line" $O/9-diff.out "-export TEAM=2"
says "9: diff shows her line" $O/9-diff.out '+alias ll="ls -l"   # sarah'
ran "9: sarah: bunkhouse dotfiles pull .bashrc on gpu-1" $O/9-pull.out login sarah gpu-1 bunkhouse dotfiles pull .bashrc
says "9: pull says where hers is kept" $O/9-pull.out ".local/state/bunkhouse/backup/"
is "9: her home has the team's version 2" "export TEAM=2" login sarah gpu-1 tail -1 .bashrc
is "9: her edit is in the backup" "alias ll=\"ls -l\"   # sarah" login sarah gpu-1 'grep -h "# sarah" .local/state/bunkhouse/backup/*/.bashrc'

# ---------------------------------------------------------------------------
echo "-- 6. a new machine gets the secrets with machine accept"
enroll gpu-2 gpu
ran "6: tim: bunkhouse machine accept gpu-2" $O/6.out as tim bunkhouse machine accept --from $O/enroll-gpu-2.out --yes
says "6: accept encrypts hf-token for gpu-2" $O/6.out "hf-token"
says "6: accept handles the root-only gpu-svc-key" $O/6.out "gpu-svc-key"
enrolled="gpu-1 gpu-2 inf-1"
publish
is "6: gpu-2 has hf-token with no other step" "root:ml-research 440" mode gpu-2 /run/bunkhouse/secrets/hf-token
is "6: sarah reads it on gpu-2" "hf-value-3" login sarah gpu-2 cat /run/bunkhouse/secrets/hf-token
says "6: accept says what to run for the root-only gpu-svc-key" $O/6.out \
	"once this change is merged and built, run bunkhouse secret sync gpu-svc-key"
ran "6: tim: bunkhouse secret sync gpu-svc-key, resealed on a machine that holds it" $O/6s.out as tim bunkhouse secret sync gpu-svc-key
says "6: sync says where it resealed it" $O/6s.out "gpu-svc-key: resealed on gpu-1 for the machines gpu-1, gpu-2."
publish
is "6: gpu-2 has the root-only gpu-svc-key" "root:root 400" mode gpu-2 /run/bunkhouse/secrets/gpu-svc-key
is "6: with its value" "svc-value-1" on gpu-2 cat /run/bunkhouse/secrets/gpu-svc-key

# ---------------------------------------------------------------------------
echo "-- 10. sarah's own .vimrc"
printf '" sarah\nset number\n' >/laptop/sarah/.vimrc
chown sarah: /laptop/sarah/.vimrc
ran "10: sarah: bunkhouse dotfiles push .vimrc" $O/10.out as sarah bunkhouse dotfiles push .vimrc --as sarah --yes
says "10: pushed for review" $O/10.out "Pushed the branch"
check "10: tim merges it" merge "$(branch $O/10.out)"
publish
login sarah gpu-2 true
is "10: it arrives on the second machine" "set number" login sarah gpu-2 tail -1 .vimrc

# ---------------------------------------------------------------------------
echo "-- 10b. service accounts"
# The guide's two uses: Ansible with root on a delegated machine, and a job
# whose files keep their owner from one machine to the next. Each key is
# root's on the laptop: no person logs in with it.
for a in ansible batch-runner; do
	ssh-keygen -q -t ed25519 -N '' -C $a -f /root/$a
	cp /root/$a.pub $O/$a.pub
done
# sa ACCOUNT HOST COMMAND: runs COMMAND over SSH as ACCOUNT, with its key.
sa() {
	local a=$1 h=$2
	shift 2
	timeout 60 ssh "${ssh_opts[@]}" -o IdentitiesOnly=yes -i "/root/$a" "$a@$h" "$@"
}
ran "10b: tim: bunkhouse service-account add ansible" $O/10b-add.out \
	as tim bunkhouse service-account add ansible "Ansible" --key /srv/out/ansible.pub
says "10b: add gives the next UID of the people's sequence, and no sub-ID block" $O/10b-add.out \
	"ansible has UID 10003 and no sub-ID block"
says "10b: and says it logs in nowhere yet" $O/10b-add.out \
	"Nothing logs in as ansible until a tag lets it: bunkhouse tag set TAG --add-login user:ansible."
says "10b: nothing to sign" $O/10b-add.out "No signature is needed"
ran "10b: tim: bunkhouse service-account add batch-runner --subids" $O/10b-add.out \
	as tim bunkhouse service-account add batch-runner "Batch runner" --key /srv/out/batch-runner.pub --subids
says "10b: with a sub-ID block, asked for" $O/10b-add.out \
	"batch-runner has UID 10004 and the sub-ID block from 1879244800."
ran "10b: tim: bunkhouse tag add dev --delegated --login group:team" $O/10b-tag.out \
	as tim bunkhouse tag add dev --delegated --login group:team --yes
ran "10b: tim: bunkhouse tag set dev --add-login user:ansible --add-sudo user:ansible" $O/10b-tag.out \
	as tim bunkhouse tag set dev --add-login user:ansible --add-sudo user:ansible
ran "10b: tim: bunkhouse tag set gpu --add-login user:batch-runner" $O/10b-tag.out \
	as tim bunkhouse tag set gpu --add-login user:batch-runner
publish
enroll dev-1 dev
ran "tim: bunkhouse machine accept dev-1" $O/accept-dev-1.out as tim bunkhouse machine accept --from "$O/enroll-dev-1.out" --yes
enrolled="$enrolled dev-1"
publish
is "10b: dev-1: ansible's account, like a person's" "ansible:*:10003:10003:Ansible:/home/ansible:/bin/bash" \
	on dev-1 getent passwd ansible
is "10b: dev-1: ansible logs in with its key" "ansible" sa ansible dev-1 id -un
is "10b: dev-1: and is root with sudo -n, as become: true needs" "0" sa ansible dev-1 sudo -n id -u
check "10b: dev-1: the sudo rule the guide gives" on dev-1 \
	"grep -rhx 'ansible ALL=(ALL:ALL) NOTAFTER=[0-9]*Z NOPASSWD: ALL' /etc/sudoers.d/"
is "10b: dev-1: no sub-ID block for ansible" "none" on dev-1 "grep '^ansible:' /etc/subuid || echo none"
refused "10b: gpu-1: ansible does not log in where no tag lets it" sa ansible gpu-1 true
is "10b: gpu-1: batch-runner logs in" "10004" sa batch-runner gpu-1 id -u
is "10b: gpu-2: with the same UID" "10004" sa batch-runner gpu-2 id -u
refused "10b: gpu-1: no sudo on a protected tag" sa batch-runner gpu-1 sudo -n true
is "10b: gpu-1: its sub-ID block" "batch-runner:1879244800:65536" on gpu-1 "grep '^batch-runner:' /etc/subuid"
sa batch-runner gpu-1 'mkdir -p runs && echo result-1 >runs/run-1'
check "10b: its files go from gpu-1 to gpu-2 by number" sh -c \
	"timeout 60 ssh ${ssh_opts[*]} root@gpu-1 tar --numeric-owner -C /home/batch-runner -cf - runs |
	 timeout 60 ssh ${ssh_opts[*]} root@gpu-2 tar --numeric-owner --same-owner -C /tmp -xf -"
is "10b: and belong to batch-runner on gpu-2" "batch-runner 10004" on gpu-2 stat -c "'%U %u'" /tmp/runs/run-1
is "10b: which reads them there" "result-1" sa batch-runner gpu-2 cat /tmp/runs/run-1
ran "10b: tim: bunkhouse access" $O/10b-access.out as tim bunkhouse access
says "10b: access marks a service account" $O/10b-access.out "ansible (service account)"
ran "10b: tim: bunkhouse service-account remove ansible" $O/10b-remove.out as tim bunkhouse service-account remove ansible
says "10b: remove says what happens" $O/10b-remove.out "ansible is locked on every host with the next bundle."
publish
refused "10b: dev-1: removed, ansible no longer logs in" sa ansible dev-1 true
# locked HOST ACCOUNT: the host serves ACCOUNT as a locked entry.
locked() { on "$1" getent passwd "$2" | grep -q ':/usr/sbin/nologin$'; }
check "10b: dev-1: its entry stays, locked" locked dev-1 ansible
is "10b: dev-1: its UID stays" "10003" on dev-1 "getent passwd ansible | cut -d: -f3"

# ---------------------------------------------------------------------------
echo "-- 11. tim-admin's dotfiles, signed"
printf '# tim-admin, version 1\nexport ADMIN=1\n' >/laptop/tim/.bashrc
ran "11: tim: bunkhouse dotfiles push --admin .bashrc" $O/11.out as tim bunkhouse dotfiles push --admin .bashrc --yes
says "11: the content diff before the signature" $O/11.out "+export ADMIN=1"
says "11: signed in the same flow" $O/11.out "You sign snapshot"
publish
A=/var/lib/bunkhouse/admin-homes/tim-admin
is "11: it arrives in tim-admin's home on inf-1" "export ADMIN=1" on inf-1 tail -1 $A/.bashrc
is "11: owned by tim-admin" "tim-admin:tim-admin 644" mode inf-1 $A/.bashrc
login tim-admin inf-1 'echo "# my own line" >>.bashrc'
printf '# tim-admin, version 2\nexport ADMIN=2\n' >/laptop/tim/.bashrc
ran "11: tim: version 2" $O/11.out as tim bunkhouse dotfiles push --admin .bashrc --yes
# The builder goes wrong: the next bundle with the content changed, then
# with the content left out.
mkdir -p /srv/shared/staging
cp $B/bundle.json /srv/shared/staging/bundle.json
git -C /srv/build pull -q --ff-only origin main
ran "11: build version 2 aside" $O/build.out bunkhouse build --policy /srv/build --anchor "$anchor" \
	--bundle-key-file /root/bundle-key --publish dir:/srv/shared/staging
tamper() {
	E2E_TAMPER=$1 E2E_FROM=/srv/shared/staging/bundle.json E2E_TO=$B/bundle.json E2E_CONTENT=/laptop/tim/.bashrc \
		E2E_BUNDLE_KEY=/root/bundle-key $e2e -test.run '^TestTamper$' >$O/tamper.out 2>&1 || { bad "tamper $1"; cat $O/tamper.out; }
}
tamper wrong
failed "11: a bundle whose content does not match its hash is rejected" $O/11-wrong.out on inf-1 bunkhoused tick
says "11: the agent says why" $O/11-wrong.out "does not hash"
tamper missing
on inf-1 bunkhoused tick >$O/11-missing.out 2>&1
is "11: a bundle without the content writes nothing: version 1 and the edit stay" "# my own line" on inf-1 tail -1 $A/.bashrc
on inf-1 cat /run/bunkhouse/accounts/tim-admin.json >$O/11-view.out
says "11: the view says why" $O/11-view.out "this bundle lacks the content of .bashrc"
ran "11: tim-admin: bunkhouse dotfiles status on inf-1" $O/11-mstatus.out login tim-admin inf-1 bunkhouse dotfiles status
says "11: status says why" $O/11-mstatus.out "tim-admin's files were not written: this bundle lacks the content of .bashrc"
shell tim-admin inf-1 true >$O/11-mlogin.out
says "11: and so does the login" $O/11-mlogin.out "tim-admin's files were not written: this bundle lacks the content of .bashrc"
cp /srv/shared/staging/bundle.json $B/bundle.json
publish
is "11: version 2 arrives" "export ADMIN=2" on inf-1 tail -1 $A/.bashrc
is "11: the edit is kept aside, root-only" "# my own line" on inf-1 \
	"tail -q -n1 /var/lib/bunkhouse/admin-dotfiles-replaced/tim-admin/*/.bashrc"
ran "11: tim-admin: bunkhouse dotfiles status on inf-1" $O/11-status.out login tim-admin inf-1 bunkhouse dotfiles status
says "11: status says where the edit is" $O/11-status.out "/var/lib/bunkhouse/admin-dotfiles-replaced/tim-admin/"

# ---------------------------------------------------------------------------
echo "-- 12. what dotfiles push refuses, and push --from"
mkdir -p /laptop/tim/.ssh
failed "12: --admin .ssh/authorized_keys" $O/12.out as tim bunkhouse dotfiles push --admin .ssh/authorized_keys --yes
says "12: never installed" $O/12.out ".ssh/authorized_keys is never installed"
head -c 66560 /dev/zero | tr '\0' x >/laptop/tim/.big
chown tim: /laptop/tim/.big
failed "12: a 65 KiB file" $O/12.out as tim bunkhouse dotfiles push --admin .big --yes
says "12: too big, and the limit" $O/12.out "65 KiB"
login sarah gpu-1 'echo "# sarah, from gpu-1" >>.bashrc'
ran "12: sarah: bunkhouse dotfiles push --from gpu-1 .bashrc" $O/12f.out as sarah bunkhouse dotfiles push --from gpu-1 .bashrc --yes
says "12: it took the file from gpu-1" $O/12f.out "+# sarah, from gpu-1"

# ---------------------------------------------------------------------------
echo "-- 6, again: a machine removed"
ran "6: tim: bunkhouse machine remove gpu-2" $O/6r.out as tim bunkhouse machine remove gpu-2 --yes
says "6: remove lists what gpu-2 could read" $O/6r.out "hf-token"
says "6: and says to rotate them" $O/6r.out "rotate"
publish
check "6: gpu-2 no longer holds hf-token" eventually on gpu-2 test ! -e /run/bunkhouse/secrets/hf-token
enrolled="gpu-1 inf-1 dev-1"
says "6: remove says what to run for the root-only gpu-svc-key" $O/6r.out \
	"once this change is merged and built, run bunkhouse secret sync gpu-svc-key"
ran "6: tim: bunkhouse secret sync gpu-svc-key" $O/6rs.out as tim bunkhouse secret sync gpu-svc-key
says "6: resealed for gpu-1 alone" $O/6rs.out "gpu-svc-key: resealed on gpu-1 for the machines gpu-1."
publish
is "6: gpu-1 still has gpu-svc-key" "svc-value-1" on gpu-1 cat /run/bunkhouse/secrets/gpu-svc-key
ran "6: tim: bunkhouse secret rotation-checklist sarah" $O/6rc.out as tim bunkhouse secret rotation-checklist sarah
says "6: the checklist names what sarah could read" $O/6rc.out "Rotate: bunkhouse secret rotate hf-token"
lacks "6: and not what she could not" $O/6rc.out "infra-token"

# ---------------------------------------------------------------------------
echo "-- R6: the tag gpu becomes admin-only"
login sarah gpu-1 true
is "R6: sarah has her link on gpu-1" "/run/bunkhouse/secrets/wandb-key" login sarah gpu-1 readlink .config/wandb/key
(login sarah gpu-1 'sleep 612' >/dev/null 2>&1 &)
check "R6: sarah has a session" eventually on gpu-1 'pgrep -u sarah -f "(^|/)sleep 612$"'
printf 'schema: 1\nkind: protected\nadmin_only: true\nstanding_admins: [user:tim]\n' >/laptop/tim/policy/machines/gpu.yaml
as tim git commit -q -a -m "gpu becomes admin-only"
ran "R6: tim signs it" $O/r6.out as tim bunkhouse sign --yes
publish
check "R6: sarah's session is ended" eventually on gpu-1 '! pgrep -u sarah -f "(^|/)sleep 612$"'
check "R6: her secret link is removed" on gpu-1 test ! -L /home/sarah/.config/wandb/key
check "R6: the rest of her home stays" on gpu-1 test -f /home/sarah/.bashrc
refused "R6: sarah no longer logs in" login sarah gpu-1 true
is "R6: tim-admin is root there" "0" login tim-admin gpu-1 sudo -n id -u

# ---------------------------------------------------------------------------
. "$here/container-run-services.sh"

# ---------------------------------------------------------------------------
echo "-- unenroll"
ran "gpu-1: bunkhoused unenroll" $O/unenroll.out on gpu-1 bunkhoused unenroll
check "gpu-1: $zp is as it was" on gpu-1 cmp /root/zprofile.before $zp
services_unenrolled

summary
