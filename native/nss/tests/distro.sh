#!/bin/bash
# Runs inside a throwaway container as root (see containers.sh): builds the
# module with this distribution's compiler, runs the unit tests, installs it
# after `files` in nsswitch.conf and compares what the real C library
# answers with the table.
set -eu

fails=0
pass() { echo "  ok   $*"; }
bad() { echo "  FAIL $*"; fails=$((fails + 1)); }
run() { # run LABEL COMMAND...: shows its output, fails on its status
	local label=$1 out
	shift
	if out=$("$@" 2>&1); then echo "$out" | sed 's/^/  ok   /'
	else echo "$out" | sed 's/^/       /'; bad "$label"; fi
}
same() { # same NAME EXPECTED-FILE ACTUAL-FILE
	if cmp -s "$2" "$3"; then pass "$1"; else
		bad "$1"; diff "$2" "$3" | head -10 || true
	fi
}

. /etc/os-release
echo "== $PRETTY_NAME, $(ldd --version | head -1)"

rm -rf /work && mkdir /work && cp -r /src/Makefile /src/src /src/tests /work/
cd /work
make -s CC=gcc >/dev/null
# Older sanitiser runtimes (gcc 12's) can crash at start on kernels that
# randomise 32 bits of mmap addresses; turn randomisation off when the
# container allows it (containers.sh with ASLR_OFF=1).
norand=""
if setarch -R true 2>/dev/null; then norand="setarch -R"; fi
if $norand make -s check CC=gcc >/tmp/check.log 2>&1; then
	grep -E '^(unit|threads|check-lib):|OK$' /tmp/check.log | sed 's/^/  ok   /'
else cat /tmp/check.log; bad "make check"; fi
make -s tools CC=gcc >/dev/null
B=/work/build/gcc
libdir=/usr/lib/$(gcc -print-multiarch)
install -m 0644 $B/libnss_bunkhouse.so.2 "$libdir/"
ldconfig
echo "  library $(stat -c %s $B/libnss_bunkhouse.so.2) bytes in $libdir"

T=/var/lib/bunkhouse/nss
mkdir -p $T && chmod 0755 /var/lib/bunkhouse $T
put() { # replace the table whole, as the agent does
	cp "$1" $T/.table.new && chmod 0644 $T/.table.new && mv -f $T/.table.new $T/table
}

getent passwd >/tmp/base.pw
getent group >/tmp/base.gr

# C4, "Where it is listed": bunkhouse directly after files.
sed -i -E '/^(passwd|group|initgroups):/ s/(\s)files(\s|$)/\1files bunkhouse\2/' /etc/nsswitch.conf
grep -E '^(passwd|group|initgroups):' /etc/nsswitch.conf | sed 's/^/  /'

# Expected answers, derived from a spec independently of the module.
expect() { # expect SPEC: writes /tmp/exp.{pw,gr,ig,names,uids,gnames,gids}
	awk -F: '$1=="a" {print $2":*:"$3":"$4":"$5":"$6":"$7}' "$1" |
		LC_ALL=C sort -t: -k1,1 >/tmp/exp.pw
	awk -F: '$1=="g" {print $2":*:"$3":"$4}' "$1" |
		LC_ALL=C sort -t: -k1,1 >/tmp/exp.gr
	cut -d: -f1 /tmp/exp.pw >/tmp/exp.names
	cut -d: -f3 /tmp/exp.pw >/tmp/exp.uids
	cut -d: -f1 /tmp/exp.gr >/tmp/exp.gnames
	cut -d: -f3 /tmp/exp.gr >/tmp/exp.gids
	# Groups are listed in the spec in increasing GID order.
	awk -F: '$1=="g" && $4!="" {n=split($4,m,","); for(i=1;i<=n;i++) l[m[i]]=l[m[i]]" "$3}
		END {while ((getline name < "/tmp/exp.names") > 0) printf "%-21s%s\n", name, l[name]}' \
		"$1" >/tmp/exp.ig
}

compare_all() { # compare_all LABEL
	cat /tmp/base.pw /tmp/exp.pw >/tmp/want; getent passwd >/tmp/got || true
	same "$1: getent passwd" /tmp/want /tmp/got
	cat /tmp/base.gr /tmp/exp.gr >/tmp/want; getent group >/tmp/got || true
	same "$1: getent group" /tmp/want /tmp/got
	getent passwd $(cat /tmp/exp.names) >/tmp/got || true
	same "$1: getent passwd by name" /tmp/exp.pw /tmp/got
	getent passwd $(cat /tmp/exp.uids) >/tmp/got || true
	same "$1: getent passwd by UID" /tmp/exp.pw /tmp/got
	getent group $(cat /tmp/exp.gnames) >/tmp/got || true
	same "$1: getent group by name" /tmp/exp.gr /tmp/got
	getent group $(cat /tmp/exp.gids) >/tmp/got || true
	same "$1: getent group by GID" /tmp/exp.gr /tmp/got
	getent initgroups $(cat /tmp/exp.names) >/tmp/got || true
	same "$1: getent initgroups" /tmp/exp.ig /tmp/got
}

# --- C4's worked example ---
cat >/tmp/ex.spec <<'EOF'
a:sarah:10042:10042:Sarah Chen:/home/sarah:/bin/bash:1
g:sarah:10042:
g:bunkhouse-people:40000:sarah
g:ml-research:40107:sarah
EOF
$B/mktable /tmp/ex.table </tmp/ex.spec
if cmp -s /tmp/ex.table $B/t/example.table; then pass "mktable gives C4's example"; else bad "mktable example"; fi
put /tmp/ex.table
expect /tmp/ex.spec
compare_all "example"
want='uid=10042(sarah) gid=10042(sarah) groups=10042(sarah),40000(bunkhouse-people),40107(ml-research)'
if [ "$(id sarah)" = "$want" ]; then pass "id sarah"; else bad "id sarah: $(id sarah)"; fi
run "small buffer, passwd" $B/nsstest small-pw sarah
run "small buffer, group" $B/nsstest small-gr bunkhouse-people

# --- A few thousand accounts ---
big_spec() { # big_spec PREFIX COUNT UIDBASE
	awk -v p="$1" -v n="$2" -v base="$3" 'BEGIN {
		for (i = 1; i <= n; i++) {
			name = sprintf("%s%05d", p, i)
			printf "a:%s:%d:%d:User %s:/home/%s:/bin/bash:%d\n", name, base+i, base+i, name, name, 1+i%2
		}
		for (i = 1; i <= n; i++) printf "g:%s%05d:%d:\n", p, i, base+i
		m = ""; for (i = 1; i <= n; i++) m = m (i>1?",":"") sprintf("%s%05d", p, i)
		printf "g:bunkhouse-people:40000:%s\n", m
		for (k = 1; k <= 20; k++) {
			m = ""; for (i = k; i <= n; i += 20) m = m (m!=""?",":"") sprintf("%s%05d", p, i)
			printf "g:%steam%02d:%d:%s\n", p, k, 40000+k, m
		}
	}'
}
big_spec a 3000 10000 >/tmp/a.spec
big_spec b 2000 20000 >/tmp/b.spec
$B/mktable /tmp/a.table </tmp/a.spec
$B/mktable /tmp/b.table </tmp/b.spec
echo "  table of 3000 accounts: $(stat -c %s /tmp/a.table) bytes"
put /tmp/a.table
expect /tmp/a.spec
compare_all "3000 accounts"
want='uid=10007(a00007) gid=10007(a00007) groups=10007(a00007),40000(bunkhouse-people),40007(ateam07)'
if [ "$(id a00007)" = "$want" ]; then pass "id a00007"; else bad "id a00007: $(id a00007)"; fi
run "small buffer, group of 150" $B/nsstest small-gr ateam01

# --- Missing and broken tables: managed names do not resolve, local ones do ---
unavailable() { # unavailable LABEL
	getent passwd >/tmp/got || true; same "$1: getent passwd is the local one" /tmp/base.pw /tmp/got
	getent group >/tmp/got || true; same "$1: getent group is the local one" /tmp/base.gr /tmp/got
	if getent passwd a00001 >/dev/null || getent passwd 10001 >/dev/null ||
	   getent group bunkhouse-people >/dev/null || id a00001 >/dev/null 2>&1; then
		bad "$1: a managed name resolves"
	else pass "$1: no managed name resolves"; fi
	if getent passwd root >/dev/null && id root >/dev/null; then pass "$1: root resolves"
	else bad "$1: root does not resolve"; fi
}
rm -f $T/table
unavailable "missing"
put /tmp/a.table
cp /tmp/a.table /tmp/broken; printf 'X' | dd of=/tmp/broken bs=1 seek=300 conv=notrunc 2>/dev/null
put /tmp/broken; unavailable "checksum"
head -c 1000 /tmp/a.table >/tmp/broken; put /tmp/broken; unavailable "cut short"
put /tmp/a.table; chown 1000 $T/table; unavailable "owned by UID 1000"
put /tmp/a.table; chmod 0664 $T/table; unavailable "group-writable"
cp /tmp/a.table $T/real; rm -f $T/table; ln -s real $T/table; unavailable "symbolic link"
rm -f $T/table $T/real

# --- A rename during looping enumerations ---
put /tmp/a.table
rm -f /tmp/stop
(while [ ! -e /tmp/stop ]; do put /tmp/b.table; put /tmp/a.table; done) &
renamer=$!
run "enumerations during renames" $B/nsstest enumloop 10 3000 2000
touch /tmp/stop; wait $renamer

echo "== $PRETTY_NAME: $fails failures"
[ $fails -eq 0 ]
