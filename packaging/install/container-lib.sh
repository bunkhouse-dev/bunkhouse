# What the container scripts share: sourced, not run.

fails=0
pass() { echo "  ok   $*"; }
bad() { echo "  FAIL $*"; fails=$((fails + 1)); }
check() { # check LABEL COMMAND...: passes when the command does
	local label=$1
	shift
	if "$@" >/tmp/check.out 2>&1; then pass "$label"; else
		bad "$label"; sed 's/^/       /' /tmp/check.out | tail -20
	fi
}
refused() { # refused LABEL COMMAND...: passes when the command fails
	local label=$1
	shift
	if "$@" >/tmp/check.out 2>&1; then
		bad "$label"; sed 's/^/       /' /tmp/check.out | tail -20
	else pass "$label"; fi
}
summary() { # the last line, and the script's status
	if [ $fails = 0 ]; then echo "  all passed"; else echo "  $fails failed"; fi
	[ $fails = 0 ]
}

# login KEY USER COMMAND: runs COMMAND as USER over SSH to this host, for
# $login_timeout seconds at most (default 30).
login() {
	local key=$1 user=$2
	shift 2
	timeout "${login_timeout:-30}" ssh -i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o LogLevel=ERROR "$user@127.0.0.1" "$@"
}

# entry_field NAME FILE: a field of the entry enroll printed.
entry_field() { sed -n "s/^    $1: \"\{0,1\}\([^\"]*\)\"\{0,1\}\$/\1/p" "$2"; }

# install_bunkhouse: installs the Go programs built outside, from
# /src/dist/install, and the lookup module built here, with the Makefile.
install_bunkhouse() {
	mkdir -p /work/build
	cp /src/dist/install/bunkhoused /src/dist/install/bunkhouse /src/dist/install/bunkhouse-authorized-keys /work/build/
	make -s -C /src/packaging/install module BUILD=/work/build CC=gcc >/dev/null
	make -s -C /src/packaging/install install BUILD=/work/build CC=gcc >/dev/null
}
