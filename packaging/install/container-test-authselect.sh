#!/bin/sh
# Runs enrollment's authselect steps against the real authselect of the
# RHEL family, in throwaway rootless containers, and checks that
# unenrolling leaves every file under /etc as it was, byte for byte
# (internal/agent/enroll, TestAuthselectOnHost). Each image is tried in the
# states a host can be in: no profile selected, as Rocky 9, Alma 9 and
# Amazon Linux 2023 are installed; a profile selected with features; and,
# refused, a profile whose files were changed by hand. Nothing is kept.
#
#   packaging/install/container-test-authselect.sh [image ...]
#
# STATE, if set, runs only the state of that name.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
images=${*:-docker.io/rockylinux/rockylinux:9 docker.io/rockylinux/rockylinux:10 quay.io/almalinuxorg/almalinux:9 docker.io/library/amazonlinux:2023}
limit="--cpus=4"

nice -n 10 podman run --rm $limit -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src docker.io/library/golang:1.27.5 sh -c '
	mkdir -p dist/install
	CGO_ENABLED=0 GOFLAGS=-buildvcs=false go test -c -o dist/install/enroll.test ./internal/agent/enroll
'

# The states, each a command run before the test, and the refusal
# expected, if any.
run() {
	image=$1 name=$2 prep=$3 refuse=${4:-}
	[ -z "${STATE:-}" ] || [ "$STATE" = "$name" ] || return 0
	printf '== %s, %s: ' "$image" "$name"
	if nice -n 10 podman run --rm $limit -v "$here/dist/install:/t:ro" -e BUNKHOUSE_AUTHSELECT_HOST=1 \
		-e BUNKHOUSE_AUTHSELECT_REFUSE="$refuse" "$image" sh -c "
		dnf install -y -q authselect >/dev/null 2>&1 || exit 1
		$prep
		/t/enroll.test -test.run '^TestAuthselectOnHost\$' -test.v" >"$log" 2>&1; then
		grep -E 'as it was|refused:' "$log" | sed 's/^ *//'
	else
		echo FAILED; cat "$log"; status=1
	fi
}

status=0
log=$(mktemp)
trap 'rm -f "$log"' EXIT
for image in $images; do
	run "$image" "as installed" "true"
	run "$image" "no profile" "authselect opt-out >/dev/null 2>&1 || true"
	run "$image" "sssd with-mkhomedir" "authselect select sssd with-mkhomedir --force >/dev/null"
	# sed -i replaces the link to /etc/authselect with a file, which
	# authselect check notices on 1.2 and 1.5 alike.
	run "$image" "changed by hand" "authselect select sssd --force >/dev/null && sed -i '\$a # by hand' /etc/pam.d/system-auth" \
		"have been changed by hand"
done
exit $status
