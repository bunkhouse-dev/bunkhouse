#!/bin/sh
# Installs the sshd drop-in on the RHEL family's own sshd, with its stock
# configuration, in throwaway rootless containers, and checks with sshd -t
# and sshd -T that it holds managed names to the key lookup and leaves
# local accounts alone (internal/agent/sshdrop, TestDropInOnHost): OpenSSH
# 9.9 of RHEL 9.6 and later and of RHEL 10, Amazon Linux 2023's, and 8.7 of
# RHEL 9.5 and earlier, from Rocky's archive. Nothing is kept.
#
#   packaging/install/container-test-sshd.sh
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
limit="--cpus=4"

nice -n 10 podman run --rm $limit -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src docker.io/library/golang:1.27.5 sh -c '
	mkdir -p dist/install
	CGO_ENABLED=0 GOFLAGS=-buildvcs=false go test -c -o dist/install/sshdrop.test ./internal/agent/sshdrop
'

# run IMAGE NAME INSTALL: INSTALL installs sshd.
run() {
	printf '== %s: ' "$2"
	if nice -n 10 podman run --rm $limit -v "$here/dist/install:/t:ro" -e BUNKHOUSE_SSHD_HOST=1 "$1" sh -c "
		$3 >/dev/null 2>&1 || exit 1
		ssh-keygen -A >/dev/null
		/t/sshdrop.test -test.run '^TestDropInOnHost\$' -test.v" >"$log" 2>&1; then
		grep -E 'OpenSSH|in force' "$log" | sed 's/^ *host_test.go:[0-9]*: //' | paste -sd' '
	else
		echo FAILED; cat "$log"; status=1
	fi
}

status=0
log=$(mktemp)
trap 'rm -f "$log"' EXIT
run docker.io/rockylinux/rockylinux:9 "Rocky 9" "dnf install -y -q openssh-server"
run docker.io/rockylinux/rockylinux:10 "Rocky 10" "dnf install -y -q openssh-server"
run docker.io/library/amazonlinux:2023 "Amazon Linux 2023" "dnf install -y -q openssh-server"
run docker.io/rockylinux/rockylinux:9 "Rocky 9.5, OpenSSH 8.7" \
	"dnf install -y -q --repofrompath=vault,https://dl.rockylinux.org/vault/rocky/9.5/BaseOS/\$(uname -m)/os/ --repo=vault \
		--setopt=vault.gpgcheck=1 --setopt=vault.gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 openssh-8.7p1 openssh-server-8.7p1"
exit $status
