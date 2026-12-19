#!/bin/sh
# Runs the switch to classic sudo end to end in a throwaway rootless
# container that boots systemd: Ubuntu 26.04, whose command sudo is sudo-rs.
# The container starts with sudo-rs only, as a host where classic sudo is
# not installed; container-run-sudors.sh enrolls it, which installs classic
# sudo and switches to it, checks a sudo rule of the agent's, unenrolls,
# and then does the same with classic sudo installed beside sudo-rs, as on
# a stock 26.04 machine. Nothing is kept: the container is removed, and no
# image is built.
#
#   packaging/install/container-test-sudors.sh [ubuntu:26.04 ...]
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
images=${*:-ubuntu:26.04}
limit="--cpus=4"

nice -n 10 podman run --rm $limit -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src docker.io/library/golang:1.27.5 sh -c '
	set -e
	make -s -C packaging/install go BUILD=/src/dist/install
	CGO_ENABLED=0 go test -c -o dist/install/e2e.test ./internal/agent/enroll/e2etest
'

status=0
for image in $images; do
	name=bunkhouse-sudors-$(echo "$image" | tr ':.' '--')-$$
	podman rm -f "$name" >/dev/null 2>&1 || true
	nice -n 10 podman run -d --name "$name" $limit --systemd=always -v "$here:/src:ro" \
		"docker.io/library/$image" bash -c '
		apt-get update -qq >/dev/null &&
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
			systemd systemd-sysv dbus libpam-systemd openssh-server openssh-client sudo-rs procps \
			gcc libc6-dev make >/dev/null 2>&1 &&
		touch /ready; exec /lib/systemd/systemd' >/dev/null
	ready=0
	for _ in $(seq 1 150); do
		if podman exec "$name" test -e /ready 2>/dev/null; then ready=1; break; fi
		if [ "$(podman inspect -f '{{.State.Running}}' "$name")" != true ]; then break; fi
		sleep 2
	done
	if [ $ready = 1 ]; then
		podman exec "$name" systemctl is-system-running --wait >/dev/null 2>&1 || true
		nice -n 10 podman exec "$name" bash /src/packaging/install/container-run-sudors.sh || status=1
	else
		echo "== $image: the container did not come up"; podman logs "$name" | tail -20; status=1
	fi
	podman rm -f "$name" >/dev/null
done
exit $status
