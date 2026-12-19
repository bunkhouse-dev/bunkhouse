#!/bin/sh
# Runs the real enrollment end to end in throwaway rootless containers that
# boot systemd: Debian 13 and Ubuntu 24.04 by default, or images of the
# RHEL family named in full (container-images.sh). The Go programs and the
# bundle maker (internal/agent/enroll/e2etest) are built once in the Go
# image into dist/install; each container then installs a compiler,
# OpenSSH, sudo, Git and logind's PAM module, builds the module, installs
# Bunkhouse with the Makefile here and runs container-run.sh, a delegated
# host, and then container-run-protected.sh, a protected host. Nothing is kept: the
# containers are removed, and no image is built. Secrets and dotfiles, which
# need several machines, have their own test: container-test-secrets.sh.
#
# The containers get CAP_SYS_ADMIN. Without it systemd cannot make the
# agent's service a mount namespace, and it then ignores ProtectSystem= and
# ReadWritePaths= without failing the start, so a write the sandbox refuses
# on a real host would pass here.
#
#   packaging/install/container-test.sh [debian:13 docker.io/rockylinux/rockylinux:9 ...]
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
. "$here/packaging/install/container-images.sh"
images=${*:-debian:13 ubuntu:24.04}
limit="--cpus=4"

nice -n 10 podman run --rm $limit -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src docker.io/library/golang:1.27.5 sh -c '
	set -e
	make -s -C packaging/install go BUILD=/src/dist/install
	CGO_ENABLED=0 go test -c -o dist/install/e2e.test ./internal/agent/enroll/e2etest
'

status=0
for image in $images; do
	name=bunkhouse-enroll-$(echo "${image##*/}" | tr ':.' '--')-$$
	podman rm -f "$name" >/dev/null 2>&1 || true
	nice -n 10 podman run -d --name "$name" $limit --cap-add=SYS_ADMIN --systemd=always -v "$here:/src:ro" \
		"$(image_ref "$image")" bash -c "$(prepare "$image" host)" >/dev/null
	ready=0
	for _ in $(seq 1 150); do
		if podman exec "$name" test -e /ready 2>/dev/null; then ready=1; break; fi
		if [ "$(podman inspect -f '{{.State.Running}}' "$name")" != true ]; then break; fi
		sleep 2
	done
	if [ $ready = 1 ]; then
		podman exec "$name" systemctl is-system-running --wait >/dev/null 2>&1 || true
		nice -n 10 podman exec "$name" bash /src/packaging/install/container-run.sh || status=1
		nice -n 10 podman exec "$name" bash /src/packaging/install/container-run-protected.sh || status=1
	else
		echo "== $image: the container did not come up"; podman logs "$name" | tail -20; status=1
	fi
	podman rm -f "$name" >/dev/null
done
exit $status
