#!/bin/sh
# Runs container-run-homes.sh, a host with shared homes whose server does
# not answer, in throwaway rootless containers that boot systemd: Ubuntu
# 24.04 and Rocky Linux 9 by default, or the images named (as for
# container-test.sh). The Go programs and the bundle maker are built once in
# the Go image into dist/install. Nothing is kept.
#
#   packaging/install/container-test-homes.sh [ubuntu:24.04 ...]
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
. "$here/packaging/install/container-images.sh"
. "$here/site/versions.env"
images=${*:-ubuntu:24.04 docker.io/rockylinux/rockylinux:9}
limit="--cpus=4"

nice -n 10 podman run --rm $limit -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src "$GO_IMAGE" sh -c '
	set -e
	make -s -C packaging/install go BUILD=/src/dist/install
	CGO_ENABLED=0 go test -c -o dist/install/e2e.test ./internal/agent/enroll/e2etest
'

status=0
for image in $images; do
	name=bunkhouse-homes-$(echo "${image##*/}" | tr ':.' '--')-$$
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
		nice -n 10 podman exec "$name" bash /src/packaging/install/container-run-homes.sh || status=1
	else
		echo "== $image: the container did not come up"; podman logs "$name" | tail -20; status=1
	fi
	podman rm -f "$name" >/dev/null
done
exit $status
