#!/bin/sh
# Runs secrets and dotfiles end to end, with the real commands, in
# throwaway rootless containers: Debian 13 and Ubuntu 24.04 by default, or
# images of the RHEL family named in full (container-images.sh), whose
# laptop is Debian 13.
#
# First, in the Go image, it builds the Go programs and the bundle tamperer
# (internal/agent/enroll/e2etest) into dist/install, and runs packaging/interop/sops-age.sh, which checks our secret files against
# the real sops and age. Then, for each image, it starts five containers on
# podman's bridge network: a laptop, where the people's policy directory
# and keys are, and four hosts that boot systemd, gpu-1 and gpu-2 on the
# protected tag gpu, inf-1 on the admin-only tag inference and dev-1 on the
# delegated tag dev. The laptop
# reaches each host as root over SSH, and publishes the bundle into a
# directory that every host reads. container-run-secrets.sh, run on the
# laptop, does the rest. Nothing is kept: the containers and the shared
# directory are removed, and no image is built.
#
#   packaging/install/container-test-secrets.sh [--keep] [debian:13 docker.io/rockylinux/rockylinux:9 ...]
#
# --keep leaves the containers of the last image running, for a look
# inside; remove them with podman rm -f.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
. "$here/packaging/install/container-images.sh"
keep=0
if [ "${1:-}" = --keep ]; then keep=1; shift; fi
images=${*:-debian:13 ubuntu:24.04}
limit="--cpus=4"
gocache="-v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build"

# shellcheck disable=SC2086
nice -n 10 podman run --rm $limit $gocache -v "$here:/src" -w /src docker.io/library/golang:1.27.5 sh -c '
	set -e
	make -s -C packaging/install go BUILD=/src/dist/install
	CGO_ENABLED=0 go test -c -o dist/install/e2e.test ./internal/agent/enroll/e2etest
	packaging/interop/sops-age.sh | grep -E "^(=== RUN|--- |ok|PASS|FAIL)" | sed "s/^/  interop: /"
'

hosts="gpu-1 gpu-2 inf-1 dev-1"
status=0
for image in $images; do
	run=bunkhouse-secrets-$(echo "${image##*/}" | tr ':.' '--')-$$
	shared=$here/dist/$run
	mkdir -p "$shared"
	echo "== $image"
	for m in laptop $hosts; do
		podman rm -f "$run-$m" >/dev/null 2>&1 || true
		if [ $m = laptop ]; then
			img=$image role=laptop sd=""
			if rhel "$image"; then img=debian:13; fi
		else
			img=$image role=host sd="--systemd=always"
		fi
		# shellcheck disable=SC2086
		nice -n 10 podman run -d --name "$run-$m" --hostname $m $limit $sd --network podman \
			-v "$here:/src:ro" -v "$shared:/srv/shared$([ $m = laptop ] || echo :ro)" \
			"$(image_ref "$img")" bash -c "$(prepare "$img" $role)" >/dev/null
	done
	up=1
	for m in laptop $hosts; do
		ready=0
		for _ in $(seq 1 300); do
			if podman exec "$run-$m" test -e /ready 2>/dev/null; then ready=1; break; fi
			if [ "$(podman inspect -f '{{.State.Running}}' "$run-$m")" != true ]; then break; fi
			sleep 2
		done
		if [ $ready = 0 ]; then
			echo "== $image: $m did not come up"; podman logs "$run-$m" | tail -20; up=0
		fi
	done
	if [ $up = 1 ]; then
		# Each machine knows the others by name, and the laptop's root
		# logs in to each host as root.
		names=$(for m in laptop $hosts; do
			echo "$(podman inspect -f '{{.NetworkSettings.Networks.podman.IPAddress}}' "$run-$m") $m"
		done)
		podman exec "$run-laptop" sh -c 'mkdir -p -m 700 /root/.ssh && ssh-keygen -q -t ed25519 -N "" -C laptop-root -f /root/.ssh/id_ed25519'
		root_key=$(podman exec "$run-laptop" cat /root/.ssh/id_ed25519.pub)
		for m in laptop $hosts; do
			podman exec "$run-$m" sh -c "echo '$names' >>/etc/hosts"
		done
		for m in $hosts; do
			podman exec "$run-$m" systemctl is-system-running --wait >/dev/null 2>&1 || true
			podman exec "$run-$m" sh -c "mkdir -p -m 700 /root/.ssh && echo '$root_key' >/root/.ssh/authorized_keys"
			nice -n 10 podman exec "$run-$m" bash -c '. /src/packaging/install/container-lib.sh; install_bunkhouse' || status=1
		done
		podman exec "$run-laptop" install -m 0755 /src/dist/install/bunkhouse /usr/bin/bunkhouse
		start=$(date +%s)
		nice -n 10 podman exec "$run-laptop" bash /src/packaging/install/container-run-secrets.sh || status=1
		echo "  ($image: $(($(date +%s) - start)) seconds)"
	else
		status=1
	fi
	if [ $keep = 1 ] && [ "$image" = "${images##* }" ]; then
		echo "== kept: $(for m in laptop $hosts; do printf '%s ' "$run-$m"; done)"
		continue
	fi
	for m in laptop $hosts; do podman rm -f "$run-$m" >/dev/null 2>&1 || true; done
	rm -rf "$shared"
done
exit $status
