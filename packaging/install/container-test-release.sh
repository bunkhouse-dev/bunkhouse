#!/bin/sh
# Builds a release the way release.yml does, signed with throwaway keys, and
# installs it end to end in throwaway rootless containers that boot systemd:
# Debian 13 and Ubuntu 24.04 by default, or images of the RHEL family named
# in full (container-images.sh).
#
# First, in the Go image with the arm64 cross compiler and zip, it makes two
# throwaway keys, builds and signs the release with release.sh into
# dist/release-test, and builds the bundle maker
# (internal/agent/enroll/e2etest). Then each container installs OpenSSH,
# sudo, zsh, curl and python3, and runs container-run-release.sh, which
# serves the release from a local directory and installs, enrolls, removes
# and purges. Nothing is kept: the containers and dist/release-test are
# removed, and no image is built.
#
#   packaging/install/container-test-release.sh [debian:13 docker.io/rockylinux/rockylinux:9 ...]
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
. "$here/packaging/install/container-images.sh"
images=${*:-debian:13 ubuntu:24.04}
limit="--cpus=4"
rm -rf "$here/dist/release-test"
mkdir -p "$here/dist/release-test"
trap 'rm -rf "$here/dist/release-test"' EXIT

# The SELinux policy module for the .rpms, built as release.yml builds it.
nice -n 10 podman run --rm $limit -v "$here:/src" -w /src docker.io/rockylinux/rockylinux:9 sh -c '
	dnf install -y -q selinux-policy-devel >/dev/null && packaging/selinux/build.sh dist/release-test/bunkhouse.pp'

nice -n 10 podman run --rm $limit -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src docker.io/library/golang:1.27.5 sh -c '
	set -e
	apt-get update -qq >/dev/null
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross zip rpm createrepo-c >/dev/null 2>&1
	t=/src/dist/release-test
	mkdir -p $t/pinned $t/secret
	# The throwaway keys: the release key and the package key, made as
	# make-keys.sh makes them.
	(umask 077
	ssh-keygen -q -t ed25519 -N "" -C bunkhouse-release -f $t/secret/release
	export GNUPGHOME=$t/secret/gnupg
	mkdir -m 0700 $GNUPGHOME
	gpg --batch --quiet --passphrase "" --quick-gen-key "Bunkhouse packages" ed25519 sign never 2>/dev/null
	gpg --batch --armor --export-secret-keys >$t/secret/apt.asc
	gpg --batch --armor --export >$t/pinned/apt.asc)
	echo "bunkhouse-release namespaces=\"bunkhouse-release\" $(cut -d" " -f1,2 $t/secret/release.pub)" >$t/pinned/allowed_signers
	export RELEASE_KEYS=$t/pinned SELINUX_PP=$t/bunkhouse.pp
	packaging/release/release.sh build v1.0.0 $t/out >/dev/null
	RELEASE_SSH_KEY="$(cat $t/secret/release)" RELEASE_APT_KEY="$(cat $t/secret/apt.asc)" \
		packaging/release/release.sh sign $t/out >/dev/null
	rm -rf $t/secret
	ls $t/out | sed "s/^/  built: /"
	CGO_ENABLED=0 go test -c -o $t/e2e.test ./internal/agent/enroll/e2etest
'

status=0
for image in $images; do
	name=bunkhouse-release-$(echo "${image##*/}" | tr ':.' '--')-$$
	podman rm -f "$name" >/dev/null 2>&1 || true
	nice -n 10 podman run -d --name "$name" $limit --systemd=always -v "$here:/src:ro" \
		"$(image_ref "$image")" bash -c "$(prepare "$image" release)" >/dev/null
	ready=0
	for _ in $(seq 1 150); do
		if podman exec "$name" test -e /ready 2>/dev/null; then ready=1; break; fi
		if [ "$(podman inspect -f '{{.State.Running}}' "$name")" != true ]; then break; fi
		sleep 2
	done
	if [ $ready = 1 ]; then
		podman exec "$name" systemctl is-system-running --wait >/dev/null 2>&1 || true
		nice -n 10 podman exec "$name" bash /src/packaging/install/container-run-release.sh || status=1
	else
		echo "== $image: the container did not come up"; podman logs "$name" | tail -20; status=1
	fi
	podman rm -f "$name" >/dev/null
done
exit $status
