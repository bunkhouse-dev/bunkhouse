#!/bin/sh
# Runs bunkhouse migrate scan for real in throwaway rootless containers:
# Debian 13, Ubuntu 24.04 and Rocky Linux 9 by default. The command is built
# once in the Go image into dist/migrate-test; each container installs
# OpenSSH and sudo only, so that the scan meets the base system's own tools,
# and runs container-run-migrate.sh, which seeds local accounts, scans over
# real ssh and with --local, and checks that the machine's files are byte
# for byte as they were. A tmpfs at /data/other stands for another file
# system, which the count must not enter. Nothing is kept: the containers
# and dist/migrate-test are removed, and no image is built.
#
#   packaging/install/container-test-migrate.sh [debian:13 rockylinux/rockylinux:9 ...]
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
images=${*:-debian:13 ubuntu:24.04 rockylinux/rockylinux:9}
limit="--cpus=4"
rm -rf "$here/dist/migrate-test"
mkdir -p "$here/dist/migrate-test"
trap 'rm -rf "$here/dist/migrate-test"' EXIT

nice -n 10 podman run --rm $limit -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src docker.io/library/golang:1.27.5 sh -c '
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -o dist/migrate-test/bunkhouse ./cmd/bunkhouse
'

status=0
for image in $images; do
	case $image in
	*/*) ref=docker.io/$image ;;
	*) ref=docker.io/library/$image ;;
	esac
	echo "== $image"
	nice -n 10 podman run --rm $limit --tmpfs /data/other -v "$here:/src:ro" "$ref" \
		bash /src/packaging/install/container-run-migrate.sh || status=1
done
exit $status
