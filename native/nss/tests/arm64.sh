#!/bin/sh
# Builds the module for arm64 with a cross compiler, checks the library, and
# runs the unit and thread tests under qemu-user, all in a throwaway
# container (image localhost/bunkhouse-nss-cross; KEEP_IMAGES=0 removes it).
# No sanitisers, and not against a real arm64 C library's NSS.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tag=localhost/bunkhouse-nss-cross
limit="--cpu-quota=400000 --cpu-period=100000"
made=""
if ! podman image exists $tag; then
	ctx=$(mktemp -d)
	trap 'rm -rf "$ctx"' EXIT
	cat >"$ctx/Containerfile" <<'EOF'
FROM docker.io/library/debian:13
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
    binutils-aarch64-linux-gnu qemu-user make coreutils \
    && rm -rf /var/lib/apt/lists/*
EOF
	nice -n 10 podman build $limit -q -t $tag "$ctx" >/dev/null 2>&1
	made=$tag
fi
status=0
nice -n 10 podman run --rm $limit --network=none -v "$here:/src:ro" $tag sh -c '
set -e
mkdir /w && cp -r /src/Makefile /src/src /src/tests /w && cd /w
CC=aarch64-linux-gnu-gcc
make -s CC=$CC
NM=aarch64-linux-gnu-nm READELF=aarch64-linux-gnu-readelf \
	sh tests/check-lib.sh build/$CC/libnss_bunkhouse.so.2
mkdir -p /w/t
D="-DBH_TEST_TABLE_PATH=\"/w/t/table\""
F="-std=c11 -Wall -Wextra -Werror -O1 -g $D"
$CC $F -o unit tests/unit.c tests/gen.c src/table.c src/nss_bunkhouse.c -pthread
$CC $F -o threads tests/threads.c tests/gen.c src/table.c src/nss_bunkhouse.c -pthread
Q="qemu-aarch64 -L /usr/aarch64-linux-gnu"
$Q ./unit
echo "4cb45896c78e59d8ebfc12a57768bd9125f9e878c3370d0ba9fb99e441ced712  /w/t/example.table" | sha256sum -c -
$Q ./threads
' || status=1
if [ "${KEEP_IMAGES:-1}" = 0 ] && [ -n "$made" ]; then podman rmi $made >/dev/null; fi
exit $status
