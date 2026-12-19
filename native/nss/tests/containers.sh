#!/bin/sh
# Runs tests/distro.sh against the real C library of each distribution, in
# throwaway rootless containers without network. Each distribution's image
# adds a compiler to the stock one and is tagged localhost/bunkhouse-nss-*;
# KEEP_IMAGES=0 removes them at the end. ASLR_OFF=1 lifts the default seccomp
# filter so that distro.sh can run the sanitisers with address randomisation
# off, which gcc 12's runtime (Debian 12) needs on some kernels.
#
#   tests/containers.sh [debian:12 ubuntu:24.04 ...]
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
bases=${*:-debian:12 debian:13 ubuntu:22.04 ubuntu:24.04 ubuntu:26.04}
keep=${KEEP_IMAGES:-1}
limit="--cpu-quota=400000 --cpu-period=100000"
security=""
if [ "${ASLR_OFF:-0}" = 1 ]; then security="--security-opt seccomp=unconfined"; fi

ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
status=0
made=""
for base in $bases; do
	tag=localhost/bunkhouse-nss-$(echo "$base" | tr ':.' '--')
	if ! podman image exists "$tag"; then
		cat >"$ctx/Containerfile" <<EOF
FROM docker.io/library/$base
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends gcc libc6-dev make binutils \
    && rm -rf /var/lib/apt/lists/*
EOF
		if ! nice -n 10 podman build $limit -q -t "$tag" "$ctx" \
			>"$ctx/build.log" 2>&1; then
			cat "$ctx/build.log" >&2
			exit 1
		fi
		made="$made $tag"
	fi
	nice -n 10 podman run --rm $limit $security --network=none \
		-v "$here:/src:ro" "$tag" bash /src/tests/distro.sh || status=1
done
if [ "$keep" = 0 ] && [ -n "$made" ]; then
	podman rmi $made >/dev/null
fi
exit $status
