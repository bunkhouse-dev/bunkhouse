# Shared by build.sh and serve.sh: run the pinned tools in rootless podman, at
# low priority and on at most four CPUs. Source it from the site directory.

. ./versions.env
repo=$(cd .. && pwd)

# podman_run ARGS...: a container with the repository at /src.
podman_run() {
  nice -n 10 podman run --rm --cpus=4 -v "$repo":/src "$@"
}

# in_go COMMAND...: run COMMAND at the repository root in the Go image, with the
# module and build caches kept in named volumes.
in_go() {
  podman_run -w /src \
    -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
    -e GOFLAGS='-buildvcs=false -p=4' \
    "$GO_IMAGE" "$@"
}

# in_hugo ARGS...: a container of the Hugo image in site/, as the container's
# root, which rootless podman maps to the user running this, so that what it
# writes in the repository is theirs.
in_hugo() {
  podman_run --user root -w /src/site -v bunkhouse-hugocache:/cache "$@"
}

# make_reference: the command reference, generated from the command tree into
# _generated/commands, which Hugo mounts at content/docs/commands.
make_reference() {
  in_go go test -count=1 ./cmd/bunkhouse -run '^TestCommandReference$' \
    -args -reference /src/site/_generated/commands
}

# pagefind ARGS...: Pagefind's release binary, fetched once into the volume
# bunkhouse-pagefind and checked against the pinned sum, run in the Hugo image.
pagefind() {
  case $(uname -m) in
    x86_64) arch=x86_64 sum=$PAGEFIND_SHA256_X86_64 ;;
    aarch64 | arm64) arch=aarch64 sum=$PAGEFIND_SHA256_AARCH64 ;;
    *) echo "no Pagefind binary for $(uname -m)" >&2; return 1 ;;
  esac
  in_hugo -v bunkhouse-pagefind:/tools \
    -e V="$PAGEFIND_VERSION" -e ARCH="$arch" -e SUM="$sum" \
    --entrypoint sh "$HUGO_IMAGE" -c '
      set -eu
      bin=/tools/pagefind-$V-$ARCH
      if [ ! -x "$bin" ]; then
        tgz=pagefind-v$V-$ARCH-unknown-linux-musl.tar.gz
        wget -q -O "/tmp/$tgz" "https://github.com/Pagefind/pagefind/releases/download/v$V/$tgz"
        echo "$SUM  /tmp/$tgz" | sha256sum -c -s
        tar -xzf "/tmp/$tgz" -C /tmp pagefind
        mv /tmp/pagefind "$bin"
      fi
      exec "$bin" "$@"' pagefind "$@"
}
