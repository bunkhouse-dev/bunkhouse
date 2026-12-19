#!/bin/sh
# Builds bunkhouse.pp from the module's source here with the SELinux
# policy development files (selinux-policy-devel), into OUT.
#
#   packaging/selinux/build.sh OUT
#
# The release builds it in a Rocky 9 container, whose policy every RHEL 9
# and 10 machine and Amazon Linux 2023 can load.
set -eu
out=${1:?usage: build.sh OUT}
src=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$src/bunkhouse.te" "$src/bunkhouse.fc" "$src/bunkhouse.if" "$work/"
make -s -C "$work" -f /usr/share/selinux/devel/Makefile bunkhouse.pp >/dev/null
mkdir -p "$(dirname "$out")"
cp "$work/bunkhouse.pp" "$out"
