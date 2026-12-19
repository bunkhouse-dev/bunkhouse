#!/bin/sh
# Installs Bunkhouse on a Debian, Ubuntu or RHEL-family machine, as root, and enrolls it
# when given bunkhoused enroll's options: the line bunkhouse machine add
# prints.
#
#   curl -fsSL https://bunkhouse.io/install-machine.sh | sudo sh -s -- -anchor ... -bundle ... -tags ...
#
# It downloads the package for this machine with SHA256SUMS and the signature
# of SHA256SUMS, checks the signature against Bunkhouse's release key, pinned
# below, and the package against SHA256SUMS, and installs it with apt-get, or
# dnf on the RHEL family.
# Installing changes nothing about logins. Given options, it then runs
# bunkhoused enroll with them, which sets the machine up and prints its entry
# for bunkhouse machine accept. Without options it only installs.
#
#   BUNKHOUSE_VERSION       a release, such as v1.0.0 (default: the latest),
#                           through GitHub; refused with another address
#   BUNKHOUSE_RELEASE_URL   where the release's files are, in place of the
#                           address below
#
# While the repository is private there is no such address: give root a
# GITHUB_TOKEN that can read the repository (sudo GITHUB_TOKEN=... sh), or run
# bunkhouse machine add --ssh from a laptop, which copies the package over.
set -eu

repo=bunkhouse-dev/bunkhouse
api=${BUNKHOUSE_GITHUB_API:-https://api.github.com}
# Pinned when the release is built, from packaging/release/keys/allowed_signers
# and packaging/release/base-url.
release_keys='
@RELEASE_KEYS@
'
url=${BUNKHOUSE_RELEASE_URL:-@RELEASE_BASE@}
version=${BUNKHOUSE_VERSION:-}

die() {
	echo "install-machine.sh: $*" >&2
	exit 1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 077

need() {
	command -v "$1" >/dev/null || die "$1 is not installed: $2"
}

# An address serves one release. GitHub's address of the latest release has
# one beside it for each release; any other cannot be pinned to a version.
if [ -n "$url" ] && [ -n "$version" ]; then
	case $url in
	*/releases/latest/download | */releases/latest/download/) url=${url%/}; url=${url%/latest/download}/download/$version ;;
	*) die "BUNKHOUSE_VERSION cannot choose a release at $url, which serves one release, so nothing was installed: set BUNKHOUSE_RELEASE_URL to where release $version's files are, and leave BUNKHOUSE_VERSION unset" ;;
	esac
fi

# fetch NAME: downloads the release's file NAME into $tmp.
fetch() {
	if [ -n "$url" ]; then
		need curl "install it, then run this again"
		curl -fsSL --retry 3 -o "$tmp/$1" "$url/$1" || die "could not download $url/$1"
	elif command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
		gh release download $version --repo "$repo" --pattern "$1" --dir "$tmp" --clobber ||
			die "gh could not download $1 from $repo${version:+ $version}: check that your login can read the repository"
	elif [ -n "${GITHUB_TOKEN:-}" ]; then
		from_api "$1"
	else
		die "$repo is private for now, so the download needs your GitHub login: log in with gh auth login, or set GITHUB_TOKEN to a token that can read the repository"
	fi
}

# from_api NAME: downloads NAME through GitHub's API with GITHUB_TOKEN.
from_api() {
	if [ ! -f "$tmp/release.json" ]; then
		need curl "install it, then run this again"
		printf 'Authorization: Bearer %s\n' "$GITHUB_TOKEN" >"$tmp/auth"
		curl -fsSL -H @"$tmp/auth" -H 'Accept: application/vnd.github+json' -o "$tmp/release.json" \
			"$api/repos/$repo/releases/${version:+tags/}${version:-latest}" ||
			die "could not find the release${version:+ $version} of $repo: check that GITHUB_TOKEN can read the repository"
	fi
	# The asset's API address is in the same object as its name.
	asset=$(tr -d '\n' <"$tmp/release.json" | tr '{}' '\n\n' | grep "\"name\": *\"$1\"" |
		sed -n 's/.*"url": *"\([^"]*\/releases\/assets\/[0-9][0-9]*\)".*/\1/p' | head -n 1)
	[ -n "$asset" ] || die "the release has no file $1"
	curl -fsSL -H @"$tmp/auth" -H 'Accept: application/octet-stream' -o "$tmp/$1" "$asset" ||
		die "could not download $1 from $repo"
}

# verify NAME: checks SHA256SUMS's signature, then NAME against it.
verify() {
	printf '%s\n' "$release_keys" | grep . >"$tmp/allowed_signers"
	ssh-keygen -Y verify -f "$tmp/allowed_signers" -I bunkhouse-release -n bunkhouse-release \
		-s "$tmp/SHA256SUMS.sig" <"$tmp/SHA256SUMS" >/dev/null 2>&1 ||
		die "SHA256SUMS is not signed by Bunkhouse's release key, so nothing was installed. Do not use these files; report it to the Bunkhouse maintainers"
	want=$(awk -v f="$1" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
	if command -v sha256sum >/dev/null; then
		got=$(sha256sum "$tmp/$1" | cut -d' ' -f1)
	else
		got=$(shasum -a 256 "$tmp/$1" | cut -d' ' -f1)
	fi
	[ -n "$want" ] && [ "$got" = "$want" ] ||
		die "$1 is not the file SHA256SUMS lists, so nothing was installed. Do not use it; download it again, and report it if it happens again"
}

[ "$(id -u)" = 0 ] || die "run it as root: curl ... | sudo sh -s -- ..."
[ -r /etc/os-release ] && . /etc/os-release
# The same check as bunkhoused enroll's (internal/osrelease).
system=${PRETTY_NAME:-${ID:-a system that does not say which it is} ${VERSION_ID:-}}
major=${VERSION_ID:-}
major=${major%%.*}
case " ${ID:-} ${ID_LIKE:-} " in
*" debian "* | *" ubuntu "*) family=debian ;;
*)
	if [ "${ID:-}" = amzn ]; then
		[ "$major" = 2023 ] || die "this machine runs $system, and of Amazon Linux Bunkhouse supports Amazon Linux 2023"
	else
		case " ${ID:-} ${ID_LIKE:-} " in
		*" rhel "* | *" centos "* | *" fedora "*) ;;
		*) die "this machine runs $system, and Bunkhouse supports Debian, Ubuntu, and the RHEL family from version 9 (RHEL, Rocky, Alma and Amazon Linux 2023)" ;;
		esac
		case $major in
		9 | 10) ;;
		*) die "this machine runs $system, and Bunkhouse supports the RHEL family from version 9: version 8's OpenSSH and systemd are too old" ;;
		esac
	fi
	family=rhel
	;;
esac
if [ $family = debian ]; then
	need dpkg "this machine has no dpkg"
	need ssh-keygen "it checks the signature; apt-get install openssh-client, then run this again"
	arch=$(dpkg --print-architecture)
	case $arch in
	amd64 | arm64) ;;
	*) die "there is no Bunkhouse package for $arch: only amd64 and arm64" ;;
	esac
	file=bunkhouse-$arch.deb
else
	need rpm "this machine has no rpm"
	need dnf "this machine has no dnf"
	need ssh-keygen "it checks the signature; dnf install openssh, then run this again"
	arch=$(uname -m)
	case $arch in
	x86_64 | aarch64) ;;
	*) die "there is no Bunkhouse package for $arch: only x86_64 and aarch64" ;;
	esac
	file=bunkhouse-$arch.rpm
fi

fetch SHA256SUMS
fetch SHA256SUMS.sig
fetch "$file"
verify "$file"

# apt reads the package as its own user.
chmod 0755 "$tmp"
chmod 0644 "$tmp/$file"
if [ $family = debian ]; then
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -q || die "apt-get update failed: fix the machine's package sources, then run this again"
	apt-get install -y -q "$tmp/$file" || die "apt-get could not install $file"
else
	# dnf takes what the package needs, authselect among them, from the
	# machine's own package sources.
	dnf install -y -q "$tmp/$file" || die "dnf could not install $file"
fi
rm -rf "$tmp"
echo "Installed $(bunkhouse --version)."

[ $# -gt 0 ] || exit 0
status=0
bunkhoused enroll "$@" || status=$?
exit $status
