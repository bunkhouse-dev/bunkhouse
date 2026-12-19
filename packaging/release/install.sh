#!/bin/sh
# Installs the bunkhouse command on a Mac or a Linux laptop, without root.
#
#   gh release download --repo bunkhouse-dev/bunkhouse --pattern install.sh --output - | sh
#
# It picks the file for this system, downloads it with SHA256SUMS and the
# signature of SHA256SUMS, checks the signature against Bunkhouse's release
# key, pinned below, and the file against SHA256SUMS, and puts bunkhouse in
# ~/.local/bin. Nothing is installed unless every check passes.
#
#   BUNKHOUSE_INSTALL_DIR   where to put it (default ~/.local/bin)
#   BUNKHOUSE_VERSION       a release, such as v1.0.0 (default: the latest),
#                           through GitHub; refused with another address
#   BUNKHOUSE_RELEASE_URL   where the release's files are, in place of the
#                           address below
#
# While the repository is private there is no such address: the files come
# through GitHub with your own login, gh's or a GITHUB_TOKEN that can read
# the repository.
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
dir=${BUNKHOUSE_INSTALL_DIR:-$HOME/.local/bin}

die() {
	echo "install.sh: $*" >&2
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

need ssh-keygen "it checks the signature; install OpenSSH, then run this again"

case $(uname -s) in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) die "there is no bunkhouse command for $(uname -s): only macOS and Linux" ;;
esac
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "there is no bunkhouse command for $(uname -m): only amd64 and arm64" ;;
esac
# A shell under Rosetta says x86_64 on an Apple chip.
if [ $os = darwin ] && [ $arch = amd64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
	arch=arm64
fi
file=bunkhouse-$os-$arch.tar.gz

fetch SHA256SUMS
fetch SHA256SUMS.sig
fetch "$file"
verify "$file"

mkdir "$tmp/x"
tar -xzf "$tmp/$file" -C "$tmp/x" || die "could not unpack $file"
mkdir -p "$dir" || die "could not make $dir: set BUNKHOUSE_INSTALL_DIR to a directory of yours"
umask 022
cp "$tmp/x/bunkhouse" "$dir/.bunkhouse.new" && chmod 0755 "$dir/.bunkhouse.new" &&
	mv -f "$dir/.bunkhouse.new" "$dir/bunkhouse" || die "could not write $dir/bunkhouse"

echo "Installed $("$dir/bunkhouse" --version) in $dir."
case ":$PATH:" in
*":$dir:"*) ;;
*)
	case ${SHELL:-} in
	*/zsh) profile='~/.zprofile' ;;
	*/bash) profile='~/.bashrc' ;;
	*) profile='~/.profile' ;;
	esac
	echo "$dir is not on your PATH. Add it, then open a new terminal:"
	echo "  echo 'export PATH=\"$dir:\$PATH\"' >>$profile"
	;;
esac
