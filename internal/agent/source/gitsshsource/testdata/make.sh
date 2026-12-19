#!/bin/sh
# Makes the packs and transcripts in this directory with real Git. Run it
# from the module root in the Go container, which has Git:
#
#	podman run --rm -v "$PWD:/src" -w /src docker.io/library/golang:1.27.5 \
#		sh internal/agent/source/gitsshsource/testdata/make.sh
#
# The repository has three commits on main. Each changes bundle.json a
# little, so that packs of the whole history hold deltas; the last adds a
# near copy of it in sub/dir/copy.json, so that a pack of that commit
# alone can hold a delta too. Names, times and content are fixed, so the
# hashes are the same on every run.
set -eu
out=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

export GIT_AUTHOR_NAME=builder GIT_AUTHOR_EMAIL=builder@example.invalid
export GIT_COMMITTER_NAME=builder GIT_COMMITTER_EMAIL=builder@example.invalid
export GIT_CONFIG_NOSYSTEM=1 HOME="$work"

bundle() { # bundle SERIAL: about 20 KB of JSON that differs by serial
	printf '{"serial": %d, "hosts": [\n' "$1"
	i=0
	while [ $i -lt 300 ]; do
		printf '  {"name": "host-%04d", "key": "ed25519:%08d", "tags": ["dev"]},\n' $i $((i * 7919 % 99991))
		i=$((i + 1))
	done
	printf '  {"name": "last", "serial": %d}\n]}\n' "$1"
}

git init -q -b main repo
cd repo
printf 'Published bundles.\n' >README
for n in 1 2 3; do
	bundle $n >bundle.json
	if [ $n = 3 ]; then
		mkdir -p sub/dir
		bundle 4 >sub/dir/copy.json
	fi
	git add -A
	GIT_AUTHOR_DATE="2026-12-1${n}T09:30:00Z" GIT_COMMITTER_DATE="2026-12-1${n}T09:30:00Z" \
		git commit -q -m "Publish serial $n"
	git rev-parse HEAD >"$out/commit$n.txt"
	bundle $n >"$out/bundle$n.json"
done
bundle 4 >"$out/copy.json"
git repack -q -a -d --window=10 --depth=50

# Packs of the whole history: with offset deltas, with reference deltas,
# and with no deltas at all.
git rev-list --objects --all >"$work/objects"
git pack-objects -q --stdout --window=10 --depth=50 --delta-base-offset <"$work/objects" >"$out/history-ofs.pack"
git pack-objects -q --stdout --window=10 --depth=50 <"$work/objects" >"$out/history-ref.pack"
git pack-objects -q --stdout --window=0 --no-reuse-delta <"$work/objects" >"$out/history-nodelta.pack"

# A real upload-pack answering a depth-1 fetch of main, in protocol
# version 2 and in version 0. The requests are what gitsshsource sends.
head=$(cat "$out/commit3.txt")
pkt() { printf '%04x%s' $((${#1} + 4)) "$1"; }
{
	pkt "command=ls-refs
"
	pkt "object-format=sha1
"
	printf 0001
	pkt "ref-prefix refs/heads/main
"
	printf 0000
	pkt "command=fetch
"
	pkt "object-format=sha1
"
	printf 0001
	pkt "no-progress
"
	pkt "ofs-delta
"
	pkt "deepen 1
"
	pkt "want $head
"
	pkt "done
"
	printf 0000
} >"$out/v2.request"
GIT_PROTOCOL=version=2 git upload-pack "$work/repo" <"$out/v2.request" >"$out/v2.response"

{
	pkt "want $head side-band-64k ofs-delta shallow no-progress
"
	pkt "deepen 1
"
	printf 0000
	pkt "done
"
} >"$out/v0.request"
git upload-pack "$work/repo" <"$out/v0.request" >"$out/v0.response"
git --version >"$out/git-version.txt"
