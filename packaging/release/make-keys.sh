#!/bin/sh
# Run once, by the repository's owner, on a machine they trust: makes the two
# release keys, stores their private halves as secrets of the GitHub
# environment release, and writes their public halves into
# packaging/release/keys/ to be committed. The private halves exist only in
# a temporary directory, removed at the end, and in GitHub.
#
#   packaging/release/make-keys.sh [OWNER/REPO]   (default bunkhouse-dev/bunkhouse)
#
# It also makes the environment, if it is not there, and lets only tags
# named v* deploy to it, so that only a release run reads the keys.
#
# Needs gh, logged in as an admin of the repository, ssh-keygen and gpg.
# Refuses to replace keys that are pinned already: replacing them is a key
# rotation, which every installed copy of install.sh and every machine's
# package notices (packaging/release/README.md).
set -eu

repo=${1:-bunkhouse-dev/bunkhouse}
here=$(cd "$(dirname "$0")" && pwd)
keys=$here/keys

die() {
	echo "make-keys.sh: $*" >&2
	exit 1
}

for tool in gh ssh-keygen gpg; do
	command -v $tool >/dev/null || die "$tool is not installed"
done
gh auth status >/dev/null 2>&1 || die "gh is not logged in: run gh auth login"
if grep -v '^[[:space:]]*#' "$keys/allowed_signers" | grep -q . || grep -q 'BEGIN PGP' "$keys/apt.asc"; then
	die "keys are pinned in $keys already; to replace them, follow the rotation in packaging/release/README.md"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 077

# The environment, deployed to by v* tags only.
gh api -X PUT "repos/$repo/environments/release" --silent \
	-F 'deployment_branch_policy[protected_branches]=false' \
	-F 'deployment_branch_policy[custom_branch_policies]=true'
if ! gh api "repos/$repo/environments/release/deployment-branch-policies" --jq '.branch_policies[] | select(.type == "tag") | .name' | grep -qx 'v\*'; then
	gh api -X POST "repos/$repo/environments/release/deployment-branch-policies" --silent -f name='v*' -f type=tag
fi

# The release key: SSH, Ed25519, no passphrase, since releases run
# unattended.
ssh-keygen -q -t ed25519 -N '' -C bunkhouse-release -f "$tmp/release"

# The package key: OpenPGP, Ed25519, signing only, in a keyring of its own.
export GNUPGHOME="$tmp/gnupg"
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key 'Bunkhouse packages' ed25519 sign never
fpr=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
gpg --batch --armor --export-secret-keys "$fpr" >"$tmp/apt-secret.asc"

gh secret set RELEASE_SSH_KEY --env release --repo "$repo" <"$tmp/release"
gh secret set RELEASE_APT_KEY --env release --repo "$repo" <"$tmp/apt-secret.asc"

umask 022
{
	grep '^#' "$keys/allowed_signers" | grep -v '^# No key yet' | sed '$ { /^#$/d; }'
	echo "bunkhouse-release namespaces=\"bunkhouse-release\" $(cut -d' ' -f1,2 "$tmp/release.pub")"
} >"$tmp/allowed_signers"
mv "$tmp/allowed_signers" "$keys/allowed_signers"
gpg --batch --armor --export "$fpr" >"$keys/apt.asc"

echo "Stored RELEASE_SSH_KEY and RELEASE_APT_KEY in the environment release of $repo."
echo "Pinned the public halves in $keys: commit them, then tag a release."
echo "Package key fingerprint: $fpr"
