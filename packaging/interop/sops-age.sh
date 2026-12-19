#!/bin/sh
# Checks internal/sopsfile against the real sops and age programs: fetches
# pinned release binaries, checks each against its SHA-256, and runs
# TestInterop with them. What Seal writes must open with `sops decrypt` and
# `age --decrypt`; what sops and age write must open with ours.
#
# Run from the repository root with Go on the PATH, as CI does, or in the
# golang container:
#   podman run --rm -v "$PWD:/src" -w /src docker.io/library/golang:1.27.5 \
#       packaging/interop/sops-age.sh
#
# To move to a new release, change the version and both digests below. The
# sops digests are in its release's checksums file; age publishes none
# beside its archives, so take them from the release's asset list and check
# them against the archive's .proof (Sigsum) file.
set -eu

sops_version=v3.13.3
age_version=v1.4.0
case $(uname -m) in
x86_64)
	arch=amd64
	sops_sha256=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
	age_sha256=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd
	;;
aarch64 | arm64)
	arch=arm64
	sops_sha256=53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77
	age_sha256=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436
	;;
*)
	echo "sops-age.sh: no pinned binaries for $(uname -m)" >&2
	exit 1
	;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# fetch URL FILE SHA256: download, and stop unless the digest matches.
fetch() {
	curl -fsSL --retry 3 -o "$work/$2" "$1"
	echo "$3  $work/$2" | sha256sum -c --quiet - || {
		echo "sops-age.sh: $2 does not match its pinned SHA-256" >&2
		exit 1
	}
}
fetch "https://github.com/getsops/sops/releases/download/$sops_version/sops-$sops_version.linux.$arch" sops "$sops_sha256"
fetch "https://github.com/FiloSottile/age/releases/download/$age_version/age-$age_version-linux-$arch.tar.gz" age.tar.gz "$age_sha256"
chmod 755 "$work/sops"
tar -xzf "$work/age.tar.gz" -C "$work" age/age

out="$work/test.log"
if ! BUNKHOUSE_SOPS="$work/sops" BUNKHOUSE_AGE="$work/age/age" \
	go test -count=1 -v -run '^TestInterop$' ./internal/sopsfile/ >"$out" 2>&1; then
	cat "$out"
	exit 1
fi
cat "$out"
# A skip would also pass; the test has to have run.
grep -q -- '^--- PASS: TestInterop ' "$out"
