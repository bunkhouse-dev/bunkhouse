#!/bin/sh
# Builds and signs a Bunkhouse release, the same way on a laptop and in
# .github/workflows/release.yml. Nothing here reaches the network: Go
# modules come from the module cache only (GOPROXY=off).
#
#   packaging/release/release.sh build vX.Y.Z [OUT]
#   packaging/release/release.sh sign [OUT]
#
# build writes into OUT (default dist/release), unsigned:
#
#   bunkhouse-linux-amd64.tar.gz    the bunkhouse command, for a laptop
#   bunkhouse-linux-arm64.tar.gz    (static, with LICENSE)
#   bunkhouse-darwin-amd64.tar.gz
#   bunkhouse-darwin-arm64.tar.gz
#   bunkhouse-windows-amd64.zip     bunkhouse.exe, with LICENSE
#   bunkhouse-windows-arm64.zip
#   bunkhouse-amd64.deb             the package for machines: the agent, the
#   bunkhouse-arm64.deb             key lookup, the lookup module, the command
#   bunkhouse-x86_64.rpm            the same package for the RHEL family
#   bunkhouse-aarch64.rpm
#   install.sh                      the command's installer, and the machine's,
#   install-machine.sh              with the release key and base-url pinned
#   install.ps1                     the command's installer on Windows, the same
#   VERSION                         the release's version, such as 1.2.3, so that
#                                   the signed SHA256SUMS says which release it is
#
# sign adds, with the private keys:
#
#   bunkhouse-apt.tar.gz            a flat apt repository, apt/: the packages,
#                                   Packages, Release, InRelease, Release.gpg
#                                   and the package key, ready to serve
#   bunkhouse-dnf.tar.gz            a dnf repository, dnf/: the rpms, repodata
#                                   with repomd.xml.asc, and the package key
#   SHA256SUMS                      the SHA-256 of every file above
#   SHA256SUMS.sig                  its SSH signature, namespace bunkhouse-release
#
# build needs Go, dpkg-deb, rpmbuild, tar, gzip, zip and readelf, and a C
# compiler for each package's architecture: cc when it builds for that one,
# else the cross compiler <triplet>-gcc (gcc-aarch64-linux-gnu on Debian and
# Ubuntu). One lookup module goes in both packages of an architecture, so it
# must run with the oldest C library of every supported system: the RHEL
# family's, glibc 2.34. sign needs dpkg-deb, rpm, createrepo_c, gzip, tar,
# sha256sum, ssh-keygen and gpg.
#
# Environment:
#   RELEASE_KEYS     the directory of the pinned public halves
#                    (default packaging/release/keys)
#   DEB_ARCHES       the .debs' architectures (default "amd64 arm64")
#   RPM_ARCHES       the .rpms' architectures, named as Debian names them
#                    (default "amd64 arm64"; empty for no .rpm)
#   SELINUX_PP       build: the SELinux policy module that goes in the
#                    .rpms, built from packaging/selinux by its build.sh
#                    with selinux-policy-devel; needed when RPM_ARCHES is
#                    not empty
#   RELEASE_SSH_KEY  sign: the release key, an OpenSSH private key, as text
#   RELEASE_APT_KEY  sign: the package key, an armored OpenPGP secret key
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
keys=${RELEASE_KEYS:-$root/packaging/release/keys}
deb_arches=${DEB_ARCHES:-amd64 arm64}
rpm_arches=${RPM_ARCHES-amd64 arm64}
# The oldest C library of a supported system: RHEL 9's and Amazon Linux
# 2023's.
glibc_floor=2.34
namespace=bunkhouse-release
module=bunkhouse.io

die() {
	echo "release.sh: $*" >&2
	exit 1
}

# pinned_ssh prints the key lines of allowed_signers: one, or two while the
# release key is rotated.
pinned_ssh() {
	lines=$(grep -v '^[[:space:]]*#' "$keys/allowed_signers" | grep -v '^[[:space:]]*$' || true)
	[ -n "$lines" ] ||
		die "$keys/allowed_signers holds no key: run packaging/release/make-keys.sh once, and commit what it writes"
	if printf '%s\n' "$lines" | grep -vq "^$namespace namespaces=\"$namespace\" ssh-ed25519 [A-Za-z0-9+/=]*\$"; then
		die "each line of $keys/allowed_signers must be: $namespace namespaces=\"$namespace\" ssh-ed25519 KEY"
	fi
	printf '%s\n' "$lines"
}

pinned_apt() {
	grep -q -- '-----BEGIN PGP PUBLIC KEY BLOCK-----' "$keys/apt.asc" ||
		die "$keys/apt.asc holds no key: run packaging/release/make-keys.sh once, and commit what it writes"
}

triplet() {
	case $1 in
	amd64) echo x86_64-linux-gnu ;;
	arm64) echo aarch64-linux-gnu ;;
	*) die "no package architecture $1: amd64 or arm64" ;;
	esac
}

# rpmarch ARCH: rpm's name for the architecture Debian calls ARCH.
rpmarch() {
	t=$(triplet "$1")
	echo "${t%%-*}"
}

# programs ARCH: builds the Go programs into $work/bin-ARCH and the lookup
# module into $work/nss-ARCH, once, and sets bin, lib and glibc: the newest
# C library version the module asks for, which is the oldest it runs with.
programs() {
	bin=$work/bin-$1
	lib=$work/nss-$1/libnss_bunkhouse.so.2
	if [ ! -e "$lib" ]; then
		gobuild linux "$1" "$bin" ./cmd/bunkhoused ./cmd/bunkhouse ./cmd/bunkhouse-authorized-keys
		make -s -C "$root/native/nss" CC="$(cc_for "$1")" BUILD="$work/nss-$1" >/dev/null
	fi
	glibc=$(readelf -V --wide "$lib" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -V | tail -1)
	[ -n "$glibc" ] || die "cannot tell which C library $lib needs"
	[ "$(printf '%s\n%s\n' "$glibc" "$glibc_floor" | sort -V | tail -1)" = "$glibc_floor" ] ||
		die "$lib needs glibc $glibc, and RHEL 9 has $glibc_floor: build it where the C library is no newer"
}

# rpmspec VERSION STAGE: the spec of the .rpm, whose files are staged in
# STAGE. Its scriptlets are the files in packaging/release/rpm, the .deb's
# maintainer scripts for rpm. authselect is required: enrolling a host of
# the RHEL family sets up logins through it.
rpmspec() {
	cat <<EOF
Name: bunkhouse
Version: $1
Release: 1
Summary: real Linux accounts on shared machines, from a signed policy
License: Apache-2.0
URL: https://bunkhouse.io
Requires: systemd
Requires: procps-ng
Requires: authselect
Recommends: git

%description
The host agent bunkhoused, the key lookup that sshd runs, the lookup
module libnss_bunkhouse and the bunkhouse command.

Installing the package changes nothing about logins: bunkhoused enroll
does, and removing the package undoes it, leaving homes in place.

%install
cp -a $2/. %{buildroot}/

%files
%attr(0755,root,root) /usr/sbin/bunkhoused
%attr(0755,root,root) /usr/bin/bunkhouse
%dir %attr(0755,root,root) /usr/libexec/bunkhouse
%attr(0755,root,root) /usr/libexec/bunkhouse/authorized-keys
%attr(0755,root,root) /usr/lib64/libnss_bunkhouse.so.2
%attr(0644,root,root) /usr/lib/systemd/system/bunkhoused.service
%attr(0644,root,root) /etc/pki/rpm-gpg/RPM-GPG-KEY-bunkhouse
%attr(0644,root,root) /usr/share/selinux/packages/bunkhouse.pp
%license /usr/share/licenses/bunkhouse/LICENSE

EOF
	for f in post preun postun; do
		echo "%$f"
		cat "$root/packaging/release/rpm/$f"
		echo
	done
}

# cc_for ARCH prints the C compiler that builds for ARCH.
cc_for() {
	t=$(triplet "$1")
	if [ "$(cc -dumpmachine 2>/dev/null)" = "$t" ]; then
		echo cc
	elif command -v "$t-gcc" >/dev/null; then
		echo "$t-gcc"
	else
		die "no C compiler for $1: install $t-gcc (on Debian and Ubuntu, gcc-$(echo "$t" | sed 's/-linux-gnu$//' | tr _ -)-linux-gnu), or leave $1 out of DEB_ARCHES"
	fi
}

gobuild() { # gobuild GOOS GOARCH DIR PACKAGES...
	goos=$1 goarch=$2 dir=$3
	shift 3
	mkdir -p "$dir"
	(cd "$root" && CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -trimpath \
		-ldflags "-X $module/internal/version.Version=$version" -o "$dir/" "$@")
}

# tgz DIR FILE: a gzipped tar of DIR's content, the same bytes from the
# same files.
tgz() {
	tar -C "$1" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -cf - . | gzip -n -9 >"$2"
}

# zipdir DIR FILE: a zip of the files in DIR, the same bytes from the same
# files: sorted, every time the commit's, no extra attributes.
zipdir() {
	find "$1" -exec touch -h -d "@$epoch" {} +
	rm -f "$2"
	(cd "$1" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | TZ=UTC zip -q -X -D -9 "$2" -@)
}

build() {
	tag=$1
	echo "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' ||
		die "the version must be a tag like v1.2.3 or v1.2.3-rc.1, not $tag"
	version=${tag#v}
	# Debian sorts ~ before anything, so 1.2.3~rc.1 comes before 1.2.3.
	debversion=$(echo "$version" | sed 's/-/~/')
	pinned_ssh >/dev/null
	pinned_apt
	export GOPROXY=off GOFLAGS=-mod=readonly
	epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)}

	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	mkdir -p "$out"
	rm -f "$out"/bunkhouse-* "$out"/install*.sh "$out"/install.ps1 "$out"/VERSION "$out"/SHA256SUMS "$out"/SHA256SUMS.sig
	printf '%s\n' "$version" >"$out/VERSION"

	# The command for laptops.
	for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
		goos=${target%/*} goarch=${target#*/}
		dir=$work/cli-$goos-$goarch
		gobuild "$goos" "$goarch" "$dir" ./cmd/bunkhouse
		cp "$root/LICENSE" "$dir/LICENSE"
		chmod 0755 "$dir/bunkhouse"
		chmod 0644 "$dir/LICENSE"
		tgz "$dir" "$out/bunkhouse-$goos-$goarch.tar.gz"
	done
	for goarch in amd64 arm64; do
		dir=$work/cli-windows-$goarch
		gobuild windows "$goarch" "$dir" ./cmd/bunkhouse
		cp "$root/LICENSE" "$dir/LICENSE"
		zipdir "$dir" "$out/bunkhouse-windows-$goarch.zip"
	done

	# The linker ignores a wrong -X name without a word. This catches it.
	native=$(go env GOARCH)
	if [ "$(go env GOOS)" = linux ] && [ -x "$work/cli-linux-$native/bunkhouse" ]; then
		got=$("$work/cli-linux-$native/bunkhouse" --version)
		[ "$got" = "bunkhouse $version" ] || die "the built command says \"$got\", not \"bunkhouse $version\""
	fi

	# The package for machines, at the paths of C4.
	for arch in $deb_arches; do
		t=$(triplet "$arch")
		programs "$arch"

		pkg=$work/deb-$arch
		install -d -m 0755 "$pkg/DEBIAN" "$pkg/usr/sbin" "$pkg/usr/bin" "$pkg/usr/libexec/bunkhouse" \
			"$pkg/usr/lib/$t" "$pkg/usr/lib/systemd/system" "$pkg/usr/share/keyrings" "$pkg/usr/share/doc/bunkhouse"
		install -m 0755 "$bin/bunkhoused" "$pkg/usr/sbin/bunkhoused"
		install -m 0755 "$bin/bunkhouse-authorized-keys" "$pkg/usr/libexec/bunkhouse/authorized-keys"
		install -m 0755 "$bin/bunkhouse" "$pkg/usr/bin/bunkhouse"
		install -m 0644 "$lib" "$pkg/usr/lib/$t/libnss_bunkhouse.so.2"
		install -m 0644 "$root/packaging/bunkhoused.service" "$pkg/usr/lib/systemd/system/bunkhoused.service"
		install -m 0644 "$keys/apt.asc" "$pkg/usr/share/keyrings/bunkhouse-archive-keyring.asc"
		install -m 0644 "$root/LICENSE" "$pkg/usr/share/doc/bunkhouse/copyright"
		for f in postinst prerm postrm; do
			install -m 0755 "$root/packaging/release/deb/$f" "$pkg/DEBIAN/$f"
		done
		install -m 0644 "$root/packaging/release/deb/triggers" "$pkg/DEBIAN/triggers"
		size=$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
		cat >"$pkg/DEBIAN/control" <<EOF
Package: bunkhouse
Version: $debversion
Architecture: $arch
Maintainer: Bunkhouse
Installed-Size: $size
Depends: libc6 (>= $glibc), systemd, procps
Recommends: git
Section: admin
Priority: optional
Homepage: https://bunkhouse.io
Description: real Linux accounts on shared machines, from a signed policy
 The host agent bunkhoused, the key lookup that sshd runs, the lookup
 module libnss_bunkhouse and the bunkhouse command.
 .
 Installing the package changes nothing about logins: bunkhoused enroll
 does, and removing the package undoes it, leaving homes in place.
EOF
		find "$pkg" -exec touch -h -d "@$epoch" {} +
		SOURCE_DATE_EPOCH=$epoch dpkg-deb --root-owner-group -Zxz --build "$pkg" "$out/bunkhouse-$arch.deb" >/dev/null
	done
	# The same package for the RHEL family, built with rpmbuild from files
	# staged as for the .deb: the lookup module in /usr/lib64, the package
	# key where dnf looks for keys, and the SELinux policy module.
	if [ -n "$rpm_arches" ]; then
		[ -f "${SELINUX_PP:-}" ] ||
			die "SELINUX_PP names no file: build the SELinux policy module with packaging/selinux/build.sh, where selinux-policy-devel is installed"
	fi
	for arch in $rpm_arches; do
		ra=$(rpmarch "$arch")
		programs "$arch"
		stage=$work/rpm-$arch/stage
		install -d -m 0755 "$stage/usr/sbin" "$stage/usr/bin" "$stage/usr/libexec/bunkhouse" "$stage/usr/lib64" \
			"$stage/usr/lib/systemd/system" "$stage/etc/pki/rpm-gpg" "$stage/usr/share/licenses/bunkhouse" \
			"$stage/usr/share/selinux/packages"
		install -m 0755 "$bin/bunkhoused" "$stage/usr/sbin/bunkhoused"
		install -m 0755 "$bin/bunkhouse-authorized-keys" "$stage/usr/libexec/bunkhouse/authorized-keys"
		install -m 0755 "$bin/bunkhouse" "$stage/usr/bin/bunkhouse"
		install -m 0755 "$lib" "$stage/usr/lib64/libnss_bunkhouse.so.2"
		install -m 0644 "$root/packaging/bunkhoused.service" "$stage/usr/lib/systemd/system/bunkhoused.service"
		install -m 0644 "$keys/apt.asc" "$stage/etc/pki/rpm-gpg/RPM-GPG-KEY-bunkhouse"
		install -m 0644 "$root/LICENSE" "$stage/usr/share/licenses/bunkhouse/LICENSE"
		install -m 0644 "$SELINUX_PP" "$stage/usr/share/selinux/packages/bunkhouse.pp"
		rpmspec "$debversion" "$stage" >"$work/rpm-$arch/bunkhouse.spec"
		SOURCE_DATE_EPOCH=$epoch rpmbuild -bb --target "$ra" \
			--define "_topdir $work/rpm-$arch/top" \
			--define "_build_id_links none" --define "debug_package %{nil}" --define "__os_install_post %{nil}" \
			--define "_binary_payload w6.xzdio" --define "_binary_filedigest_algorithm 8" \
			--define "_buildhost reproducible" --define "use_source_date_epoch_as_buildtime 1" \
			--define "clamp_mtime_to_source_date_epoch 1" \
			"$work/rpm-$arch/bunkhouse.spec" >"$work/rpm-$arch/rpmbuild.out" 2>&1 ||
			{ cat "$work/rpm-$arch/rpmbuild.out" >&2; die "rpmbuild failed for $ra"; }
		cp "$work/rpm-$arch/top/RPMS/$ra/bunkhouse-$debversion-1.$ra.rpm" "$out/bunkhouse-$ra.rpm"
	done

	# The install scripts, with the keys and the address pinned.
	pinned_ssh >"$work/keys"
	base=$(grep -v '^[[:space:]]*#' "$root/packaging/release/base-url" | grep -v '^[[:space:]]*$' | head -n 1 || true)
	for script in install.sh install-machine.sh install.ps1; do
		awk -v base="$base" -v keys="$work/keys" '
			$0 == "@RELEASE_KEYS@" { while ((getline line < keys) > 0) print line; next }
			{ gsub(/@RELEASE_BASE@/, base); print }' "$root/packaging/release/$script" >"$out/$script"
		chmod 0755 "$out/$script"
		! grep -q '@RELEASE_' "$out/$script" || die "$script still holds a placeholder"
	done

	echo "built $tag into $out:"
	(cd "$out" && ls -l -- *)
}

sign() {
	[ -n "${RELEASE_SSH_KEY:-}" ] ||
		die "RELEASE_SSH_KEY is empty: it is the release key, a secret of the GitHub environment release (packaging/release/README.md)"
	[ -n "${RELEASE_APT_KEY:-}" ] ||
		die "RELEASE_APT_KEY is empty: it is the package key, a secret of the GitHub environment release (packaging/release/README.md)"
	pinned=$(pinned_ssh)
	pinned_apt
	ls "$out"/bunkhouse-*.deb >/dev/null 2>&1 || die "no packages in $out: run release.sh build first"

	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	umask 077

	# The release key must be the one pinned, or nobody could check what it
	# signs.
	printf '%s\n' "$RELEASE_SSH_KEY" >"$work/ssh-key"
	public=$(ssh-keygen -y -f "$work/ssh-key" 2>/dev/null) || die "RELEASE_SSH_KEY is not an OpenSSH private key without a passphrase"
	set -- $public
	printf '%s\n' "$pinned" | cut -d' ' -f3,4 | grep -qxF "$1 $2" ||
		die "RELEASE_SSH_KEY is not a key pinned in $keys/allowed_signers"

	# The package key, in a keyring of its own, must be the one pinned too.
	export GNUPGHOME="$work/gnupg"
	mkdir -m 0700 "$GNUPGHOME"
	printf '%s\n' "$RELEASE_APT_KEY" | gpg --batch --quiet --import 2>/dev/null ||
		die "RELEASE_APT_KEY is not an armored OpenPGP secret key"
	fpr=$(gpg --batch --with-colons --show-keys "$keys/apt.asc" | awk -F: '$1 == "fpr" { print $10; exit }')
	gpg --batch --list-secret-keys "$fpr" >/dev/null 2>&1 ||
		die "RELEASE_APT_KEY is not the key pinned in $keys/apt.asc"

	# The flat apt repository: deb [signed-by=...] URL ./
	repo=$work/repo/apt
	mkdir -p "$repo"
	: >"$repo/Packages"
	arches=
	for deb in "$out"/bunkhouse-*.deb; do
		name=$(dpkg-deb -f "$deb" Package)_$(dpkg-deb -f "$deb" Version)_$(dpkg-deb -f "$deb" Architecture).deb
		arches="$arches $(dpkg-deb -f "$deb" Architecture)"
		cp "$deb" "$repo/$name"
		{
			dpkg-deb -f "$deb"
			echo "Filename: ./$name"
			echo "Size: $(wc -c <"$deb" | tr -d ' ')"
			echo "SHA256: $(sha256sum "$deb" | cut -d' ' -f1)"
			echo
		} >>"$repo/Packages"
	done
	gzip -n -9 -k "$repo/Packages"
	{
		echo "Origin: Bunkhouse"
		echo "Label: Bunkhouse"
		echo "Date: $(LC_ALL=C date -u -R)"
		echo "Architectures:$arches"
		echo "Description: Bunkhouse packages"
		echo "SHA256:"
		for f in Packages Packages.gz; do
			echo " $(sha256sum "$repo/$f" | cut -d' ' -f1) $(wc -c <"$repo/$f" | tr -d ' ') $f"
		done
	} >"$repo/Release"
	gpg --batch --quiet --local-user "$fpr" --digest-algo SHA512 --clearsign -o "$repo/InRelease" "$repo/Release"
	gpg --batch --quiet --local-user "$fpr" --digest-algo SHA512 --armor --detach-sign -o "$repo/Release.gpg" "$repo/Release"
	# Checked with the pinned key alone, in a keyring of its own.
	mkdir -m 0700 "$work/pinned"
	GNUPGHOME=$work/pinned gpg --batch --quiet --import "$keys/apt.asc" 2>/dev/null
	for f in InRelease "Release.gpg Release"; do
		# shellcheck disable=SC2086
		(cd "$repo" && GNUPGHOME=$work/pinned gpg --batch --quiet --verify $f 2>/dev/null) ||
			die "${f%% *} does not check against $keys/apt.asc"
	done
	cp "$keys/apt.asc" "$repo/bunkhouse-archive-keyring.asc"
	chmod -R a+rX "$work/repo"
	epoch=${SOURCE_DATE_EPOCH:-$(date +%s)}
	umask 022
	tgz "$work/repo" "$out/bunkhouse-apt.tar.gz"

	# The dnf repository, for a .repo file with baseurl=URL/dnf and
	# repo_gpgcheck=1: repomd.xml is signed with the package key, and holds
	# the checksums that vouch for each package, as Release does for apt.
	if ls "$out"/bunkhouse-*.rpm >/dev/null 2>&1; then
		drepo=$work/dnfrepo/dnf
		mkdir -p "$drepo"
		for f in "$out"/bunkhouse-*.rpm; do
			cp "$f" "$drepo/$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$f" 2>/dev/null)"
		done
		createrepo_c --quiet --general-compress-type=gz --revision "$epoch" "$drepo" >/dev/null || die "createrepo_c failed"
		gpg --batch --quiet --local-user "$fpr" --digest-algo SHA512 --armor --detach-sign \
			-o "$drepo/repodata/repomd.xml.asc" "$drepo/repodata/repomd.xml"
		(cd "$drepo/repodata" && GNUPGHOME=$work/pinned gpg --batch --quiet --verify repomd.xml.asc repomd.xml 2>/dev/null) ||
			die "repomd.xml.asc does not check against $keys/apt.asc"
		cp "$keys/apt.asc" "$drepo/RPM-GPG-KEY-bunkhouse"
		chmod -R a+rX "$work/dnfrepo"
		tgz "$work/dnfrepo" "$out/bunkhouse-dnf.tar.gz"
	fi

	# SHA256SUMS of everything, and its signature.
	rm -f "$out/SHA256SUMS" "$out/SHA256SUMS.sig"
	(cd "$out" && sha256sum -- * >"$work/SHA256SUMS")
	install -m 0644 "$work/SHA256SUMS" "$out/SHA256SUMS"
	ssh-keygen -q -Y sign -f "$work/ssh-key" -n "$namespace" "$out/SHA256SUMS" 2>/dev/null ||
		die "ssh-keygen could not sign SHA256SUMS"
	ssh-keygen -q -Y verify -f "$keys/allowed_signers" -I "$namespace" -n "$namespace" \
		-s "$out/SHA256SUMS.sig" <"$out/SHA256SUMS" >/dev/null ||
		die "SHA256SUMS.sig does not check against $keys/allowed_signers"
	echo "signed $out:"
	cat "$out/SHA256SUMS"
}

case ${1:-} in
build)
	[ $# -ge 2 ] || die "usage: release.sh build vX.Y.Z [OUT]"
	out=$(mkdir -p "${3:-$root/dist/release}" && cd "${3:-$root/dist/release}" && pwd)
	build "$2"
	;;
sign)
	out=$(cd "${2:-$root/dist/release}" && pwd)
	sign
	;;
*)
	echo "usage: release.sh build vX.Y.Z [OUT] | release.sh sign [OUT]" >&2
	exit 2
	;;
esac
