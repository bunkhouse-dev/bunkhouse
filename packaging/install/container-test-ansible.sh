#!/bin/sh
# Runs the Ansible role packaging/ansible/roles/bunkhouse_agent end to end
# in a throwaway rootless container that boots systemd: Debian 13 by
# default, or an image of the RHEL family named in full
# (container-images.sh), with the ansible-core it ships.
#
# First, in the Go image, it builds the package for this machine's
# architecture with packaging/release/release.sh when the repository has
# it, and otherwise at the same paths with the Makefile here and
# dpkg-deb, and the .rpm with the SELinux policy module built in Rocky
# Linux 9; makes a throwaway release key, and with it SHA256SUMS and its
# signature; and builds the bundle maker (internal/agent/enroll/e2etest).
# Then the container installs OpenSSH, sudo and ansible-core from the
# distribution, and runs container-run-ansible.sh, which runs the role
# against the container itself (connection local). Ansible is installed in
# the container only. Nothing is kept: the container and dist/ansible-test
# are removed, and no image is built.
#
#   packaging/install/container-test-ansible.sh [debian:13 docker.io/rockylinux/rockylinux:9 ...]
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
. "$here/packaging/install/container-images.sh"
images=${*:-debian:13}
limit="--cpus=4"
rm -rf "$here/dist/ansible-test"
mkdir -p "$here/dist/ansible-test"
trap 'rm -rf "$here/dist/ansible-test"' EXIT
if [ -x "$here/packaging/release/release.sh" ]; then
	nice -n 10 podman run --rm $limit -v "$here:/src" -w /src docker.io/rockylinux/rockylinux:9 sh -c '
		dnf install -y -q selinux-policy-devel >/dev/null && packaging/selinux/build.sh dist/ansible-test/bunkhouse.pp'
fi

nice -n 10 podman run --rm $limit -v bunkhouse-gomod:/go/pkg/mod -v bunkhouse-gocache:/root/.cache/go-build \
	-v "$here:/src" -w /src docker.io/library/golang:1.27.5 sh -c '
	set -e
	t=/src/dist/ansible-test
	arch=$(dpkg --print-architecture)
	pkgs=bunkhouse-$arch.deb
	mkdir -p $t/out $t/secret
	(umask 077; ssh-keygen -q -t ed25519 -N "" -C bunkhouse-release -f $t/secret/release)
	echo "bunkhouse-release namespaces=\"bunkhouse-release\" $(cut -d" " -f1,2 $t/secret/release.pub)" >$t/allowed_signers
	if [ -x packaging/release/release.sh ]; then
		# The release build, for this architecture, with throwaway keys
		# pinned in place of the release keys.
		mkdir -p $t/pinned
		cp $t/allowed_signers $t/pinned/allowed_signers
		(umask 077
		export GNUPGHOME=$t/secret/gnupg
		mkdir -m 0700 $GNUPGHOME
		gpg --batch --quiet --passphrase "" --quick-gen-key "Bunkhouse packages" ed25519 sign never 2>/dev/null
		gpg --batch --armor --export >$t/pinned/apt.asc)
		apt-get update -qq >/dev/null
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends rpm zip >/dev/null 2>&1
		DEB_ARCHES=$arch RPM_ARCHES=$arch SELINUX_PP=$t/bunkhouse.pp RELEASE_KEYS=$t/pinned \
			packaging/release/release.sh build v1.0.0 $t/out >/dev/null
		pkgs="$pkgs $(cd $t/out && ls bunkhouse-*.rpm)"
		echo "  built: $pkgs with packaging/release/release.sh"
	else
		# The package at the paths of C4, as release.sh lays it out; its
		# prerm unenrolls an enrolled host, as the release package does.
		make -s -C packaging/install build BUILD=$t/build >/dev/null
		pkg=$t/pkg
		make -s -C packaging/install install BUILD=$t/build DESTDIR=$pkg >/dev/null
		install -D -m 0644 packaging/bunkhoused.service $pkg/usr/lib/systemd/system/bunkhoused.service
		install -d -m 0755 $pkg/DEBIAN
		printf "%s\n" "Package: bunkhouse" "Version: 1.0.0" "Architecture: $arch" "Maintainer: Bunkhouse" \
			"Depends: systemd, procps" "Section: admin" "Priority: optional" \
			"Description: real Linux accounts on shared machines, from a signed policy" >$pkg/DEBIAN/control
		printf "%s\n" "#!/bin/sh" "set -e" \
			"if [ \"\$1\" = remove ] && [ -e /etc/bunkhouse/agent.json ]; then /usr/sbin/bunkhoused unenroll; fi" >$pkg/DEBIAN/prerm
		printf "%s\n" "#!/bin/sh" "set -e" \
			"if [ \"\$1\" = purge ]; then rm -rf /var/lib/bunkhouse /etc/bunkhouse; fi" \
			"if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi" >$pkg/DEBIAN/postrm
		chmod 0755 $pkg/DEBIAN/prerm $pkg/DEBIAN/postrm
		dpkg-deb --root-owner-group --build $pkg $t/out/bunkhouse-$arch.deb >/dev/null
		rm -rf $pkg $t/build
		echo "  built: bunkhouse-$arch.deb at the paths of C4 (packaging/release/release.sh is not in this tree)"
	fi
	(cd $t/out && sha256sum $pkgs >SHA256SUMS)
	ssh-keygen -q -Y sign -f $t/secret/release -n bunkhouse-release $t/out/SHA256SUMS
	rm -rf $t/secret
	CGO_ENABLED=0 go test -c -o $t/e2e.test ./internal/agent/enroll/e2etest
'

status=0
for image in $images; do
	name=bunkhouse-ansible-$(echo "${image##*/}" | tr ':.' '--')-$$
	podman rm -f "$name" >/dev/null 2>&1 || true
	if rhel "$image"; then
		setup="dnf install -y -q ansible-core >/dev/null 2>&1 && $(prepare "$image" release)"
	else
		setup="apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ansible-core python3-apt >/dev/null 2>&1 && $(prepare "$image" release)"
	fi
	nice -n 10 podman run -d --name "$name" $limit --systemd=always -v "$here:/src:ro" \
		"$(image_ref "$image")" bash -c "$setup" >/dev/null
	ready=0
	for _ in $(seq 1 150); do
		if podman exec "$name" test -e /ready 2>/dev/null; then ready=1; break; fi
		if [ "$(podman inspect -f '{{.State.Running}}' "$name")" != true ]; then break; fi
		sleep 2
	done
	if [ $ready = 1 ]; then
		podman exec "$name" systemctl is-system-running --wait >/dev/null 2>&1 || true
		nice -n 10 podman exec "$name" bash /src/packaging/install/container-run-ansible.sh || status=1
	else
		echo "== $image: the container did not come up"; podman logs "$name" | tail -20; status=1
	fi
	podman rm -f "$name" >/dev/null
done
exit $status
