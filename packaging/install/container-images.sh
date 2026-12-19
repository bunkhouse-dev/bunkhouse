# What the container test drivers share about images: sourced, not run.
# An image is Debian's or Ubuntu's, named as on Docker Hub (debian:13), or
# one of the RHEL family, named in full
# (docker.io/rockylinux/rockylinux:9, quay.io/almalinuxorg/almalinux:9,
# docker.io/library/amazonlinux:2023).

# image_ref IMAGE: the image's full name.
image_ref() {
	case $1 in
	*/*) echo "$1" ;;
	*) echo "docker.io/library/$1" ;;
	esac
}

# rhel IMAGE: whether IMAGE is of the RHEL family.
rhel() {
	case $1 in
	*rocky* | *alma* | *amazonlinux* | *rhel* | *ubi*) return 0 ;;
	*) return 1 ;;
	esac
}

# prepare IMAGE ROLE: the shell that installs what ROLE needs and then
# boots systemd, or sleeps for the laptop. ROLE is one of
#   host      a host built from source: a compiler, OpenSSH, sudo, Git,
#             zsh, newuidmap and logind's PAM module
#   release   a host for the release: OpenSSH, sudo, Git, zsh, curl and
#             Python, no compiler
#   laptop    OpenSSH's client and Git, without systemd
# On the RHEL family it installs authselect too, which the .rpm requires,
# and enables sshd.service, which Debian's package enables itself. It also
# gives /etc/shadow mode 0400 in place of 0000: in a rootless container
# sudo, even run by root, cannot read a /etc/shadow that only capabilities
# let root read, so PAM refuses root's sudo -l -U, which the agent runs.
prepare() {
	if rhel "$1"; then
		case $2 in
		host) p="systemd systemd-pam openssh-server openssh-clients sudo procps-ng git-core shadow-utils util-linux zsh gcc glibc-devel make findutils diffutils authselect" ;;
		release) p="systemd systemd-pam openssh-server openssh-clients sudo procps-ng git-core shadow-utils util-linux zsh findutils diffutils tar gzip python3 authselect" ;;
		laptop) p="openssh-clients git-core procps-ng findutils" ;;
		esac
		echo "dnf install -y -q --setopt=install_weak_deps=False $p >/dev/null 2>&1 &&"
		if [ "$2" = laptop ]; then
			echo "touch /ready; exec sleep infinity"
		else
			echo "systemctl enable sshd.service >/dev/null 2>&1 && chmod 0400 /etc/shadow && touch /ready; exec /usr/lib/systemd/systemd"
		fi
		return
	fi
	case $2 in
	host) p="systemd systemd-sysv dbus libpam-systemd openssh-server openssh-client sudo procps git uidmap zsh gcc libc6-dev make" ;;
	release) p="systemd systemd-sysv dbus libpam-systemd openssh-server openssh-client sudo procps git zsh curl ca-certificates python3" ;;
	laptop) p="openssh-client git ca-certificates procps" ;;
	esac
	echo "apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $p >/dev/null 2>&1 &&"
	if [ "$2" = laptop ]; then
		echo "touch /ready; exec sleep infinity"
	else
		echo "touch /ready; exec /lib/systemd/systemd"
	fi
}
