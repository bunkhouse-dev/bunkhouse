# Releases

A release is a tag `vX.Y.Z` (or `vX.Y.Z-rc.N`) on `main`. Pushing the tag runs
[release.yml](../../.github/workflows/release.yml): it checks that the tag is on
`main`, runs CI, builds with `release.sh build`, signs with `release.sh sign` in the
GitHub environment `release`, and makes a GitHub Release with the files. Nobody signs
by hand.

| File | What it is |
| :-- | :-- |
| `bunkhouse-{linux,darwin}-{amd64,arm64}.tar.gz` | the `bunkhouse` command, static, for a laptop |
| `bunkhouse-windows-{amd64,arm64}.zip` | the `bunkhouse` command for Windows, `bunkhouse.exe` |
| `bunkhouse-{amd64,arm64}.deb` | the package for machines (below), for Debian and Ubuntu |
| `bunkhouse-{x86_64,aarch64}.rpm` | the same package for the RHEL family |
| `bunkhouse-apt.tar.gz` | a flat apt repository, `apt/`, signed, ready to serve |
| `bunkhouse-dnf.tar.gz` | a dnf repository, `dnf/`, its `repomd.xml` signed, ready to serve |
| `install.sh`, `install-machine.sh`, `install.ps1` | the install scripts, with the release key pinned; `install.ps1` is the command's on Windows |
| `VERSION` | the release's version, such as `1.2.3`, on one line |
| `SHA256SUMS`, `SHA256SUMS.sig` | the SHA-256 of every file, and its SSH signature |

The same build runs anywhere with Go, a C compiler for each package's architecture,
`dpkg-deb`, `rpmbuild` and `zip`, given the SELinux policy module for the `.rpm` as
`SELINUX_PP`; signing also needs `rpm` and `createrepo_c`. The module is built with
`packaging/selinux/build.sh` where `selinux-policy-devel` is installed: the release
workflow builds it in Rocky Linux 9's image, pinned by digest.
`packaging/install/container-test-release.sh` runs it with throwaway keys. One lookup
module goes into both packages of an architecture, so it must not need a C library
newer than RHEL 9's, glibc 2.34; the build stops if it does.

## The package

`bunkhouse` installs the programs where C4 names them: `/usr/sbin/bunkhoused`,
`/usr/libexec/bunkhouse/authorized-keys`, `/usr/bin/bunkhouse`, the lookup module in
the multiarch library directory (`/usr/lib64` in the .rpm), and the unit in
`/usr/lib/systemd/system`. The .rpm's scriptlets are the .deb's maintainer scripts,
in `rpm/`, and it requires `authselect`, through which enrollment sets up logins on
the RHEL family.

- **Installing changes nothing about logins.** No line in `nsswitch.conf`, no sshd
  drop-in, no sudo rule; the service is neither enabled nor started.
  `bunkhoused enroll` does all of that.
- **Upgrading** an enrolled machine restarts the agent, so that the three programs
  are of one version.
- **Removing** runs `bunkhoused unenroll` on an enrolled machine, which puts it back
  as it was and leaves homes in place. If that fails, the package stays installed.
- **Purging** also removes `/etc/bunkhouse` and what's left in `/var/lib/bunkhouse`,
  except the admin accounts' homes in `/var/lib/bunkhouse/admin-homes`. No home is
  ever removed. rpm has no purge: after `dnf remove`, what is
  left in `/var/lib/bunkhouse` (admin accounts' homes and copies of their edits) is
  for root to remove.

## The keys

Two keys sign a release. Their public halves are pinned in `keys/`, and from there in
the install scripts, the package and the `bunkhouse` command.

| Key | Signs | Checked by |
| :-- | :-- | :-- |
| release key, SSH Ed25519 (`keys/allowed_signers`) | `SHA256SUMS`, namespace `bunkhouse-release` | `install.sh`, `install-machine.sh` and `install.ps1` with `ssh-keygen -Y verify`, `bunkhouse machine add --ssh` |
| package key, OpenPGP Ed25519 (`keys/apt.asc`) | the apt repository's `InRelease` and `Release.gpg`, and the dnf repository's `repomd.xml.asc` | apt, dnf with `repo_gpgcheck=1` |

SSH signatures need nothing beyond what a stock Mac, a stock Debian or Ubuntu and
Windows 10 or 11, with its OpenSSH Client, ship. apt needs OpenPGP.

**Setting them up, once.** The owner runs `packaging/release/make-keys.sh` on a
machine they trust, logged in to `gh` as an admin of the repository, and commits what
it writes in `keys/`. It makes:

- the environment `release`, whose deployment branches and tags are limited to tags
  matching `v*`;
- its secrets `RELEASE_SSH_KEY` (the release key, an OpenSSH private key) and
  `RELEASE_APT_KEY` (the package key, an armored OpenPGP secret key), neither with a
  passphrase, since releases run unattended.

The private halves never touch the disk outside a temporary directory, removed at the
end. A run whose secrets are missing, or are not the pinned keys, stops and says so.

Recommended beside it: a tag ruleset that lets only admins create tags matching
`v*`, since whoever can push such a tag on `main` can publish a release.

**Rotating them.** Make the new keys by hand as `make-keys.sh` does, add the new
release key's line to `keys/allowed_signers` beside the old one, replace both secrets
and `keys/apt.asc`, and release. A copy of `install.sh` checks against the keys it
pinned, so the old line stays until no one uses an older script.

## The address

`base-url` says where anyone can download the latest release's files without a login.
It is empty while the repository is private: the scripts and `bunkhouse machine add`
then fetch through GitHub with the person's own login (`gh`, or `GITHUB_TOKEN`).
Going public is one line in that file.
