---
title: "Uninstalling"
linkTitle: "Uninstalling"
description: "Take Bunkhouse off a machine, see what stays, or take it off your laptop."
weight: 20
---

## From a machine

Take the machine out of the policy, then remove the package on it:

```sh
bunkhouse machine remove gpu-07
```

On the machine:

```sh
sudo apt remove bunkhouse
```

<!-- pending: rhel -->
On RHEL, Rocky, Alma and Amazon Linux: `sudo dnf remove bunkhouse`.

## What removing does

Removing the package unenrolls the machine and undoes what Bunkhouse added. Bunkhouse
accounts' sessions and processes end, and their keys, `sudo` rules, secrets, group
memberships and per-person limits go. Units that used a secret lose it and are
restarted. SSH, the account lookup and `sudo` go back to how they were before
enrolling. Bunkhouse's NFS exports and mounts go, along with its firewall opening and
SELinux setting, and an NFS server it installed or started is stopped.

These stay:

- Home folders, admin accounts' included, with their files.
- Shared folders, with their files and permissions.
- Files on NFS shares, including shared homes on the server, and their mount points.
- NFS packages it installed, and each person's Podman storage in
  `/var/lib/bunkhouse-containers`.
- Copies of admin dotfiles someone edited on the machine, in
  `/var/lib/bunkhouse/admin-dotfiles-replaced`.

Root and the machine's own local accounts were never changed, so they work as before.

Removing closes logins through Bunkhouse first, so before you start, make sure you can
get in as root, a local admin account or on the console. If it can't undo something,
the package stays installed with its records and tells you what to fix. Fix it, then
remove the package or run `sudo bunkhoused unenroll` again.

To also delete what's left in `/var/lib/bunkhouse`, purge it:

```sh
sudo apt purge bunkhouse
```

That deletes the copies of edited admin dotfiles, so save any you need first. It
never removes a home: admin accounts' homes stay in `/var/lib/bunkhouse/admin-homes`.

To unenroll but keep the package, run `sudo bunkhoused unenroll`.

## Files left behind

Files Bunkhouse accounts owned keep their numeric owner, so once the accounts are
gone, `ls -l` shows a number. If you're keeping the machine, `chown` them to a local
account.

## From your laptop

Delete the command, `~/.local/bin/bunkhouse` on macOS and Linux or wherever you put it.
On Windows, delete `%LOCALAPPDATA%\Programs\bunkhouse` and take it out of your `PATH`.

Your settings, your organisation's anchor and your laptop key for secrets live in
`~/.config/bunkhouse` on Linux, `~/Library/Application Support/bunkhouse` on macOS, and
`%APPDATA%\bunkhouse` on Windows. Only delete it if you're leaving for good, since
without the laptop key this laptop can't read secrets.

## Shutting down an organisation

Remove the package from every machine, then delete the policy repo and the bundle repo.
A machine still enrolled keeps serving logins until its last bundle is too old.

## Next

Back to the [docs home](/docs/).
