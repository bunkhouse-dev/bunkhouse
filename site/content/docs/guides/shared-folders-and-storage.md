---
title: "Shared folders and storage"
linkTitle: "Shared folders and storage"
description: "A folder one group works in together, set up the same way on every machine, and kept that way."
weight: 70
---

A shared folder is a directory one group works in together, such as `/data/ml-research`
on the GPU machines for the ML team. You name the folder, the group and the tag, and on
every machine with that tag Bunkhouse makes the folder and gives it to the group. Every
file made in it from then on can be read and changed by the whole group, whoever made
it. Everyone else is kept out, or can only read it if you allow that.

Files that were already there, or that someone moves in, keep their own permissions, so
give those to the group once yourself.

If someone changes the folder's owner or permissions, the machine puts them back.
Bunkhouse never touches what's inside. When people join or leave the group, they gain
or lose access on every machine with no change to the folder.

Each machine has its own folder with its own files, and Bunkhouse doesn't copy between
them. For the same files everywhere, put the folder on
[storage the machines share](#storage-across-machines).

## Add a shared folder

<!-- tested -->
```sh
bunkhouse folder add /data/ml-research --tag gpu --group ml-research \
    --needs-mount /data --read-only-for ml-platform
bunkhouse folder add /scratch/engineering --tag dev --group engineering
bunkhouse folder list
```

`--read-only-for ml-platform` lets another group read the folder without changing it.
`--needs-mount /data` makes the machine wait for a disk on `/data`, so a disk that failed
to mount never leaves you with the folder on the system disk.

If the path is outside the allowed places, or the group doesn't exist, Bunkhouse refuses
before it writes anything.

On each machine the folder is owned by root and the group with mode `2770`, so new files
belong to the group. A default ACL keeps them group-writable whatever the creator's
`umask` is.

On a protected tag, shared folders are signed. If you're an admin, `folder add` shows
what it's about to sign and signs it. Anyone else proposes the change, and the command
says which admin signs it. Delegated tags need no signature.

A person who left still shows as the owner of their files, because their user ID is
never given to anyone else.

## Change or remove one

<!-- tested -->
```sh
bunkhouse folder set /data/ml-research --tag gpu --no-read-only-for
bunkhouse folder remove /scratch/engineering --tag dev
bunkhouse folder show /data/ml-research
```

`folder set` changes one folder's group, `--read-only-for` or `--needs-mount`, and
`--no-needs-mount` takes the mount out. `folder remove` stops the machines managing the
folder. They delete nothing, and the folder and its files stay as they are.

## Rules

- The path has to be under `/data`, `/srv`, `/scratch`, `/shared` or `/mnt`.
- Bunkhouse makes only the folder, never a missing directory above it, so create or
  mount `/data` first.
- The agent can only write under those top directories that existed when it started.
  If you create one later, say `/scratch`, run `sudo systemctl restart bunkhoused` once.
  Until then the machine reports the folder as failed. Mounting a disk on a directory
  that was already there needs no restart.
- A tag can have at most 16 folders. They can't be inside one another, and an
  admin-only tag can't have any.

## Storage across machines

Every person and group has the same UID and GID on every machine, so a file belongs to
the same person on all of them.

Bunkhouse can run NFS on one of your machines, and keep everyone's home there too. See
[NFS and shared homes](/docs/guides/nfs-and-shared-homes/).

Or use a NAS, EFS or Filestore you already run. Mount it the way you normally would,
then add the folder with `--needs-mount` naming the mount point.

- For a NAS, use its NFS export, with any ID mapping or "squash all users" option off,
  so it keeps the UIDs and GIDs the machines send.
- Mount AWS EFS with `amazon-efs-utils`, and don't use an access point that forces one
  user.
- Mount Google Filestore over NFS like any other export.

## Get these right

Plain NFS trusts every client's root. Root on any machine that can reach an export can
act as anyone on it, with `root_squash` or without. So on your own storage, never mount
a share that protected machines use on a delegated machine, where people have root.
Share homes only between machines of the same kind.

Plain NFS sends at most 16 of a user's groups with each request. Someone in more groups
than that loses access to some folders, and the error won't say why. On a server of
your own, set `manage-gids=y` under `[mountd]` in `/etc/nfs.conf`.

Keep rootless container storage on a local disk, because it doesn't work well on NFS.
Shared homes handle this for you.

## Next

[NFS and shared homes](/docs/guides/nfs-and-shared-homes/) shows how to serve a folder
from one of your machines, and give everyone the same home on every machine.
