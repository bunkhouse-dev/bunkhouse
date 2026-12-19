---
title: "NFS and shared homes"
linkTitle: "NFS and shared homes"
description: "Serve a folder from one of your machines over NFS, and give everyone the same home on every machine."
weight: 75
---

Pick one of your machines as the file server, and Bunkhouse sets up NFS on it and on
the machines that mount from it. Everyone has the same UID and GID on every machine, so
files show the right owner everywhere. You can keep everyone's home on the server too.

## Share a folder

```sh
bunkhouse nfs add projects --server-tag files --path /data/projects \
    --mount-tags gpu --mount /shared/projects
```

The tag `files` has one machine, the server. Make `/data/projects` there first, since
the agent never makes the directory it exports.

The server's agent installs the NFS server, exports the directory, and opens the port
where firewalld runs. Each `gpu` machine mounts it at `/shared/projects` the first time
someone opens it. You don't pick the settings. Exports are NFSv4 only, with
`root_squash` and `sync`, and mounts are `nosuid`.

A share never crosses kinds. Here `files` is protected, like `gpu`, so a delegated tag
such as `dev` can't mount it. On a protected tag the change is signed, as `bunkhouse
tag` changes are. On a delegated tag it isn't.

```sh
bunkhouse nfs mount projects --tag cpu --path /shared/projects
bunkhouse nfs unmount projects --tag cpu
bunkhouse nfs list
bunkhouse nfs show projects
```

On a machine, `sudo bunkhouse status --host` shows what its agent has in place and
what's wrong, such as a port you have to open yourself where firewalld doesn't run.

To give a group a folder in the share, add it on the server's tag with `bunkhouse
folder add /data/projects/ml-research --tag files --group ml-research`. Every machine
that mounts the share sees its group and permissions. A shared folder on the mount
itself is refused, because the machines that mount it can't set its owner.

`bunkhouse nfs remove projects` stops the export once nothing mounts it, or add
`--and-mounts` to take the mounts out too. The directory and its files stay.

### Tailscale

When the server and a machine that mounts the export are on one tailnet, the export is
open to that machine's tailnet address alone, and the machine mounts from the server's
tailnet name. The server looks again at every check, so a machine that joins or leaves
the tailnet is let in or shut out within about five minutes. Matching goes by name, so
enroll each machine under its tailnet name. While `tailscale status` fails on the
server, the export stays open to what it was, and `sudo bunkhouse status --host`
says so.

Machines off the tailnet need `--network`, such as `--network 10.0.0.0/24`. Then the
export is open to those networks only, and root on any machine in them can act as
anyone on the share, so name the smallest networks that hold your machines.

## Shared homes

```sh
bunkhouse nfs add home --server-tag files --path /data/home --homes \
    --mount-tags gpu,cpu --mount /shared/home
```

Make `/data/home` on the server yourself, owned by root and writable by root alone, or
no home is made there. The server's agent then makes `/data/home/sarah` for each person
who may log in on a `gpu` or `cpu` machine, owned by them, mode 0750. Service accounts
count as people here. The machines that mount the export never make a home in it.

On those machines every everyday account's home is `/shared/home/<name>`. Admin
accounts and root keep their homes on each machine's own disk. Nothing is mounted over
`/home`, and an old home there isn't moved or deleted.

Dotfiles work as on one machine. They're installed at login, as you, and the record of
what was written lives in the home, so every machine sees the same. A secret with
`home_link` must go to every tag that mounts the homes or to none, and `bunkhouse
check` refuses one that doesn't.

Rootless Podman storage doesn't work on NFS, so each machine keeps yours in
`/var/lib/bunkhouse-containers/<name>`, and your home gets a
`~/.config/containers/storage.conf` that points there. Images are per machine. A
`storage.conf` of your own is left alone.

A machine mounts at most one homes export.

### While the server is down

Each machine checks the server at every tick, five minutes by default, and at any
login while the home isn't mounted. Once it finds the server not answering, it stops
the homes mount there. People still log in within seconds, but they start in `/`
without their home, and they're told so, with the server's name and since when. At the
first tick after the server answers, the homes are back and nobody has to do anything.
A program that was already using a home when the server went away waits until its
request times out, up to about two minutes, then gets an error.

A machine never falls back to a home on its own disk, because files saved there would
disappear under the mount once the server came back. So put the homes on a server you
keep up, and watch `sudo bunkhouse status --host` on the machines that mount them.

The homes mount is `soft`, so a request that times out gets an error, which a program
may report as a failed read or write. Use a `hard` mount of your own for data that must
never see an error.

## Get these right

Plain NFS trusts every client's root. Root on any machine that can reach an export can
act as anyone on it, `root_squash` or not. `bunkhouse nfs` never mounts across kinds,
and on a tailnet opens an export only to the machines that mount it. With `--network`,
keeping other machines out is up to you. On storage of your own, don't mount a share
that protected machines use on a delegated machine, where people have root.

Homes are the same. A home shared with a delegated machine lets root there plant a
`.bashrc` for someone who later logs in on a protected machine. On storage of your
own, share homes only between machines of the same kind.

Plain NFS sends at most 16 of a person's groups with each request, so someone in more
loses access to some folders with no clear error. `bunkhouse nfs` has the server look
the groups up itself, so it needs the same accounts. List the people who use the share
in `login` on the server's tag, which also lets them log in there. On a server of your
own, set `manage-gids=y` under `[mountd]` in `/etc/nfs.conf`.

## Details

If the server already exports directories of its own in `/etc/exports` or
`/etc/exports.d`, NFSv3 stays on for them and for Bunkhouse's exports too,
and `sudo bunkhouse status --host` says so.

`--address` sets where machines mount from, if the server's tailnet name or the name
it was enrolled under won't do. With `--network`, a machine mounts over the tailnet
only if the networks hold its tailnet address.

Where SELinux runs, the agent turns `use_nfs_home_dirs` on while the machine has the
homes mount, and off again when it goes, unless it was on already.

## Next

[Service accounts and CI deploys](/docs/guides/service-accounts-and-ci/): accounts
for jobs and deploys, not people.
