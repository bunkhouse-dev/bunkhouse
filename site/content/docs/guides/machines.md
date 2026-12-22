---
title: "Machines"
linkTitle: "Machines"
description: "Make kinds of machine with tags, add machines, and take them out."
weight: 20
---

A tag is a kind of machine. It says who logs in, who has `sudo`, and which local groups
people join. Every machine carries one or more tags, so make the tag first.

## Make a tag

`bunkhouse init` offers a first tag, `dev`. It's delegated, and the group `team` logs
in there and has `sudo`. Change it or make more:

<!-- tested -->
```sh
bunkhouse tag show dev
bunkhouse tag set dev --add-login group:engineering \
    --add-sudo group:engineering
bunkhouse tag add gpu --protected --login group:ml-research \
    --allow-local-group render --local-group render=group:ml-research
bunkhouse tag add prod --protected --admin-only
bunkhouse tag list
```

Every new tag is `--delegated` or `--protected`, with no default.
[Delegated and protected machines](/docs/concepts/delegated-and-protected/) helps you
choose. The kind is signed, so `tag add` shows what it's about to sign and signs it.
If your policy repo takes pull requests, merge the one `tag add` opens and `git pull`
before you add machines to the tag.

`tag set` changes a tag but never its kind. Logins, `sudo` and local group members
aren't signed. Standing admins and allowed local groups are, and `tag set` signs them.

On a protected tag, people only join a local group such as `render` if admins allowed
it with `--allow-local-group`. Bunkhouse refuses groups known to give root, such as
`docker`, `sudo` and `disk`, but that list can't be complete. Any group that can write
a file a root service reads is root too. So only allow a group once you know what its
members can do there.

You can also edit `machines/gpu.yaml` by hand and run `bunkhouse sign`:

```yaml
schema: 1
kind: protected
login: [group:ml-research]
allowed_local_groups: [render]
local_groups:
  render: [group:ml-research]
```

`bunkhouse tag remove NAME` deletes a tag that no machine carries and nothing names.

## Add a machine

<!-- pending: rhel -->
You need root over SSH on the machine. It has to run Ubuntu, Debian, RHEL, Rocky or
Alma 9 or 10, or Amazon Linux 2023, on amd64 or arm64.

### Over SSH

```sh
bunkhouse machine add --ssh root@gpu-07 --tags gpu
```

This copies the package over, checks it against the release key, installs it, enrolls
the machine, and shows you its entry to sign. A few minutes after the
merge, the machine has everyone's accounts.

It installs the latest release, and refuses one older than your own `bunkhouse`. To
install an older release on purpose, download its package with `SHA256SUMS` and
`SHA256SUMS.sig` and give it with `--deb` or `--rpm`.

### With a line to run on the machine

If you can't reach the machine from your laptop, or you build machines with a script,
print a line to run there as root instead:

```sh
bunkhouse machine add --tags gpu
```

The line installs Bunkhouse, makes the machine's own keys, and prints a short entry.
Paste that into `bunkhouse machine accept`, or save it to a file. From a start-up
script, keep the script's output, because the entry is in it.

The line waits up to 15 minutes for someone to accept. Exit status 4 means nobody did,
and only the keys were made, so accept the entry and run the same line again. Exit status 3 means it's set up and waiting for a published
policy that lists it.

<!-- tested -->
```sh
bunkhouse machine accept --from dev-01.txt
bunkhouse machine accept --from dev-02.txt
bunkhouse machine accept --from gpu-07.txt
bunkhouse machine accept --from prod-1.txt
```

Accepting signs the machine into the list and lets its read-only key fetch the bundle.
Any admin can do it from any clone. On GitHub it adds the key with your own GitHub
login (`gh`, or `GITHUB_TOKEN`), and commits nothing if that fails. Without GitHub
there's no key to add, and the machine reads the bundle from wherever you publish it.

Group secrets your laptop can read are encrypted for the machine in the same change.
The command names any it couldn't do. For those, someone who can read it runs
`bunkhouse secret sync NAME` or gives the value again with `bunkhouse secret set NAME`.
Root-only secrets take
[one more step](/docs/guides/secrets-for-services/#new-machines-and-root-only-secrets).

With Ansible, you can use [its role](/docs/integrations/ansible/) instead.

## Several tags

A machine with `--tags gpu,cuda` gets everything its tags give between them. All its
tags must be the same kind, and if one is admin-only, the machine is. To change an
enrolled machine's tags, edit `tags` in `machines/enrolled.yaml` and run
`bunkhouse sign`, keeping to the same kind.

## Per-person limits

One person's job can eat a shared machine's memory and stall everyone else. A tag can
cap each person's use:

<!-- tested -->
```sh
bunkhouse tag set dev --user-memory 64G --user-cpus 16 --user-tasks 4096
```

That writes this into `machines/dev.yaml`:

```yaml
user_limits:
  memory: 64G     # at least 256M; K, M, G or T
  cpus: 16        # fractions in quotes, such as "0.5"
  tasks: 4096     # processes and threads, at least 64
```

Each limit is optional and none are signed, since they don't give anyone anything.
`--no-user-limits` takes them all out. On a machine with several tags, each limit is
the lowest any tag sets.

Limits are per person, so all their SSH sessions, `tmux`, rootless `podman`, and
anything they `sudo` from a session count together. Go over `memory` and the kernel
kills a process in their own share, and nobody else's work is touched. Admin accounts,
service accounts, root and the machine's own accounts are never limited, so an admin
can still log in and fix a full machine.

On systemd 255 and older, such as Ubuntu 24.04, Debian 12 and RHEL 9, a change takes
effect at once, even for people logged in. On 256 and newer, such as Debian 13, it
takes effect at a person's next login after all their sessions have ended.

### What limits don't cover

They don't cover GPU memory or time, disk space, disk or network speed, or swap. Some
work also runs
outside a person's share: a service started as root (`sudo systemctl start`,
`sudo systemd-run`), a container `dockerd` runs, and on Debian and Ubuntu, `cron` and
`at` jobs. On RHEL and its rebuilds, `cron` jobs do count. To keep heavy jobs inside
people's shares, give them rootless `podman` rather than the `docker` group.

The limits are systemd drop-ins in
`/etc/systemd/system/user-UID.slice.d/50-bunkhouse.conf`, and uninstalling removes
them. `sudo bunkhouse status --host` shows them, and
`systemctl show user-10042.slice -p MemoryMax -p CPUQuotaPerSecUSec -p TasksMax` shows
what one person is held to.

## Cloud images and their default account

Bunkhouse never changes a machine's own accounts. Root, and the image's default
account such as `ubuntu` or `ec2-user`, keep their keys and `sudo`.

On a protected machine, that default account is a way to root no admin signed. Once
your admin accounts work there, take its key out of its `~/.ssh/authorized_keys`, or
remove its `sudo` rule, yourself. Keep the cloud provider's console for emergencies.
See [Moving off a shared account](/docs/moving-in-and-out/moving-off-a-shared-account/).

## VM templates

Don't enroll the template, because two machines must never share keys. Put the line
from `bunkhouse machine add` in each new machine's start-up script, and an admin
accepts each one. Autoscaled nodes usually don't need logins at all. Build their image
with no SSH access and don't enroll them.

## Take a machine out

<!-- tested -->
```sh
bunkhouse machine remove dev-02
```

This takes the machine out of the signed list, and on GitHub stops its key reading the
bundle straight away. Any admin can run it from their own clone. If removing the key
fails, it exits with an error and prints the two `gh` commands that finish the job.
Without GitHub there's no key, so if you no longer trust the machine, also stop
serving it the bundle. Either way, the machine sees it isn't listed in the next bundle
and withdraws everything.

Secrets your laptop can read are encrypted again without the machine, and the command
lists every secret the machine could read, so you can rotate them if you don't trust
it. The machine stops serving logins once its last bundle is too old. To clean it up
at once, [uninstall](/docs/moving-in-and-out/uninstalling/) Bunkhouse there.

A machine that comes back is enrolled again with new keys, and forgets which admin
accounts it held after a suspension. So if a suspended person's admin account must
stay gone, run `bunkhouse person admin-key USER --remove` before you enroll it again.

## Next

[Sudo and admin access](/docs/guides/sudo-and-admin-access/). If your team shares
a login today, see [Moving off a shared account](/docs/moving-in-and-out/moving-off-a-shared-account/).
