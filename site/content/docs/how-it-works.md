---
title: "How Bunkhouse works"
linkTitle: "How Bunkhouse works"
description: "The policy repo, the build job, the signed bundle and the agent on each machine."
weight: 30
---

A change goes from your laptop into the policy repo, a build job turns the policy into
a signed bundle, and an agent on each machine applies it.

{{< flow >}}

## The policy repo

Every command that changes something, like
`bunkhouse group set ml-research --add-member user:omar`, edits a YAML file in your
policy repo, checks it, commits, and pushes or opens a pull request, depending on how
the repo is protected.

The private repo holds people, groups, kinds of machine, the machines themselves, who
reads which secret, and dotfiles, as plain YAML. Secret values are encrypted. You can
edit the files by hand as well.

Adding omar only needs a merge. Changes that could make someone root on a protected
machine, or change which machines exist or where secrets go, also need an admin's
signature, and the command signs them with your key as it goes.
[Admin accounts and signing](/docs/concepts/admin-accounts-and-signing/) has the list.

## The build job

After the merge, a GitHub Actions workflow in the policy repo turns the policy into one
file, the bundle. It signs it with the bundle key and publishes it to a second private
repo that holds nothing else. It runs on every merge to main, on demand, and every four
hours so machines always have a fresh bundle. There's no server for you to run.

The job never runs for a pull request, and the bundle key lives in a GitHub
environment only the main branch can use.

On GitHub Free and some other plans, a private repo can't have an environment or
branch rules, so anyone with write access can read the bundle key or push to main.
`init` warns you and asks first, and `bunkhouse init --check` reports it. There, give
write access only to people you'd trust as an admin.

## The agent

Each machine runs `bunkhoused`, the agent, as root. Every five minutes, plus up to a
minute, it fetches the bundle over an outgoing SSH connection, with a read-only key it
made when it enrolled. `sudo bunkhoused tick` on the machine skips the wait.

The agent refuses a bundle that's unsigned, altered, signed with an expired key, or
older than the one it has. An old bundle still counts when nothing newer has come. What
it grants lapses with age, but it can still take access away.

Then it makes the machine match:

- real Linux accounts, with the same name, UID and home path on every machine
- each person's SSH keys, taken only from the policy
- `sudo` rules, local groups and shared folders
- secrets, kept in memory under `/run/bunkhouse/secrets`
- dotfiles, written into each person's home at login

## Logins work offline

At login, SSH and the account lookups read the agent's checked copy of the bundle on
the machine, so logins keep working when GitHub or your network is down. A home on an
NFS server is the exception, covered in
[NFS and shared homes](/docs/guides/nfs-and-shared-homes/). There are no passwords,
only SSH keys.

If no new bundle arrives for 24 hours, by default, new `sudo` and admin logins stop,
and after 7 days new logins stop too. Open sessions and secrets already delivered carry
on, and everything comes back with the next bundle.

## What Bunkhouse leaves alone

Root and local accounts keep their passwords, keys and `sudo` rules. If you could log in as root over SSH or at the console before, you still can.

Bunkhouse doesn't manage packages or services, except where a feature you turn on
needs it, like the NFS server and its firewall port for `bunkhouse nfs`. Keep using
Ansible, or whatever you use now, for the rest.

## The bundle key

The bundle key lasts 90 days at most. On GitHub, the build workflow warns and opens an
issue in your policy repo 14 days before it expires (and `bunkhouse check` warns from 21
days before). Putting the date in your calendar is still good practice. To replace it:

```sh
bunkhouse bundle-key replace
bunkhouse sign
bunkhouse bundle-key install
```

Run `install` once the signed change is merged. Replacing the key signs the admins
again, so approvals still running need approving again.

If a bundle key may have been stolen, run `replace` with `--retire NAME` and delete the
lines it prints from `admins.yaml` before you sign. Get the change merged, with a second
admin's signature if your quorum needs one, and run `install` straight after. Nothing is published until you do.

## Without GitHub

We'd start with GitHub, which does all of this for you.

`bunkhouse init --host git` keeps the policy in a local Git repository and sets up
nothing else. Commands commit straight to main, and building and hosting the
bundle are up to you.

`init` shows the bundle key once. Store it where the build runs as
`BUNKHOUSE_BUNDLE_KEY`, with the anchor it printed as `BUNKHOUSE_ANCHOR`. The first
build needs `--first-publish`.

```sh
bunkhouse build \
    --policy ~/bunkhouse-policy \
    --publish dir:/srv/bunkhouse \
    --first-publish
```

After that, build after every change and on a timer well under 24 hours, say every
four. Serve the directory over HTTPS, or put it on a path every machine mounts, and
give that to `bunkhouse machine add --bundle`.

## Next

- [Delegated and protected machines](/docs/concepts/delegated-and-protected/)
- [Security model](/docs/reference/security-model/)
