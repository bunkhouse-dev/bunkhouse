---
title: "Service accounts and CI deploys"
linkTitle: "Service accounts and CI deploys"
description: "Which identity runs what, Bunkhouse service accounts, and deploying to machines from CI."
weight: 80
---

Software needs an identity too, and usually it shouldn't be a Bunkhouse account.

| What runs | Use |
| :-- | :-- |
| A person doing their work | their own account |
| A person fixing a protected machine | their admin account |
| A packaged daemon such as Postgres, Slurm or Docker | the local user its package makes |
| A service you wrote | a systemd unit with `DynamicUser=yes`, or a local system user |
| A job that owns files on shared storage | a Bunkhouse service account |
| A CI deploy, or anything else logging in over SSH | a service account with its own key |

The policy repo can't touch local users that packages and units make, and a machine
won't serve a name it already has locally. So don't name a service account `postgres`.

## Service accounts

A service account is an everyday account for a job instead of a person, with a UID
that's the same everywhere and never reused:

```sh
bunkhouse service-account add deploy-bot "Deploy bot" \
    --key deploy-bot.pub
bunkhouse tag set staging --add-login user:deploy-bot
```

[`service-account`](/docs/commands/service-account/) also has `remove`, `restore`,
`keys`, `show` and `list`.

Nothing about a service account is signed, so anyone who can merge to the policy repo
can add a key for it and log in as it. Never make one the reader of a production secret,
and don't run a service that holds a credential as one. Use `DynamicUser=yes` for
those.

On a protected machine it never gets root, and nobody can switch to it. On a
delegated machine, anyone with `sudo` can `sudo -u deploy-bot`.

## Deploying to protected machines: the machine pulls

On a protected machine only a person's admin account reaches root, and admin keys stay
off CI. So a stolen CI credential can't become root in production, but CI can't restart
the service either. It publishes a signed release, and a timer on the machine pulls it.

1. In CI, build an archive and a small manifest with its version and SHA-256. Sign the
   manifest with
   `ssh-keygen -Y sign -f release_key -n api-release release.txt`.
2. On the machine, an admin installs the release key's public half in an
   `allowed_signers` file, and a root timer. The timer fetches the newest manifest,
   checks it with `ssh-keygen -Y verify` and the archive's SHA-256, and refuses
   anything not newer than what's installed. Then it unpacks the archive and restarts
   the service.

So you don't have to trust where releases are stored.

The release key decides what code runs on those machines, so treat it as a production
credential. Keep it in CI's secret store, available only to the release job on the
main branch. An admin does the first install, and any change to the units,
under their admin account.

## Deploying to delegated machines: CI pushes

For staging and internal tools, give CI a service account's key and let it log in and
use `sudo` on a delegated tag:

```sh
bunkhouse tag set staging --add-login user:deploy-bot \
    --add-sudo user:deploy-bot
```

That makes CI root there, so don't do it on a machine holding a secret you care about.

## Kubernetes pods that share storage with people

If pods write to storage people also use, give them a service account's UID as
`runAsUser` and a group's GID in `supplementalGroups`, so file ownership lines up. The
numbers are never reused, so they're safe in manifests. Used this way, a service account
needs no SSH key.

## Next

[Containers and GPUs](/docs/guides/containers-and-gpus/).
