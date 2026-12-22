---
title: "Get started"
linkTitle: "Quickstart"
description: "From nothing to your own login on your own machine, in eight steps."
weight: 10
---

You start with your own account on an ordinary dev machine, where the team gets
accounts and sudo. Then you add a teammate. Production comes last. New words are in
the [Glossary](/docs/glossary/).

## Before you start

<!-- pending: rhel -->
- Git, and an Ed25519 or ECDSA P-256 SSH key on the computer you work from. RSA keys
  can't sign.
- A GitHub login, from `gh auth login` or a token in `GITHUB_TOKEN` with the `repo`
  and `workflow` scopes.
- The right to make private repos and run Actions in the GitHub account or
  organisation that will own the policy. On GitHub Free, the main branch can't be
  protected, and `init` asks before it goes on.
- One Linux machine you can reach as root over SSH, running Ubuntu, Debian, RHEL,
  Rocky or Alma 9 or 10, or Amazon Linux 2023, on amd64 or arm64.

## 1. Install the command

Install it on the computer with your SSH keys. It goes in your home folder and needs
no root or administrator rights. [Install the CLI](/docs/install/) has the details.

{{< install-tabs >}}

## 2. Start your team

[`bunkhouse init`](/docs/commands/init/) asks a few questions, then makes a private
policy repo on your GitHub, with the job that builds and signs it, and adds you to a
group called `team`.

```console
$ bunkhouse init
  Team name? acme-research
  Your admin name? tim
  Your signing key? ~/.ssh/id_ed25519
  …
✓ policy repo:
  github.com/acme/bunkhouse-policy
✓ added you as the person tim
✓ made tag:dev for group:team
```

You're the first admin, and your admin key signs changes. Give a hardware key such as
a YubiKey if you have one. It has to be plugged in to the computer that runs
`bunkhouse`, so if you work on Windows, run this on Windows.
See [Hardware security keys](/docs/guides/hardware-keys/).

The same key becomes your login key. If it's a hardware key, `init` offers to log you
in with a normal SSH key instead, so logins don't need a touch. In a script, give that
key with `--login-key FILE`. To change login keys later, edit `people/keys/tim.pub`
(see [People and groups](/docs/guides/people-and-groups/#keep-keys-up-to-date)).

If `init` stops part way, say a dropped connection or a Ctrl-C, run `bunkhouse init`
again. It picks up where it stopped instead of starting a second team.

If you don't use GitHub, read [Without GitHub](/docs/how-it-works/#without-github).

## 3. Look at your first kind of machine

A tag is a kind of machine with its own access rules. `init` made `dev`, where everyone
in `team` logs in and has sudo.

```console
$ bunkhouse tag show dev
tag:dev, delegated
  Log in                group:team
  sudo                  group:team
  …
```

`dev` is delegated, so whoever can merge to the policy repo decides who has sudo
there. Change who logs in or has sudo with `bunkhouse tag set dev`.

## 4. Add a machine

Use a dev box here, not production. A machine keeps its kind for life, and production
wants a protected tag ([Moving to production](#moving-to-production)).

A machine enrolls from the published policy, so wait until `bunkhouse status` says
the build job has run once. Then `machine add` installs Bunkhouse over SSH, enrolls the
machine and accepts it.

```console
$ bunkhouse machine add \
    --ssh root@dev-01 --tags dev
✓ dev-01 installed, enrolled and accepted
```

## 5. Log in as yourself

Once the change is merged, the build job publishes it and the machine picks it up on
its next check, every five minutes plus up to a minute. Log in with the key you gave
`init`.

```console
$ ssh tim@dev-01
tim@dev-01:~$ id
uid=10000(tim) groups=…(team)
tim@dev-01:~$ sudo whoami
root
```

If it isn't there yet, run `bunkhouse status` on your laptop and
`sudo bunkhouse status --host` on the machine, or see
[Troubleshooting](/docs/guides/troubleshooting/#a-change-hasnt-arrived).

## 6. Add a teammate

They get a username, the SSH keys on their GitHub account, and a place in `team`.
Whoever owns the handle you give gets a login and sudo, so check it.

```console
$ bunkhouse person add sarah \
    "Sarah Chen" \
    --github THEIR-HANDLE \
    --group team
✓ sarah: UID 10001, committed
```

It prints a note to send them with their username, machines and `~/.ssh/config` lines. Point them at [Set up SSH](/docs/ssh-setup/) for
their side. If they don't use GitHub, give a file of their public keys with `--key`.

If your repo takes changes as pull requests, merge this one before the next step, so
Sarah is in `team` when you make the secret.

## 7. Give the team a secret

The value is encrypted in the policy repo, and everyone who can read it, here you and
Sarah, gets it as an environment variable in their login shell.

```console
$ bunkhouse secret add hf-token \
    --tags dev --group team \
    --env HF_TOKEN
  Value (not shown):
✓ hf-token: 2 readers on 1 machine
```

Root on a dev machine can read it too, and `secret add` warns you about that.
[Secrets](/docs/guides/secrets/) covers files, services and rotation.

## 8. When someone leaves

List the secrets they could read, then remove them. With the next bundle, each machine
locks their account and ends their sessions. Their home stays.

```console
$ bunkhouse secret rotation-checklist \
    sarah
$ bunkhouse person remove sarah
```

Once the removal is merged, rotate each secret on the list. Until then they can still
read them, and a new value would be encrypted for their laptop too.

```console
$ bunkhouse secret rotate hf-token
```

They may also have kept a copy, so change each token at its source as well. If they
were an admin, there's more to do. See
[People and groups](/docs/guides/people-and-groups/#when-someone-leaves).

## Moving to production

Mark a kind of machine `protected` when root on it should take an admin's own key, as
on production or a shared box with data not everyone should see. Nobody's everyday
account has sudo there. Admins log in to a separate admin account, and changes that
grant power need an admin's signature.

Decide before you enroll. A tag's kind never changes, and switching a machine means
taking it out, reinstalling it and enrolling it again. If you're not sure, pick
protected.

Before you put Bunkhouse on production, read
[Delegated and protected machines](/docs/concepts/delegated-and-protected/),
[Admin accounts and signing](/docs/concepts/admin-accounts-and-signing/) and
[Security model](/docs/reference/security-model/).
