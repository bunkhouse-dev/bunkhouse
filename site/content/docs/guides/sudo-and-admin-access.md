---
title: "Sudo and admin access"
linkTitle: "Sudo and admin access"
description: "Give sudo on delegated machines, and root on protected ones through admin accounts and approvals."
weight: 40
---

On a delegated machine, people get `sudo` on their own account. On a protected one they
use a second, signed admin account.
[Admin accounts and signing](/docs/concepts/admin-accounts-and-signing/) explains why.

## Sudo on delegated machines

```sh
bunkhouse tag set dev --add-login group:engineering \
    --add-sudo group:engineering
```

`--remove-sudo` takes it away. `sudo` isn't signed, so anyone who can merge to the
policy repo can change it. It only reaches people who may log in to the tag, and needs
no password, since Bunkhouse accounts don't have one.

## Give someone an admin account

An admin account such as `tim-admin` exists once its owner's admin key is in the policy
and an admin has signed it. The key file holds the public keys for logging in to it,
one per line. Ideally that's a hardware security key, and it can be the one the person
signs with. See [Hardware security keys](/docs/guides/hardware-keys/).

<!-- tested -->
```sh
bunkhouse person admin-key tim --key tim-admin.pub
bunkhouse person admin-key priya --key priya-admin.pub
```

Each command writes `people/admin-keys/NAME.pub`, shows the new account and its keys,
and signs it if you're an admin. Anyone else can run it too, and the change is proposed
unsigned for an admin to sign with `bunkhouse sign --pr NUMBER`. Windows line endings
are fine. `--remove` takes the admin account away again, with its standing admin
entries and dotfiles, signed in the same step.

On its own, an admin account gives no root anywhere.

## Standing admins

A tag's standing admins run those machines day to day, and their admin accounts work
on every machine with the tag, all the time. That's root at any hour, so keep the list
short and use approvals for everyone else:

<!-- tested -->
```sh
bunkhouse tag set gpu --add-standing-admin user:tim
bunkhouse tag set prod --add-standing-admin user:tim
```

The command signs this. `--remove-standing-admin` takes it away.

## Approvals for everyone else

Anyone else with an admin account gets root for a limited time through an approval
that an admin signs, for a tag or one machine:

<!-- tested -->
```sh
bunkhouse approve priya --tag gpu --for 4h \
    --reason "debug OOM on gpu-07"
bunkhouse approve priya --host prod-1 --for 30m \
    --reason "restart the model server"
```

An approval lasts at most 7 days, and `--start` makes it begin later. A tag approval
covers every machine with the tag, including ones added while it runs. When it ends,
`priya-admin` stops working and its sessions end, except where another approval or a
standing entry still covers the machine. The reason is signed in, and
`bunkhouse access` shows it while the approval runs.

The command prints the approval's ID. To end it early:

```sh
bunkhouse approve --revoke apr-sy51y5zcy7f9vyyqwe7zpqejsr
```

If approvals need two signatures, a second admin adds theirs with
`bunkhouse approve --cosign APPROVAL_ID`, plus `--pr 42` for a request.

## Ask for access

If you have an admin account and need root on a protected machine, ask from your own
copy of the policy:

```sh
bunkhouse request admin --tag gpu --for 4h --reason "debug OOM on gpu-07"
```

Use `--host NAME` for one machine and `--start` to start later, for up to 7 days. The
command writes `requests/<id>.yaml` on a branch of its own and opens a pull request,
such as "omar asks for admin on gpu for 4h: debug OOM on gpu-07", which asks the
admins to review it. That needs your GitHub login (`gh auth login`, or
`GITHUB_TOKEN`). Without one it pushes the branch and you open the pull request
yourself. Either way, you need permission to push a branch.

The request gives you nothing by itself. Your admin account becomes active once an
admin approves it and the approval is merged. If the machine you're on can't tell who
you are, add `--as USERNAME` once and it remembers.

It refuses, and says why, if you have no admin account yet (an admin gives you one
with `bunkhouse person admin-key`), if the tag isn't protected, if you ask for more
than 7 days, or if you give no reason.

With the policy in Git alone there are no pull requests. The command commits the
request on its own branch and prints the `bunkhouse approve` command to send an admin.

## Approve a request

On the laptop where `init` ran, `bunkhouse status` lists waiting requests with the
command that answers each. Elsewhere, find the pull request on GitHub. Then, from your
copy of the policy:

```sh
bunkhouse approve --pr 42
```

It shows the request in plain words, including who holds admin there now, and asks
you. If you say yes, it signs the approval as `bunkhouse approve` does, deletes the
request file, and pushes both to the pull request's branch without touching your
checkout. It doesn't merge, so merge it yourself. Access starts once machines have the
next bundle and the approval's start time has come.

It refuses a pull request that changes anything besides its request file. If someone
pushes to the branch while you're reading, nothing is pushed, so run it again.

To turn a request down, which closes the pull request with your comment and signs
nothing:

```sh
bunkhouse approve --deny --pr 42 --reason "not during the release"
```

## Using an admin account

Log in to the admin account from your own computer, then use `sudo`:

```sh
ssh tim-admin@gpu-07
sudo systemctl restart nvidia-persistenced
```

Don't hop to it from your everyday session on the machine. Other people can write to
that session's home, so it's no place to type from on your way to root.

On your own computer, this writes an entry to `~/.ssh/config` that gives the admin
account its own key, along with one for every machine you log in to as yourself:

```sh
bunkhouse ssh-config --write
```

The admin entry is a `Match user` block, so it applies on every machine:

```text
Match user USERNAME-admin
    IdentityFile ~/.ssh/id_ed25519_sk_admin
    IdentitiesOnly yes
```

`--admin-key` names a different key. The entries go above the first `Host` line, so a
`Host *` block of yours doesn't override them, and nothing else in the file changes.
Run it again whenever your access changes.

Don't do project work as the admin account, because the files it makes belong to it or
to root. If you fix something in a shared folder, give the files back with `chown`, or
run as the owner with `sudo -u sarah`. The account's home is bare, on the machine's own
disk, but it can get a few signed [dotfiles](/docs/guides/dotfiles/).

## When access stops on its own

By default, admin accounts and `sudo` need a bundle less than 24 hours old. If machines stop getting bundles, both stop working until the next one arrives.
Open sessions carry on.

When a person is removed, their admin account stops working everywhere, with no
signature needed. When an approval ends or is revoked, the agent ends its sessions,
unless another approval or a standing entry still covers that machine. A process that
root moved out of a session keeps running, though, so check for one if it matters.

## Next

[Hardware security keys](/docs/guides/hardware-keys/): sign, and log in to your
admin account, with a YubiKey.
