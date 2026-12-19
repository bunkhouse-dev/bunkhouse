---
title: "Admin accounts and signing"
linkTitle: "Admin accounts and signing"
description: "Two accounts for people who run protected machines, admin keys, and what needs a signature."
weight: 20
---

Bunkhouse uses "admin" for two different things, and a person can be either without
the other.

- **Admins** sign policy. They're listed with their signing keys in `admins.yaml`, and
  `bunkhouse init` makes you the first one.
- **Admin accounts** are how a person becomes root on a protected machine. It's a
  second Linux account named `<username>-admin`, such as `tim-admin`.

## Two accounts on protected machines

On a protected machine, tim works as `tim`, which never gets `sudo`, and changes the
machine as `tim-admin`, which has `sudo` while it's active.

Linux protects one account from another, but not an account from itself, and your
everyday home isn't only yours. Policy dotfiles write to it, and so can root on any
less protected machine that mounts it. So on a protected machine, root only comes from
an account whose home never leaves that machine.

Use the admin account to change the machine and your own for everything else. Its
home is on the machine's own disk, its shell is `bash`, and it gets none of your
everyday dotfiles or secrets, only a few small ones admins sign for it.

Give it its own key, ideally a hardware security key, which can be the one you sign
with as an admin. Your everyday key works too, but then one stolen laptop key is root.

An admin account is active on a machine when its owner is active and is either a
**standing admin** of one of its tags, or **approved** by an admin for that tag or
machine, for up to 7 days. When the approval ends, the account
stops working and its sessions end. If the person is removed, it stops everywhere with
the next bundle, with no signature needed.

Delegated machines have no second account, so you use `sudo` from your own.
[Sudo and admin access](/docs/guides/sudo-and-admin-access/) has the commands, and how
to [ask for access](/docs/guides/sudo-and-admin-access/#ask-for-access) and
[approve a request](/docs/guides/sudo-and-admin-access/#approve-a-request).

## What needs a signature

Most changes only need a merge. A few need an admin's key, because a merge alone
mustn't be able to make them.

| Change | Signed? |
| :-- | :-- |
| Add or remove a person, change their keys or groups | no |
| Who may log in where; `sudo` on a delegated tag; who is in a local group | no |
| Dotfiles for everyday accounts; a secret's new value | no |
| Per-person limits on a tag | no |
| A new tag, its kind, standing admins and allowed local groups | yes |
| Shared folders on a protected tag | yes |
| Add or remove a machine, or change its tags | yes |
| A new admin account, its keys and its dotfiles | yes |
| A new secret, where it goes and who reads it | yes |
| Approve or revoke temporary admin access | yes |
| Change the admins, or replace the bundle key | yes, by `quorum.admins` admins |

Commands that make a signed change, such as `tag add` or `approve`, show in plain
words what you're about to sign and ask first. After a change by hand, run
`bunkhouse sign`.

If you aren't an admin, a command that makes a signed change proposes it unsigned and
names who needs to sign it. Only `tag`, `machine`, `approve` and `nfs` on a protected
tag need an admin to run them. An admin signs a proposed change by its pull request
number, with no checkout:

```sh
bunkhouse sign --pr 42
```

Sign last, once review is done. If you abandon a pull request that was already signed,
run `bunkhouse sign --bump` once on the main branch and let the build publish it. Any
machine that takes the bump refuses the abandoned change from then on. A machine that
was handed the abandoned change before that has to be enrolled again.

## Signing keys

Sign with an Ed25519 SSH key or an ECDSA key on P-256 (`ecdsa-sha2-nistp256`), in a
file, in an agent or on a hardware security key. RSA keys and other ECDSA curves don't
work.

We'd use a hardware key. A key in a file or an agent signs anything that can reach it,
without anyone touching anything. To allow only hardware keys, start with
`bunkhouse init --require-security-keys`.
[Hardware security keys](/docs/guides/hardware-keys/) covers setup, backups and
switching a team over.

A hardware key also asks for a touch at every login. So when you sign with one, `init`
offers a normal SSH key for logging in, in `people/keys/`, and keeps the hardware key
in `admins.yaml` for signing. Answer no to log in with the hardware key too.

Register a second key and keep it somewhere else. If you're the only admin and lose
your only key, nobody can sign again, and the only way out is a new organisation with
every machine enrolled again.

## Two admins

Get a second admin as soon as you can. `admins.yaml` sets how many signatures each
change takes:

```yaml
quorum:
  admins: 2       # change the admins, or replace the bundle key
  privileged: 1   # sign policy
  approval: 1     # approve root
```

If you add the second admin after `init`, `bunkhouse sign` asks in that change:

```text
Require both admins to sign changes to the admins? [Y/n]
```

Yes sets `admins: 2`. After that, a lost key is replaced with its owner's backup key
plus the other admin's signature, so each admin should register a
[backup key](/docs/guides/hardware-keys/#add-a-backup-key-later).

The second admin signs from their clone with `bunkhouse sign --cosign`, adding
`--pr 42` for a pull request and `--key` if they joined with `init --cosign`. For an
approval it's `bunkhouse approve --cosign APPROVAL_ID`.

In a team of one every quorum is 1, so one key is root on every protected machine.
Keep it on a hardware key.

## The anchor

Your laptop, the build job and every machine only trust the policy from an
**anchor**, one line starting `bha1:` that names your admins and a signed policy.
`init` prints the first, and `bunkhouse sign` prints a new one each time it signs.
It never comes from the policy repo, where anyone who can merge could change it.
`bunkhouse sign --show-anchors` shows where your laptop's comes from.

On a new laptop, get the current anchor from an admin over a channel you trust, not
the policy repo. Set it with `bunkhouse sign --trust-anchor ANCHOR`
or `BUNKHOUSE_ANCHOR`. Commands that check signatures, such as `secret get`, need it.
`machine add` gives new machines the anchor of the laptop it runs on.

After you remove an admin, an old anchor still trusts them, so move to the new one:

1. Check the new anchor that `bunkhouse sign` printed with another admin.
2. Set it as the build job's `BUNKHOUSE_ANCHOR`, a repository variable on GitHub.
   Until you do, `bunkhouse init --check` reports that the two differ.
3. On each admin's laptop, replace the old anchor in `BUNKHOUSE_ANCHOR` or in the file
   `bunkhouse sign --show-anchors` names.

## Next

[People and groups](/docs/guides/people-and-groups/): add your team.
