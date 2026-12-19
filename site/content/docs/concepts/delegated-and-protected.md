---
title: "Delegated and protected machines"
linkTitle: "Delegated and protected"
description: "Who can make someone root on a machine, and which kind to choose."
weight: 10
---

Every machine has one or more tags, such as `dev`, `gpu` or `prod`, and each tag is
one of two kinds. The kind decides who can make someone root there.

{{< kinds >}}

## Delegated: the team decides

People get `sudo` on their own everyday account, and it follows the policy repo and
your directory like logins do. Add someone to `engineering` and they have `sudo` on
every dev box. That's what you want on a dev box, but it means anyone who can merge, or
change a group in your directory, can make someone root there.

## Protected: root needs an admin's signature

Nobody's everyday account ever gets `sudo`. The only way to root is a second account,
such as `sarah-admin`, that admins signed for with their own keys. The tag's standing
admins have it all the time, and anyone else for a few hours or days through a signed
approval. A merge or a stolen build key can let someone log in, but can't make
them root, as long as the local groups admins allowed on the tag don't give root. See
[Admin accounts and signing](/docs/concepts/admin-accounts-and-signing/).

People still work on a protected machine under their own accounts. They just don't
get root. A tag can also be **admin-only**, with no everyday accounts at all, which is
what production wants.

```sh
bunkhouse tag add dev --delegated \
    --login group:engineering --sudo group:engineering
bunkhouse tag add gpu --protected --login group:ml-research
```

## Which to choose

| Machine | Kind | Who logs in |
| :-- | :-- | :-- |
| A team's dev box or sandbox | delegated | the team |
| A shared box with private data | protected | the people who use it |
| Bastion or jump host | protected | everyone |
| Cluster login and compute nodes | protected | everyone who submits jobs |
| Database server | protected | whoever queries on it, or nobody |
| Production | protected, admin-only | nobody |
| CI runner for pull requests | protected, admin-only, on its own tag | nobody |

Delegated suits machines where you'd trust everyone who logs in with root anyway.
GPU boxes could go either way. A team's own experiment box is fine delegated. A shared
box with customer data, or a model hub token you'd mind losing, should be protected.

If you're not sure, pick protected. Someone who needs root can get an approval for a
few hours, so being strict costs little.

## A machine keeps its kind

A machine keeps the kind it was enrolled with. All its tags must be that kind, and a
tag's kind never changes.

To switch, take the machine out, reinstall it, and enroll it again. Relabelling a machine where people had root doesn't make it trustworthy.
Going from protected to delegated, also rotate every secret the machine could read.

You can turn a protected tag admin-only without a reinstall, but `bunkhouse tag set`
doesn't do it. Move any shares and mounts elsewhere first. Then edit the tag's file:
set `admin_only: true` and take out `login`, `allowed_local_groups`, `local_groups`,
`shared_folders`, `nfs_exports`, `nfs_mounts` and `user_limits`. Run `bunkhouse check`,
which names anything you missed, and `bunkhouse sign`. Everyday accounts' sessions on
those machines end, but their homes stay.

## Secrets on delegated machines

Root on a delegated machine follows the policy repo, so anyone who can merge can read
every secret sent there. Keep production credentials on protected tags.
`bunkhouse secret add` warns you.

## Next

[Admin accounts and signing](/docs/concepts/admin-accounts-and-signing/): the second
account, and what needs an admin's key.
