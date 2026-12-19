---
title: "People and groups"
linkTitle: "People and groups"
description: "Add people and their keys, make groups, and take someone out when they leave."
weight: 10
---

Each person gets one Linux account, with the same username and UID on every machine
they may log in to. Groups decide who logs in where, who has `sudo` and who reads a
secret.

If your people come from Google Workspace or Microsoft Entra ID, the sync job adds
them and their groups for you. See
[Google Workspace and Microsoft Entra ID](/docs/integrations/google-and-microsoft/).

## Add a person

```sh
bunkhouse person add sarah "Sarah Chen" \
    --github THEIR-HANDLE --group ml-research
```

This gives `sarah` the next free UID, copies the SSH keys GitHub lists for that
handle, and adds them to `ml-research`, making the group if it's new. Whoever owns the
handle can log in as `sarah`, so check it. No signature is needed.

Without a GitHub account, give a file of public keys instead, one per line:

<!-- tested -->
```sh
bunkhouse person add sarah "Sarah Chen" --key sarah.pub \
    --group ml-research
bunkhouse person add priya "Priya Raman" --key priya.pub \
    --group ml-research --group engineering
bunkhouse person add jlee "Jordan Lee" --key jlee.pub \
    --group engineering
```

Keys must be `ssh-ed25519`, `ecdsa-sha2-nistp256` or a hardware security key, not RSA.

A username and its UID belong to that person for good, even after they leave, so files
on shared storage always show the right owner.

### The note to send them

Run in a terminal, `person add` ends with a note for the new person. For `aokafor`,
in a group that logs in to the dev machines:

```text
Hello Ana Okafor,

You have an account on our machines. Your username is aokafor, and you
can log in to dev-01 and dev-02:

    ssh aokafor@dev-01

Add this to ~/.ssh/config on your computer ($HOME\.ssh\config on
Windows), and ssh dev-01 is enough:

# aokafor logs in to dev-01 and dev-02.
Host dev-*
    User aokafor
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes

Setting up SSH on your computer, on macOS, Linux or Windows:
https://bunkhouse.io/docs/ssh-setup/
```

It lists the machines they can log in to once the change is merged, or each tag's
`login` if there aren't any yet. `bunkhouse person welcome aokafor` prints it again.

## Keep keys up to date

People can change their own keys with a pull request to `people/keys/USERNAME.pub`.
For keys from GitHub:

```sh
bunkhouse person keys --github THEIR-HANDLE sarah
bunkhouse person keys --all
```

This adds keys that are new on GitHub and drops the ones GitHub no longer lists. Keys
added another way stay. If GitHub lists no usable key for someone, nothing changes,
and with `--all` that means nothing changes for anyone. To take out a stolen key
straight away, delete its line from the `.pub` file yourself.

Only keys in the policy work. Bunkhouse never accepts a key from someone's
`~/.ssh/authorized_keys` on a machine.

## Make and change groups

<!-- tested -->
```sh
bunkhouse group add ml-platform --member user:priya
bunkhouse group set ml-research --add-member user:tim
bunkhouse group show ml-research
bunkhouse group list
```

Members are `user:NAME` or `group:NAME`, since groups can contain groups.
`--remove-member` takes one out. `group show` lists the members and everything that
uses the group. `init` made a first group, `team`, with you in it.

A few minutes after the merge, the machines have the change. Someone who joins a group
gets its logins, `sudo`, shared folders and secrets, and someone who leaves loses them.
A machine that takes away someone's login, `sudo` or a secret also ends their sessions
there.

A group's name and GID are also never reused. `bunkhouse group remove NAME` deletes a
group nothing uses. Change groups that come from Google or Microsoft in the directory.

## When someone leaves

<!-- tested -->
```sh
bunkhouse secret rotation-checklist jlee
bunkhouse person remove jlee
```

With a directory sync, remove the person in Google or Microsoft instead.
`person remove` refuses, and the sync removes them.

With the next bundle, every machine locks `jlee`'s account and ends their sessions and
processes. The locked account stays, so their files still show their name, and so does
their home. Their admin account is suspended too, with no signature needed. To apply
it on a machine right away, run `sudo bunkhoused tick` there.

Then clean up what Bunkhouse can't. Rotate their secrets once the removal is merged,
not before, or the new value is encrypted for their laptop too. The checklist names
each secret they could read, through groups, laptop keys or root, with the command
that rotates it. Treat it as a starting point, because it misses a group they left
while still active, and change each value at its source as well. See
[Secrets](/docs/guides/secrets/#when-someone-leaves).

If they had an admin account, follow the next section. Replace any service account key
they could reach, and remove them from systems with their own users, such as cloud
consoles.

If you removed someone by mistake, `bunkhouse person restore jlee` brings them back,
and an admin restores their admin account with `bunkhouse sign --reinstate jlee`.

### If they were an admin

A suspended admin account is still in the signed policy, so it can come back. To end
it for good, do these in order while the removal is fresh. `bunkhouse check` lists
what's outstanding until it's all done.

1. Revoke each approval that's still running. Deleting its file isn't enough:

   ```sh
   bunkhouse approve --revoke APPROVAL_ID
   ```

2. Remove their admin key, standing admin entries and admin dotfiles, signed in one
   step:

   ```sh
   bunkhouse person admin-key jlee --remove
   ```

3. If they signed policy, remove them from `admins.yaml` in a change of its own, signed
   by as many admins as your quorum for changing the admins. Until then their key can
   still sign. Then move your anchor forward, as
   [The anchor](/docs/concepts/admin-accounts-and-signing/#the-anchor) describes.

## Next

[Machines](/docs/guides/machines/): make kinds of machine and add machines.
