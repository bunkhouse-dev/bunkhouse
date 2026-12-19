---
title: "Secrets"
linkTitle: "Secrets"
description: "Give a group a token or a key, as a variable or a file, change it, and rotate it when someone leaves."
weight: 50
---

A secret is a value like an API token. Bunkhouse keeps it encrypted in the policy repo
and delivers it to the machines that need it, so nobody has to learn SOPS or `age`.

## Add a secret

<!-- tested -->
```sh
bunkhouse secret key
bunkhouse secret add hf-token --tags gpu --group ml-research \
    --env HF_TOKEN
```

`secret key` makes the key your laptop reads secrets with. You only run it once.

`secret add` first shows who'll get the token, by machine and by person. Read that
list properly. Then it asks for the value:

| Laptop | How it asks |
| :-- | :-- |
| Linux | Your editor, on a private file in memory. With no directory in memory, the macOS prompt. |
| macOS | A one-line prompt, `Value (not shown):`. Nothing appears as you type. |
| Windows | Your editor, on a private file **on disk**. See [Install the CLI](/docs/install/#windows). |

If you're an admin, the command signs the secret too, and every `gpu` machine has it a
few minutes after the merge. If you aren't, it proposes the secret, and once an admin
has signed it you give the value with `bunkhouse secret set hf-token`.

For a PEM key or anything else over several lines, put it in a file and pass
`--from-file`. You can pipe it in too, but then an admin has to add `--yes`, since the
command can't ask before it signs. Don't put the value on the
command line, where your shell history would keep it.

## What the team gets

On every `gpu` machine the token is in `/run/bunkhouse/secrets/hf-token`. That file
lives in memory, and only root and members of `ml-research` can read it.

When priya runs `ssh gpu-07`, `HF_TOKEN` is set in their bash or zsh shell. It isn't set
for a single command like `ssh gpu-07 some-command`, so scripts run that way should
read the file. On a machine, `bunkhouse secret list` shows the secrets meant for you
and whether you can read each one.

For a tool that only reads its key from a file, give `--link` instead of `--env`.
Bunkhouse links the file into each reader's home at login, but leaves alone anything
already at that path, and tells you.

<!-- tested -->
```sh
bunkhouse secret add wandb-key --tags gpu --group ml-research \
    --link .config/wandb/key
```

## Change a value

<!-- tested -->
```sh
bunkhouse secret list
bunkhouse secret get hf-token
bunkhouse secret set hf-token
```

`get` needs a laptop key that can read the secret. `set` needs only a merge, no
signature.

`bunkhouse secret edit hf-token` opens the current value in your editor, on a private
copy in memory. On Windows that copy is on disk and your editor may keep backups, so
use `set` with `--from-file` or standard input to keep the value off disk. macOS has
no private place in memory, so `edit` refuses there.

To read secrets on their own laptop, a reader runs `bunkhouse secret key` in their
clone of the policy repo (with `--user USERNAME` if it asks). Once that's merged, a
current reader runs `bunkhouse secret sync`. `secret get` also needs the team's
[anchor](/docs/concepts/admin-accounts-and-signing/#the-anchor).

## Who reads it

A secret has one reader group, or none. With none, only root can read it, which suits
a [service's password](/docs/guides/secrets-for-services/).

```sh
bunkhouse secret grant hf-token tag:inference
bunkhouse secret revoke hf-token tag:inference
bunkhouse secret grant api-token group:ml-platform
```

`grant` sends a secret to another tag's machines, or lets a group read a root-only
secret. `revoke` takes either away, says who loses it, and ends their sessions there
when the change applies. Both sign the change.

`revoke` also encrypts the value again for whoever keeps it. If your laptop can't read
it, `revoke` asks for the value, or reads `--from-file`. Off a terminal and without
`--from-file`, it takes the file out, and machines stop delivering the secret until
someone runs `bunkhouse secret set`.

Admins sign which group reads a secret, but not who's in the group. Anyone who can add
a person to `ml-research`, in the policy repo or your directory, can make them a
reader. So only give a group what you'd trust the whole group with.

Never send a secret you care about to a delegated tag. Root there follows the policy
repo, so it can read the secret too. `secret add` warns you when that would happen.

## When someone leaves

Removing sarah stops delivery, but they may have seen the token, so it must change. [Remove sarah](/docs/guides/people-and-groups/#when-someone-leaves) first and
wait for the merge. Rotate any earlier and the new value is encrypted for sarah's
laptop too.

<!-- tested -->
```sh
bunkhouse secret rotation-checklist sarah
bunkhouse secret rotate hf-token
```

The checklist names the secrets sarah could read and how. It can miss some, so see
[What the checklist reads](#what-the-checklist-reads).

`rotate` gives the secret a new value, and machines stop delivering every earlier copy.
Change it at the source too. For `hf-token`, make a new token in Hugging Face's
settings, give it to `rotate`, and delete the old one.

## Details

### What the checklist reads

It reads the policy's history back to the last version where the person was active,
so what they had then still counts after a removal or directory sync. A reason found
only in history names its commit. Root counts however they had it: a standing admin
entry, an approval, or `sudo` on a delegated machine.

It misses a group they left while still active. Without the Git history, it reads only
today's policy, and says so.

### Removing a secret

`bunkhouse secret remove NAME` stops delivering a secret for good. A replacement needs
a new name, since the old one is never used again.

## Next

[Secrets for services](/docs/guides/secrets-for-services/): hand a password to a
systemd service that only root can read.
