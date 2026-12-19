---
title: "Set up SSH on your computer"
linkTitle: "Set up SSH"
description: "Your keys, the SSH agent and ~/.ssh/config, on macOS, Linux and Windows."
weight: 25
---

You log in to Bunkhouse machines with plain SSH and a key on your own computer. Every
teammate sets this up once, admin or not. If you already log in to machines with an
SSH key, you probably have it all. Your username on the machines is the one your team
gave you in Bunkhouse, which may not match your laptop's.

macOS, Linux and Windows 10 and 11 all come with OpenSSH, and the commands are the
same. On Windows, run them in PowerShell. Your SSH folder is `~/.ssh` on macOS and
Linux, and `$HOME\.ssh` (`C:\Users\you\.ssh`) on Windows.

## 1. Make a key

If you already have an Ed25519 key you use for GitHub, use that and skip this step.

```sh
ssh-keygen -t ed25519 -C "sarah laptop"
```

Press Enter to save it as `id_ed25519`, and give it a passphrase. `id_ed25519` is the
private half and never leaves your computer. `id_ed25519.pub` is the public half, the
one you share.

Admins may also have a hardware security key, which covers both signing and their
admin account. Keep it for admin work only, and give it its own name, such as
`id_ed25519_sk_admin`. See [Hardware security keys](/docs/guides/hardware-keys/).

## 2. Type your passphrase once

The SSH agent holds your unlocked key, so you type the passphrase once instead of at
every login. A hardware key doesn't use the agent. It asks for a touch at each login.

**macOS.** Add the key to the agent and the keychain.

```sh
ssh-add --apple-use-keychain ~/.ssh/id_ed25519
```

Then put these lines at the top of `~/.ssh/config` so the key comes back after a
restart.

```text
Host *
    UseKeychain yes
    AddKeysToAgent yes
```

If you installed Homebrew's OpenSSH for a hardware key, its `ssh` doesn't know
`UseKeychain`, so add `IgnoreUnknown UseKeychain` as the file's first line.

**Linux.** Most desktops start an agent for you. Add the key to it.

```sh
ssh-add ~/.ssh/id_ed25519
```

Then put `AddKeysToAgent yes` under `Host *` in `~/.ssh/config`.

**Windows.** The agent is a Windows service that starts out off. Turn it on once, in
PowerShell run as administrator.

```powershell
Get-Service ssh-agent | Set-Service -StartupType Automatic
Start-Service ssh-agent
```

Then add the key as yourself. Windows keeps it across restarts.

```powershell
ssh-add $HOME\.ssh\id_ed25519
```

## 3. Get your key into Bunkhouse

If your key is on your GitHub account, an admin can take it from there, and pick up
new ones later.

```sh
bunkhouse person keys --github THEIR-HANDLE sarah
```

Otherwise, send your `.pub` file to whoever adds you. Never share the other one.

```sh
bunkhouse person add sarah "Sarah Chen" --key sarah.pub --group team
```

Without a `--group` that can log in somewhere, the account exists but can't log in
anywhere.

A `.pub` file made on Windows has different line endings. Give it to a `bunkhouse`
command, which fixes them, instead of copying it into the policy repo by hand. The
repo's checks refuse it.

## 4. Write your `~/.ssh/config`

One block for your team's machines saves typing your username and key every time. For
machines named `dev-01`, `gpu-07` and `prod-1`:

```text
Host dev-* gpu-* prod-*
    User sarah
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
```

Now `ssh gpu-07` logs you in as `sarah`. `IdentitiesOnly yes` makes SSH offer only that
key, so you don't hit "Too many authentication failures" when your agent holds
several. On Windows the file is `$HOME\.ssh\config`, and `~` works there too.

With a copy of your team's policy repo, Bunkhouse can write the block for every
machine you can log in to.

```sh
bunkhouse ssh-config --write
```

It adds the admin block below too if you have an admin account. Its lines go between
`# BEGIN bunkhouse` and `# END bunkhouse`, just above the file's first `Host` line, so
your own `Host *` block still applies but can't override your username. If a line
above them would, it warns you. It changes nothing else and keeps a copy of the file the
first time. Run it again when your access changes. Use `--key` and `--admin-key` to name other keys. Without a copy of the repo,
use the lines in the note you got when you were added.

Admins on protected machines log in to a second account, such as `sarah-admin`. Put
this above the block so that account uses your admin key, then log in with
`ssh sarah-admin@prod-1`.

```text
Match user sarah-admin
    IdentityFile ~/.ssh/id_ed25519_sk_admin
```

If you can only reach your machines through a bastion, add `ProxyJump bastion` to the
block. On Tailscale, the machines' tailnet names work as they are.

## 5. Check the permissions

SSH refuses a private key that others can read. On macOS and Linux:

```sh
chmod 700 ~/.ssh
chmod 600 ~/.ssh/id_ed25519 ~/.ssh/config
```

On Windows, a key `ssh-keygen` made in your own folder is already fine. If SSH says a
key you copied from elsewhere is too open, make it yours alone.

```powershell
icacls $HOME\.ssh\id_ed25519 /inheritance:r /grant:r "${env:USERNAME}:F"
```

## Leaving a shared account behind

If your team used to share one account and key, delete that key once you're on your
own account. Take it out of the agent with `ssh-add -d` and the key's file, delete the
file, and remove any `User ubuntu` lines from `~/.ssh/config`.
[Moving off a shared account](/docs/moving-in-and-out/moving-off-a-shared-account/)
covers the machine's side.

## Next

[How Bunkhouse works](/docs/how-it-works/) explains what runs where.
