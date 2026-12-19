---
title: "Install the CLI"
linkTitle: "Install the CLI"
description: "Put the bunkhouse command on a Mac, a Linux laptop or a Windows PC."
weight: 20
---

You run `bunkhouse` on your own computer. It edits the policy repo, signs changes and
sets up machines over SSH.

Each install line checks the release's signature against Bunkhouse's release key, and
installs nothing if the check fails.

## Which computer

Install it where your SSH keys are. You log in to machines with your normal SSH key,
as you do today.

Admins also sign some changes, such as adding a machine or approving sudo, with an
Ed25519 or ECDSA P-256 SSH key. RSA keys can't sign.

We recommend a hardware security key such as a YubiKey, so nothing gets signed without
a touch. It has to be plugged in to the computer that signs, so if you're on Windows
and work on Linux machines over SSH, install `bunkhouse` on Windows. On a Mac, a
security key needs Homebrew's OpenSSH. See
[Hardware security keys](/docs/guides/hardware-keys/).

## macOS and Linux

This puts `bunkhouse` in `~/.local/bin`, without root. It needs `curl` and
`ssh-keygen`, which every Mac and almost every Linux desktop has.

```sh
curl -fsSL https://bunkhouse.io/install.sh | sh
```

If `~/.local/bin` isn't on your `PATH`, add it in your shell's profile. To install
somewhere else, or a particular release, set these first.

```sh
export BUNKHOUSE_INSTALL_DIR=~/bin
export BUNKHOUSE_VERSION=v1.0.0
```

Then check it worked.

```sh
bunkhouse --version
```

## Windows

Run this in PowerShell as yourself, without administrator rights. Windows 10 and 11
work, on Intel and Arm.

```powershell
irm https://bunkhouse.io/install.ps1 | iex
```

It puts `bunkhouse.exe` in `%LOCALAPPDATA%\Programs\bunkhouse` and adds that folder to
your `PATH`, so open a new terminal before you use it. The signature check needs the
**OpenSSH Client** optional feature, which current Windows has. If the script says
it's missing, add it under **Settings > System > Optional features** and run the line
again.

A few things work differently on Windows.

- To sign with a key in the SSH agent, start the agent's service once in an
  administrator PowerShell, then add your key as yourself.

  ```powershell
  Set-Service ssh-agent -StartupType Automatic
  Start-Service ssh-agent
  ssh-add $env:USERPROFILE\.ssh\id_ed25519
  ```

- If you put Git for Windows' `usr\bin` on your `PATH`, put
  `C:\Windows\System32\OpenSSH` before it, so Bunkhouse uses Windows' own `ssh`.
- Bunkhouse asks its questions in PowerShell or Command Prompt. Git Bash's window isn't
  a console, so there, give every answer as an option or run `winpty bunkhouse ...`.
- To edit a secret, Bunkhouse opens `%VISUAL%`, `%EDITOR%` or Notepad. While it's
  open, the value sits **on disk** in a file only you can read, and Bunkhouse wipes it
  when the editor closes. To keep a value off the disk, use `--from-file`.
- Directory sync runs in CI on Linux, not on Windows.

In WSL, use the macOS and Linux line.

## Machines

You never install anything on machines yourself.
[`bunkhouse machine add --ssh`](/docs/guides/machines/) copies the package over, checks
it against the release key, installs it and enrolls the machine. Logins don't change
until the machine is enrolled.

<!-- pending: rhel -->
Machines can run Ubuntu, Debian, RHEL, Rocky or Alma 9 or 10, or Amazon Linux 2023, on
amd64 or arm64. They get a `.deb` through `apt` or an `.rpm` through `dnf`.

To go back to an older agent, unenroll the machine, install the older package and
enroll again. An older agent can't read a newer one's records.

## Next

[Set up SSH on your computer](/docs/ssh-setup/) covers your keys, the agent and
`~/.ssh/config`.
