---
title: "Hardware security keys"
linkTitle: "Hardware security keys"
description: "Sign as an admin, and log in to your admin account, with a YubiKey or another FIDO2 key."
weight: 45
---

A signing key in a file or an agent signs for anything that can use it, including
malware running as you. A hardware security key, such as a YubiKey, signs only when you
touch it, and its secret never leaves the device.

One security key can do both admin jobs. It signs for you in `admins.yaml`, and it can
be the key for your admin account, such as `tim-admin`, so every SSH login there needs
a touch. You can also require security keys for every admin.

## What you need

- A FIDO2 security key, such as a YubiKey 5. Buy two, one to use and one to keep
  somewhere safe.
- OpenSSH 8.2 or later with security key support, on the computer you run `bunkhouse`
  on, with the key plugged in to it. See [Install the CLI](/docs/install/#which-computer).
  - On Linux, your distribution's OpenSSH is fine.
  - On macOS, Apple's OpenSSH can't use security keys, so run `brew install openssh`.
    Bunkhouse signs with Homebrew's `ssh-keygen` even when Apple's comes first on your
    `PATH`, but to log in with the key you need Homebrew's `ssh` too. `which ssh`
    tells you which one you're getting.
  - On Windows, use Windows' own OpenSSH, 8.9 or later (`ssh -V` shows it). If yours
    is older, install a newer release of Microsoft's OpenSSH for Windows.

## Make a key

```sh
ssh-keygen -t ed25519-sk -O resident -C "tim yubikey" -f ~/.ssh/id_ed25519_sk_admin
```

Touch the key when it blinks. If `ssh-keygen` says the type isn't supported, as happens
with some older keys and Windows versions, use `-t ecdsa-sk`. Bunkhouse accepts both.

`-O resident` keeps the key's handle on the device, so `ssh-keygen -K` can get it back
on a new computer. Leave it out if the key has no room. Add `-O verify-required` if you
want a PIN as well as a touch. Bunkhouse doesn't require one, but with a PIN, someone
who takes your key can't use it.

`~/.ssh/id_ed25519_sk_admin` is only a handle, useless without the device. Bunkhouse
records the `.pub` file. [Set up SSH](/docs/ssh-setup/) uses the same file name, so
your `~/.ssh/config` will find it.

Make the backup the same way on the second device, with a different name such as
`~/.ssh/id_ed25519_sk_backup`.

## Start a team with security keys only

```sh
bunkhouse init --require-security-keys
```

When `init` asks for your signing key, pick `id_ed25519_sk_admin.pub`. If you're the
only admin, it offers to add a second signing key, so pick your backup. From then on,
`bunkhouse check` refuses any admin signing key that isn't a security key.

`init` also asks whether your everyday account should log in with a normal SSH key, such
as the `id_ed25519` from [Set up SSH](/docs/ssh-setup/). Say yes and it goes in
`people/keys/tim.pub`, so everyday logins need no touch. Say no and you log in with the
security key too. In a script, pass `--login-key FILE`.

## Add a backup key later

Add the backup's public half to your entry in `admins.yaml`:

```yaml
admins:
  tim:
    keys:
      - "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t... tim yubikey"
      - "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t... tim backup"
```

Then run `bunkhouse sign`. If your team requires two signatures to change the admins, a
second admin runs `bunkhouse sign --cosign`.

## Switch an existing team

`bunkhouse check` refuses the setting while any admin key is still a plain one, so it
takes two signed changes:

1. Each admin makes a security key and a backup, and adds both public halves to their
   entry in `admins.yaml`, next to the old keys. Sign.
2. Once every admin has one, take the old keys out, add `require_security_keys: true`,
   and sign.

## Signing day to day

Commands that sign, such as `bunkhouse sign`, `tag add` or `approve`, show you what
you're signing. Then `ssh-keygen` asks:

```text
Confirm user presence for key ED25519-SK SHA256:...
```

and the key blinks. Touch it. If signing fails, the error names the likely cause, such as
Apple's `ssh-keygen`, a key that wasn't touched, or an OpenSSH that's too old.

## Log in to your admin account with it

```sh
bunkhouse person admin-key tim --key ~/.ssh/id_ed25519_sk_admin.pub \
    --key ~/.ssh/id_ed25519_sk_backup.pub
```

This writes `people/admin-keys/tim.pub` and signs the change. For the `~/.ssh/config`
lines, see [Set up SSH](/docs/ssh-setup/#4-write-your-sshconfig), and for the rest,
[Sudo and admin access](/docs/guides/sudo-and-admin-access/). Every login then needs a
touch, and with [Ansible](/docs/integrations/ansible/) that's one per new connection.

## If you lose a key

Take it out straight away. A lost key with no PIN signs for whoever has it until you do.

With your backup, sign a change that takes the lost key out of `admins.yaml`, and out of
`people/admin-keys/` and `people/keys/` wherever it appears, since `init` may have made
it your login key too. With two or more admins, a second admin co-signs. Taking it out
of `people/keys/` doesn't end sessions it already opened, so end those yourself. Then
make a new backup.

Without a backup, the other admins can sign a change that replaces your keys, if enough
of them are left to make the quorum for changing the admins. (When you add a second
admin, Bunkhouse asks whether to require both, and the answer is yes unless you say no.)
If too few are left, nobody can change the admins again. The only way out is a new
organisation, with every machine enrolled again. See
[Lost admin keys](/docs/guides/troubleshooting/#lost-admin-keys).

## What a security key doesn't prove

Bunkhouse checks that each signature has the touch flag set and, with
`require_security_keys`, that every admin key is a security key type. It can't prove
the key is really a hardware device, and it doesn't require a PIN. See
[Security model](/docs/reference/security-model/).

## Next

[Secrets](/docs/guides/secrets/) shows how to give people tokens and keys without
copying files around.
