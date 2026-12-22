---
title: "Troubleshooting and getting back in"
linkTitle: "Troubleshooting"
description: "What to check when someone can't log in or a change hasn't arrived, and how to get back into a machine."
weight: 140
---

## You can always get back in

Bunkhouse never changes root or the machine's own local accounts, so any way in you had
before enrolling, such as root's own key or a local account like `ubuntu`, still works.
So does the console, from your cloud provider or the machine itself.

Keep one for every machine until you're sure you won't need it. On a
protected machine, limit it to the console or a key only admins hold, because any local
account with `sudo` can get to root.

## What did the machine do?

```sh
sudo bunkhouse status --host
sudo journalctl -u bunkhoused --since "1 hour ago"
```

`status --host` shows the bundle the machine holds, when the agent last ran, and what it
skipped or refused. The journal has the details.

The agent checks for a new bundle every five minutes, plus up to a minute.
`sudo bunkhoused tick` fetches and applies the latest one now.

## A change hasn't arrived

1. Check it's merged. `bunkhouse status` lists changes that aren't merged yet, and
   machines waiting to be accepted.
2. Check it's built. A failed **bunkhouse build** workflow in the policy repo's
   **Actions** tab names the problem, and so does `bunkhouse check` in your working
   copy.
3. Check the machine got it. `sudo bunkhouse status --host` shows the bundle it holds.
   If it's old, the journal says why the fetch failed. Usually it's the network, or a
   `machine remove` shut the machine's key out.

## Someone can't log in

`bunkhouse access --person sarah` shows each tag where they can log in, and whether
they've been removed.

Only keys in `people/keys/USERNAME.pub` work, never one in `~/.ssh/authorized_keys` on
the machine, and RSA keys are refused.

If the machine has a local account or group with the same name or ID, Bunkhouse leaves
it alone and doesn't serve the person there. `sudo bunkhouse status --host` and the
journal name the clash and say what to do. Rename or remove the local account.

If status says the machine already binds the name to another ID, check the policy and
who owns the files. If the binding is wrong, stop the agent and run
`bunkhoused clear-binding` as status shows.

With the default settings, a machine that gets no new bundle for 24 hours stops new
`sudo` and admin logins, and after 7 days it stops new logins. Open sessions carry on.
Fix the fetch, then `sudo bunkhoused tick`.

## An admin account doesn't work

`bunkhouse access --person tim` shows whether `tim-admin` has standing access, or an
approval and when it ends.

A removed person's admin account is locked. If a machine saw them removed and then
restored, an admin has to sign the account again with `bunkhouse sign --reinstate tim`.

Admin accounts are also locked while Tailscale SSH is on. See
[Tailscale](/docs/integrations/tailscale/).

## A secret is missing

On your laptop, `bunkhouse secret list` shows each secret's file state. On a machine, it
shows whether you can read each one, and why not.

After you change a secret's readers or tags, machines refuse it until
`bunkhouse secret set NAME` writes the value again for the new scope. For services,
`sudo bunkhouse status --host` lists units still running on an old value.

## A shared folder isn't made

`sudo bunkhouse status --host` on the machine says why. The usual causes, in order:

- The directory above it is missing. Bunkhouse never makes that, so create or mount
  `/data`.
- The `needs_mount` path isn't mounted yet.
- None of the group's members can log in on this machine, so the group isn't served.
- "Read-only file system" means you created `/data`, `/srv`, `/scratch`, `/shared` or
  `/mnt` after the agent started. Run `sudo systemctl restart bunkhoused`.

## GitHub changed its SSH host keys

Machines that fetch from GitHub accept only the host keys their Bunkhouse release
pins. If GitHub replaces one, as it did in March 2023, fetches fail with "host key"
in the journal until each machine runs a release that pins the new key. To keep
machines fetching until then, add the new key, as GitHub publishes it, to
`/etc/bunkhouse/agent.json` and restart the agent:

```json
"github_host_keys": ["ssh-ed25519 AAAAC3Nza..."]
```

```sh
sudo systemctl restart bunkhoused
```

Check the key against GitHub's published fingerprints first. The bundle is signed
anyway, so a wrong key can't change who has access, but it would let that server
see which bundle the machine asks for. The build job checks GitHub's keys the same
way, so it needs the new release as well.

## The machine's clock

Bunkhouse trusts signed files for a limited time, by the machine's clock. A clock
far off makes the machine refuse fresh bundles or end access early, so run time sync on
every machine.

## Lost admin keys

If an admin loses a signing key, take it out of `admins.yaml` and sign the change with
their other key. Changing the admins takes as many admins as your quorum, which is two
if you chose to require both. If fewer than that can still sign, nobody can change the
admins again short of a new organisation, with every machine enrolled again.
So give every admin a second key now. See
[Admin accounts and signing](/docs/concepts/admin-accounts-and-signing/#signing-keys).

## Still stuck?

Ask in [GitHub Discussions](https://github.com/bunkhouse-dev/bunkhouse/discussions) or
write to support@bunkhouse.io.

## Next

[Integrations](/docs/integrations/) covers your directory, Tailscale and Ansible.
