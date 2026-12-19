---
title: "Tailscale"
linkTitle: "Tailscale"
description: "Tailscale gets you to the box, Bunkhouse gives you a real account on it."
weight: 20
---

Tailscale gets you to the machine, and Bunkhouse gives you your own account on it.
Bunkhouse doesn't need it, though, since OpenSSH works over a tailnet like any
network.

## Join machines as tagged devices

Bring each machine up with an auth key and its Bunkhouse tag:

```sh
tailscale up --advertise-tags=tag:dev
```

A tagged device belongs to the tag, not the person who added it, so it stays when they
leave. List every tag under `tagOwners` in your tailnet policy file.

## Tailscale SSH on delegated machines only

On a delegated machine, `tailscale set --ssh` lets people log in with their Tailscale
login and no SSH key, to the accounts Bunkhouse serves.

Protected machines run Tailscale with its SSH server off, and use OpenSSH with signed
keys and approvals. Tailscale SSH would skip the admin accounts' signed keys and let
whoever edits the tailnet policy file decide who gets root.

A protected machine with Tailscale SSH on won't enroll, and
tells you to run `tailscale set --ssh=false`. If someone turns it on later, the machine
locks every admin account and ends their sessions until it's off. Everyday accounts
aren't affected.

## Remove the two default rules

A new tailnet's policy file has an SSH rule letting every member log in as `root` and
as `autogroup:nonroot` on devices they own. Take both out, or delete the rule, and never
put either in a rule that reaches a Bunkhouse tag.

## Let Bunkhouse write the SSH rules

Bunkhouse can write a Tailscale SSH rule for each person and each delegated tag where
they can log in, mapping their email to their own account. So each person's email in the policy has to be their tailnet login, and nobody
else's.

People with no email, an address a rule can't name, or an email another active person
shares get no rule. `bunkhouse tailscale ssh-rules` lists who
was left out and why.

The rules go in their own block in the tailnet policy file, leaving every other line
alone. To set it up:

1. In Tailscale's admin console, make an OAuth client with **Policy File: Write**,
   and only the scopes Tailscale requires with it. Copy its ID and secret.
2. On your laptop, store it as the build job's secrets:

   ```sh
   export BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID=k123CNTRL
   read -rs BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET
   export BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET
   bunkhouse init --tailscale
   ```

3. In your policy repo's working copy, add the block by hand:

   ```sh
   git fetch
   bunkhouse tailscale sync --dry-run
   bunkhouse tailscale sync
   ```

After that, the build job updates the block with every publish. It has Tailscale validate the file first, never overwrites an
edit saved in the meantime, and warns about rules outside
its block that reach a protected tag or grant `root`.

Bunkhouse only changes its own block, but the OAuth client can rewrite the whole tailnet
policy file, so guard it like the bundle key. If you'd rather not hand that to a build
job, [paste the rules](#or-paste-the-rules) instead.

## Or paste the rules

```sh
bunkhouse tailscale ssh-rules
bunkhouse tailscale ssh-rules --check policy.hujson
```

The first prints the `ssh` section for your tailnet policy file, and `--check` checks an
edited one, exiting non-zero on any warning. Run both again whenever
people join or move. Tailscale SSH answers port 22 on the tailnet address, so until a
new person has a rule, they log in with OpenSSH over another of the machine's
addresses.

## NFS over your tailnet

If an NFS server and the machines that mount from it are all on your tailnet,
Bunkhouse opens the share only to those machines' tailnet addresses, and they mount it by the server's
tailnet name. See [NFS and shared homes](/docs/guides/nfs-and-shared-homes/).

## When someone leaves

Removing a person doesn't wait for the rules. Their account is locked on every machine,
with no keys and a shell that refuses logins. The rules catch up at the next sync, so
check that their rule is gone.

## Getting in when things break

No rule gives anyone root over Tailscale SSH. If a delegated machine's accounts or
`sudo` are broken, use the console or root's own way in. On a protected machine, try an
admin account over OpenSSH first, then the console.

## Next

[Ansible](/docs/integrations/ansible/).
