---
title: "Ansible"
linkTitle: "Ansible"
description: "Ansible for your machines, Bunkhouse for your people: logging in, the inventory, and what playbooks leave alone."
weight: 30
---

Keep using Ansible for packages, config files, services, mounts and firewall rules, and let Bunkhouse handle users, keys, `sudo` rules and dotfiles.

## The inventory

`bunkhouse ansible inventory` prints your accepted machines as an Ansible inventory. Ansible
runs an inventory script with only `--list`, so wrap it in `bunkhouse-inventory`:

```sh
#!/bin/sh
exec bunkhouse ansible inventory --dir ~/bunkhouse-policy \
    --domain example-tailnet.ts.net "$@"
```

Make it executable, then use it like any inventory:

```sh
ansible -i bunkhouse-inventory gpu -m ping
```

Each tag becomes a group without the `tag:`, with a `bunkhouse_kind` variable, and the
groups `bunkhouse_protected` and `bunkhouse_delegated` hold the tags of each kind.
Each machine gets `bunkhouse_tags`, and with `--domain`, an `ansible_host` in that
domain, such as its MagicDNS name.

The inventory reads the accepted policy, so `git fetch` in the policy repo first.

## Logging in on protected machines

Only admin accounts get `sudo` on a protected machine, so run playbooks there as your
own admin account, from your own computer:

```sh
ansible-playbook -i bunkhouse-inventory -l bunkhouse_protected \
    -u tim-admin --become site.yml
```

If you aren't a standing admin,
[ask for an approval](/docs/guides/sudo-and-admin-access/#ask-for-access) first. The
playbook then works while the approval lasts.

With a hardware security key, each new SSH connection needs a touch, so keep
connections open in `ansible.cfg`:

```ini
[ssh_connection]
ssh_args = -C -o ControlMaster=auto -o ControlPersist=30m
```

Keep admin keys out of unattended runs. For scheduled runs on protected machines, have
[the machine pull](/docs/guides/service-accounts-and-ci/#deploying-to-protected-machines-the-machine-pulls)
its configuration from a root timer instead.

## Logging in on delegated machines

Give Ansible a service account that can log in and use `sudo` on the tag:

```sh
bunkhouse service-account add ansible "Ansible" --key ansible.pub
bunkhouse tag set dev --add-login user:ansible --add-sudo user:ansible
```

Put `ansible_user: ansible` in `group_vars/bunkhouse_delegated.yml`, and `become: true`
works without a password. To take Ansible's access away, remove the account's key.

## What playbooks must leave alone

Never manage a Bunkhouse account or group with `ansible.builtin.user`,
`ansible.builtin.group` or `ansible.posix.authorized_key`. A local user or group with
the same name or ID as one Bunkhouse serves is a clash. The machine reports it and stops
serving that person, locking them out. Bunkhouse accounts
never use keys in `~/.ssh/authorized_keys` anyway.

Put people in local groups with
`bunkhouse tag set dev --add-local-group docker=group:engineering`, not
`user: groups=... append=true`.

Local users for daemons are fine with `system: true`, below UID 10000, and a name that
isn't a person's.

## What playbooks can rely on

Usernames, groups and their IDs are the same on every machine and never reused, so a
playbook can write `owner: sarah` or `group: ml-research` on machines where
the account can log in.

The agent writes `/run/bunkhouse/accounts/NAME.json` for each person who can log in on
the machine, and for each active admin account. A play that hands `sarah` a folder can
wait for it.

## Installing Bunkhouse with Ansible

The `bunkhouse_agent` role in
[packaging/ansible/roles](https://github.com/bunkhouse-dev/bunkhouse/tree/main/packaging/ansible/roles/bunkhouse_agent)
installs the package, checks it against the release key, enrolls the machine and prints
its entry for `bunkhouse machine accept`. With `bunkhouse_state: absent` it uninstalls
and leaves homes in place. Its README lists the variables.

## Next

[Moving off a shared account](/docs/moving-in-and-out/moving-off-a-shared-account/), if
your team shares a login today.
