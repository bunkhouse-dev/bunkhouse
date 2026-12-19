---
title: "Secrets for services"
linkTitle: "Secrets for services"
description: "Hand a database password or an API key to a systemd service, readable by root alone."
weight: 55
---

A service's credential, such as a database password, should be readable by root and
the service and by no person. Make it a root-only secret and name the units that use
it.

## Add one

<!-- tested -->
```sh
bunkhouse secret add api-db-password --tags prod \
    --services api.service
```

With no `--group`, only root can read the file. On each `prod` machine, the agent has
systemd hand `api.service` a private copy when it starts, whether the service runs as
root, as its own `User=`, or with `DynamicUser=yes`. The service reads it from its
credentials directory:

```sh
password=$(cat "$CREDENTIALS_DIRECTORY/api-db-password")
```

Admins sign where the secret goes, who reads it and the list of units, and on a
protected machine only an admin account can install or change a unit. But the
encrypted value has no signed author. Anyone who can merge to the policy repo can swap
in a value of their own, or an older one, and the service will trust it.

## Restarting after a change

A service keeps the copy it started with. After `bunkhouse secret set`, by default
`sudo bunkhouse status --host` on the machine lists the unit as stale, with the command
that restarts it. With `--restart auto` on the secret, the agent restarts each running
unit once per new value. A stopped unit is never started.

When a machine stops getting the secret, or a unit comes off the list, the agent takes
the credential away and restarts the unit so it loses its copy.

## Tips

Run the service with `DynamicUser=yes`, or as a local user nobody logs in as. With a
fixed `User=`, every other process running as that user can read the credential too.

List a template unit by instance, such as `worker@gpu0.service`. A bare
`worker@.service` gets nothing.

After a reboot, the unit may start before the agent writes its drop-in in `/run` again,
run without the secret, and then be stale. Use `Restart=on-failure` and a check in the
service to make it wait.

Inside a container, systemd may skip a credential silently. The drop-in checks the
credential is there, so the start fails instead.

## A daemon that wants its own key file

Some daemons, such as MUNGE, insist on a key file owned by their own user. Keep the secret root-only and have the unit copy it into place
before the daemon starts. The `+` runs that line as root:

```ini
# /etc/systemd/system/munge.service.d/key.conf
[Service]
ExecStartPre=+/usr/bin/install -o munge -g munge -m 0400 \
    /run/bunkhouse/secrets/munge-key /etc/munge/munge.key
```

Restart the daemon after the secret changes. The copy in `/etc/munge` is yours. When
the machine stops getting the secret, or Bunkhouse is uninstalled, the agent removes its
own file and drop-in but never that copy, so delete it yourself.

## New machines and root-only secrets

`bunkhouse machine accept` encrypts group secrets for the new machine if your laptop
can read them. Nobody away from the machines can read a root-only secret, so the
command names those instead. Once the change is merged and built, run:

```sh
bunkhouse secret sync api-db-password
```

This logs in over SSH as your admin account to a machine that already has the secret
and has applied the change, and that machine encrypts it for the new one too. `--via`
picks the machine. Your admin account must be active there, as a standing admin or
through an approval. Delegated machines have no admin accounts, so for a secret that
only goes to delegated machines, give the value again with `bunkhouse secret set`.

## Values

A value is text, so encode binary material yourself, as base64 for example. Bunkhouse
refuses a value that's too big and tells you the largest that fits.
Give a multi-line value, such as a PEM key or a JSON credential, with
`--from-file`.

## Next

[Dotfiles](/docs/guides/dotfiles/): give the whole team the same shell setup.
