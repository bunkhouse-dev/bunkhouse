---
title: "Databases and job schedulers"
linkTitle: "Databases and job schedulers"
description: "People log in to Postgres and MySQL as themselves with no password, and Slurm jobs run as their real accounts."
weight: 120
---

Bunkhouse doesn't configure databases or schedulers, but they already work with real
Linux accounts that have the same UID everywhere.

## PostgreSQL

Run the server as the package's `postgres` user, on a protected tag such as `db`, and
let people log in with peer authentication. Postgres accepts the role named after the
Linux user on the local socket, so nobody has a database password.

Narrow the packaged rule first. With the `local all all peer` that Debian and Ubuntu
ship, anyone who can merge to the policy repo could make an account named after your
application's role and log in as it. In `pg_hba.conf`, allow peer logins only for roles in a group you keep for people:

```text
local   all   +people   peer
```

Leave the `postgres` line alone, and narrow `local replication all peer` the same way.
Applications keep their own lines, with a password.

Give the grants to a role without login for each Bunkhouse group, and make each person
a login role in `people` and their groups' roles. A script run as `postgres` from a
timer can keep memberships in step with `getent group ml-research`. Have it touch only
roles it made, never one that was there before.

Bunkhouse doesn't make or remove database roles yet. When someone leaves, their Linux
account is locked, so they can't reach the socket, but their role stays. Switch its
login off with `ALTER ROLE sarah NOLOGIN`. Have people
create shared tables as the group's role (`SET ROLE atlas`), so nothing important
belongs to one person.

From a laptop, forward the socket over SSH. Peer authentication still works, and you
don't open a port:

```sh
ssh -N -L /tmp/pg/.s.PGSQL.5432:/var/run/postgresql/.s.PGSQL.5432 \
    db-1 &
psql -h /tmp/pg -U sarah atlas
```

The database superuser is effectively root, and `sudo -u postgres psql` needs root. So
your database admins are whoever has an admin account on the `db` tag, standing for
whoever runs the database and an approval for a one-off migration.

An application on another machine can't use the socket, so give it a password in a
root-only secret, as in [Secrets for services](/docs/guides/secrets-for-services/).

## MySQL and MariaDB

Both can let in the Linux account of the same name over the local socket:

```sql
-- MariaDB
CREATE USER sarah@localhost IDENTIFIED VIA unix_socket;
-- MySQL
CREATE USER 'sarah'@'localhost' IDENTIFIED WITH auth_socket;
```

Give the grants to one role per group, as with Postgres.

## Redis and stores with no users

Redis and similar servers can't tell Linux users apart. Control who gets in with a Unix
socket owned by a local group, and put a Bunkhouse group in it:

```sh
bunkhouse tag add cache --protected --login group:ml-platform \
    --allow-local-group redis --local-group redis=group:ml-platform
```

## Slurm

Slurm runs each job as the Linux user who submitted it, so that user needs the same UID
and groups on the controller, the login nodes and every compute node. Bunkhouse does
that for you. Keep the daemon users local, as the packages' `slurm` and `munge`.

Make the cluster's MUNGE key a root-only secret on its tag, and copy it into place as
in
[Secrets for services](/docs/guides/secrets-for-services/#a-daemon-that-wants-its-own-key-file).
The accounting database password in `slurmdbd.conf` is a root-only secret too.

List the same groups in `login` on the controller, login nodes and compute nodes,
because a job can't start where its user doesn't exist. Make all of these tags
protected. Jobs also need the same paths everywhere
(see [Shared folders and storage](/docs/guides/shared-folders-and-storage/)).

Bunkhouse doesn't touch Slurm's own accounts and limits, which you manage with
`sacctmgr`.

HTCondor, Grid Engine, PBS and LSF work the same way. Ray, Dask, Spark standalone and
Airflow run every task as whoever started the workers. Either each person starts their
own, or the service runs as a local system user and
everyone who submits work can read whatever it can.

## Scheduled jobs

A person's own crontab and timers run as them, and stop when they leave. Put
the team's nightly job in a system timer that runs as a local system user, or submit it
through the scheduler.

## Next

[Seeing who has access](/docs/guides/seeing-who-has-access/).
