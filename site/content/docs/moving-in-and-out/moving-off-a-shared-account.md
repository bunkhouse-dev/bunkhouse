---
title: "Moving off a shared account"
linkTitle: "Moving off a shared account"
description: "Give everyone their own account on a machine the team shares as ubuntu or deploy today."
weight: 10
---

If your team shares one account on a machine, such as `ubuntu`, you can move everyone to
their own account while the shared one keeps working. Bunkhouse adds accounts beside
it and never deletes a local account.

## 1. Scan the machine

Before enrolling a machine people already use, scan it from your laptop. The scan
connects over SSH as root, as `machine add` does, and changes nothing:

```sh
bunkhouse migrate scan --ssh root@gpu-07
```

It compares the machine with your policy and reports:

- local accounts and groups whose name or ID clashes with one Bunkhouse would use
- sub-ID ranges that overlap Bunkhouse's, which enrollment refuses
- shared accounts, root, and a cloud image's account such as `ubuntu`, with their
  keys, passwords and `sudo` (ways in that Bunkhouse leaves alone)
- how many files and bytes each owner has under `/home`, `/data` and the other usual
  places, counting for up to five minutes
- usernames whose UID differs between machines, when you scan several

It exits 0 whenever it scanned every machine, so read the clashes even when it
succeeds.

## 2. Clear up clashes

If the machine has a local account with a person's name, such as a local `sarah`,
Bunkhouse leaves it alone, doesn't serve its own `sarah` there, and reports the clash
in `sudo bunkhouse status --host`. The same goes for a local account or group whose UID
or GID Bunkhouse would use, and a local group that already lists a person as a member.
Before you enroll, rename or remove the local account, or give the person a different
username.

Removing the account with `userdel` leaves `/home/sarah` owned by its old UID.
Bunkhouse won't use a home someone else owns, so sarah gets none, and status says so.
Give it to her once she's in Bunkhouse (`sudo chown -R sarah:sarah /home/sarah`), or
move it away and the next reconcile makes her a fresh one.

## 3. Add people and enroll the machine

```sh
bunkhouse person add sarah "Sarah Chen" \
    --github THEIR-HANDLE --group ml-research
bunkhouse machine add --ssh root@gpu-07 --tags gpu
```

The scan can't see clashes with usernames added since, so once the people are merged,
run `bunkhouse migrate scan --ssh root@gpu-07` again before `machine add` and clear
what it finds. See [People and groups](/docs/guides/people-and-groups/) and
[Machines](/docs/guides/machines/).

Once the change is built, everyone can log in as themselves with `ssh sarah@gpu-07`.

## 4. Move files over

Each person copies what they need from the shared home into their own, as root. That's
`sudo` on a delegated machine, or an admin account on a protected one:

```sh
sudo cp -a /home/ubuntu/sarah-experiments /home/sarah/
sudo chown -R sarah:sarah /home/sarah/sarah-experiments
```

Put work the whole team shares in a group's
[shared folder](/docs/guides/shared-folders-and-storage/), not in anyone's home.

Files on storage that several machines mount may belong to old UIDs that differ by
machine. `chown` them to the person's Bunkhouse account, which has the same UID
everywhere.

## 5. Move jobs off the shared account

Check the shared account's `crontab -l`, systemd user units and long-running processes
for anything that has to keep running. Move team jobs to a system unit or timer that
runs as a local system user, not one person's crontab, which stops when they leave.

## 6. Retire the shared account

When nobody needs the shared account, take its access away yourself, because
Bunkhouse never will:

```sh
sudo mv /home/ubuntu/.ssh/authorized_keys \
    /home/ubuntu/.ssh/authorized_keys.retired
```

Then remove the rule that gives it `sudo`, on cloud images usually
`/etc/sudoers.d/90-cloud-init-users`. Check with `sudo -l -U ubuntu`. Keep root's own
way in, and the console, for emergencies.

Don't skip this on a protected machine. An account with a key and `sudo` is a way to
root that no admin signed.

## Next

[Sudo and admin access](/docs/guides/sudo-and-admin-access/).
