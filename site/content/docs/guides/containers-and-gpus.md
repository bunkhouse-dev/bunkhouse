---
title: "Containers and GPUs"
linkTitle: "Containers and GPUs"
description: "Rootless containers, the docker group, GPU device groups, notebooks and Kubernetes."
weight: 90
---

## Containers

Anyone in the `docker` group is effectively root, because they can start a container
that mounts the machine's disk.

- On a delegated machine, you can add people to `docker` from the policy. Only add
  people who already have `sudo` there:

  ```sh
  bunkhouse tag set dev --add-local-group docker=group:engineering
  ```

- On a protected machine, Bunkhouse refuses `docker`, `lxd`, `incus-admin` and
  `libvirt`. Use rootless Podman instead.

Rootless Podman needs no setup, because every person gets subordinate IDs in
`/etc/subuid` and `/etc/subgid` wherever they can log in. Lines already there stay. Keep
container storage on a local disk, not NFS.

## GPUs

NVIDIA's device files are usually open to every user. If a device is gated by a group
such as `render` or `video`, allow the group on the tag (a signed change) and say who
joins it:

```sh
bunkhouse tag set gpu --allow-local-group render \
    --add-local-group render=group:ml-research
```

Signing a local group accepts whatever it can do there, now and later, so only allow
groups that don't lead to root.

Bunkhouse doesn't schedule GPUs, so use
[Slurm](/docs/guides/databases-and-job-schedulers/#slurm) or agree among yourselves. It
can [cap each person's](/docs/guides/machines/#per-person-limits) memory, CPUs and
processes on a shared box, but not GPU memory.

## Notebooks and internal web apps

For Jupyter, have each person run it under their own account, bound to `localhost`, and
reach it with `ssh -L`. JupyterHub has to start each server as the person's
Linux user and sign people in through your directory, since Bunkhouse accounts have no
passwords.

Run dashboards such as MLflow, Grafana or TensorBoard as services, each with a local
system user, a root-only secret if needed, and its own sign-in in front.

A bastion should be a protected machine that everyone can log in to and that runs
nothing else. Go through it with `ProxyJump`, not agent forwarding.

CI runners run code from pull requests, so give them their own protected, admin-only
tag and no secret you care about. Never run them where people work.

## Kubernetes

Bunkhouse looks after a cluster's machines, not Kubernetes' own identities.

Make nodes protected and admin-only. Root on a node reads every pod's secrets there,
and nobody needs an everyday login on one.

For break-glass cluster admin, use an approval. With kubeadm, root on each control-plane
node can read the admin credentials, so an admin approves your admin account on
the control-plane tag for an hour, and you run
`sudo kubectl --kubeconfig /etc/kubernetes/admin.conf get nodes`. It's signed, logged
and expires by itself.

For day-to-day `kubectl`, set up single sign-on yourself, with RBAC bound to the same
directory groups.

Don't enroll autoscaled nodes. Build their image with no SSH access.

## Next

[Databases and job schedulers](/docs/guides/databases-and-job-schedulers/).
