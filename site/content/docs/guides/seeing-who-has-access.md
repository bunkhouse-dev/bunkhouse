---
title: "Seeing who has access"
linkTitle: "Seeing who has access"
description: "Who can log in where, who has root, and who reads each secret, from your laptop."
weight: 130
---

You can see who can get into what without logging in to a machine.

## Everything at once

<!-- tested -->
```sh
bunkhouse access
```

```text
tag:gpu, protected
  Machines      gpu-07
  Log in        priya, sarah, tim
  Admins        priya-admin, ticket until 2026-12-18T22:13:34Z
                  apr-ss2nkr9r46b1p4j9jkspq7sdhm: "debug OOM on gpu-07"
                tim-admin, standing
  Local groups  render: priya, sarah, tim
  Secrets       hf-token, group ml-research: priya, sarah, tim
```

It applies the machines' own rules to the accepted policy. Removed people get nothing,
and `sudo`, local groups and secrets reach only people who can log in. An admin account
or an approval shows only while machines would honour it. A machine with several tags
gets its own entry showing what they give it together.

It reports on the policy, not each machine. A machine that hasn't
fetched the latest bundle, or still holds a suspended admin account, can differ. See
[On a machine](#on-a-machine).

## One person

<!-- tested -->
```sh
bunkhouse access --person sarah
bunkhouse access --person jlee
```

After someone leaves, this shows whatever is still signed for them, such as an admin
account you need to remove. Add `--json` to either report to feed a script.

## A tag, a group, a secret

<!-- tested -->
```sh
bunkhouse tag show gpu
bunkhouse group show ml-research
bunkhouse secret list
```

`tag show` gives one tag's logins, standing admins, local groups, machines and secrets.
`group show` lists a group's members and everything that uses it. `secret list`
shows who reads each secret and where it goes.

## The state of the policy

<!-- tested -->
```sh
bunkhouse status
```

This shows the organisation, the last bundle published and how long machines will trust
it, changes not merged yet, and machines waiting to be accepted.

## History

Every change is a commit, so Git tells you who changed what:

```sh
git log -p machines/dev.yaml
```

## On a machine

```sh
sudo bunkhouse status --host
```

This shows the bundle the agent holds, when it last ran, anything it refused and why,
and each service's secrets. The agent's log has the rest. Without
`sudo`, `bunkhouse secret list` and `bunkhouse dotfiles status` show what's there for
you.

## Next

[Troubleshooting and getting back in](/docs/guides/troubleshooting/).
