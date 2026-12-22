---
title: "Compared with other tools"
linkTitle: "Compared with other tools"
description: "Why not Ansible, Teleport, FreeIPA, JumpCloud or Tailscale SSH on its own."
weight: 30
---

Bunkhouse handles the people on your Linux machines and nothing else, with no server
to run. These are the tools teams usually try first.

## Ansible or a script

Works fine until someone leaves while a machine is off, or two machines give the same
person different user IDs. A playbook only changes the machines it reaches on that run.
With Bunkhouse, a machine that was off catches up when it's back, and removals
always win.

Keep Ansible for the rest of the machine. It can install the agent and log in as a
Bunkhouse service account. See [Ansible](/docs/integrations/ansible/).

## Teleport

Teleport overlaps the most. It can create local users at login, with one user ID
across the cluster, and write sudo rules. But it's an access platform, so you
run its auth and proxy services and logins go through them. The free Community Edition
is for companies with fewer than 100 employees and under $10M in revenue.

Bunkhouse is much lighter. People log in with plain OpenSSH and their own keys, with
no proxy or control plane, and it handles their secrets and dotfiles too. If you need session recording, or
access to databases and Kubernetes, Teleport is the better fit.

## FreeIPA, LDAP and SSSD

These are real directories with servers you run, back up and keep reachable. SSSD can
cache logins for people who've logged in before, but new people, removals and changes
still need the server. Each Bunkhouse machine keeps a signed copy of the policy, so
logins work offline.

If you already run a directory that works, keep it. Bunkhouse won't enroll a machine
that takes its accounts from one, because those accounts would lose their SSH logins.

## JumpCloud and other identity platforms

These do far more, such as laptops and single sign-on. They're
paid per user, and the vendor's cloud decides who is root on your machines. Bunkhouse
is free and open source, and on protected machines nobody gets root without an admin's
own signature.

## Tailscale SSH on its own

Tailscale SSH decides who may connect and signs them in with their Tailscale login. It
doesn't create accounts, user IDs, homes or sudo rules, so the account has to exist
already. Bunkhouse makes the accounts and writes Tailscale's SSH rules so each person
lands in their own. See [Tailscale](/docs/integrations/tailscale/).

## Vault and other secret managers

A small team's secrets are mostly static: API keys, tokens, deploy keys. Bunkhouse
keeps those encrypted in your policy repo and delivers each to the Linux group that
should have it, with no vault to run or unseal and no second set of roles to keep in
step. It has no leases, dynamic passwords or record of every read, though, so teams
that need those should keep their vault.
