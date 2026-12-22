---
title: "Google Workspace and Microsoft Entra ID"
linkTitle: "Google and Microsoft"
description: "Let your directory decide who exists: a sync job mirrors people and groups into the policy repo."
weight: 10
---

A sync job in the policy repo mirrors your Google Workspace or Microsoft Entra ID users
and groups every hour. Join a group there and you get its access on every machine. Get
suspended there and you're locked out everywhere.

## Turn it on

Pick the directory when you start:

```sh
bunkhouse init --directory google --domain example.com
bunkhouse init --directory microsoft \
    --tenant 00000000-0000-0000-0000-000000000000
```

`init` adds `sync.yaml`, which names the directory, `usernames.go`, the rule for new
usernames, and the hourly **Bunkhouse sync** workflow. Only groups named
`bh-*` are mirrored. Widen `groups.include` in `sync.yaml` for more.

Next, give the job read-only access to your directory (below) and run
**Bunkhouse sync** by hand from the **Actions** tab. To look first, run
`bunkhouse sync --dry-run` in a working copy with the same variables set. Federated
credentials only work in Actions, so locally use a client secret, or a JSON key's path
in `BUNKHOUSE_GOOGLE_KEY_FILE`.

The first run adds you as a person. Then add your login key as
`people/keys/USERNAME.pub` in a pull request. A key only lets you log in where one of
your groups can, and with a directory, `init`'s `team` group starts empty. So put one
of your mirrored groups in `team` with `bunkhouse group set team --add-member group:NAME`,
or name one in a tag's `login`. `team` also has `sudo` on `dev`.

## What the job does

Removals go first, in one commit nobody has to approve. A run removes, or takes out of
a group, at most `max_removals_per_run` people, 5 by default, set in `sync.yaml`. A group
renamed so it no longer matches `include` counts all its members. If more would go, the
job changes nothing and names them. Check them, then run the job by hand with
`confirm_removals` set to exactly those usernames.

Additions and other changes wait until a bundle with the removals is published, an
earlier run's included. So a
person moved between groups never holds both in the policy, but a process started
before the move keeps the old group until it ends. If the two groups must never meet,
end their old sessions.

If the job can't read a page of the directory, the run changes nothing. A bad entry is
skipped and reported, and the run is marked failed so someone looks.

The job can only change the people and group files and add new IDs to `retired-ids`,
and it never sees the bundle key. The build refuses to publish a sync commit that
touches anything else.

## Usernames

The starter rule makes Ana Okafor `aokafor`, or `anokafor` if that's taken, then
`aokafor2`. To change it, edit `usernames.go` in a pull request, within limits
`bunkhouse check` explains. Once given out, a username never changes.

## Google Workspace

You need a super admin and a Google Cloud project.

1. In the Cloud console, enable the **Admin SDK API**, and create a service account
   with no roles, such as `bunkhouse-sync`. Note its **Client ID**.
2. In the Admin console, under **Security > Access and data control > API controls >
   Manage Domain Wide Delegation**, add that Client ID with these read-only scopes,
   separated by commas:

   ```text
   https://www.googleapis.com/auth/admin.directory.user.readonly
   https://www.googleapis.com/auth/admin.directory.group.readonly
   https://www.googleapis.com/auth/admin.directory.group.member.readonly
   ```

3. Pick a user the job acts as, ideally an admin who can only read users and groups.
   Set the repo variable `BUNKHOUSE_GOOGLE_SUBJECT` to their email, under **Settings >
   Secrets and variables > Actions**.
4. Give the job a credential. Workload identity federation is best, with no key to
   leak. Enable the **IAM Service Account Credentials API** and the **Security Token
   Service API**, set up a pool with a GitHub OIDC provider limited to your policy repo,
   set the variables `BUNKHOUSE_GOOGLE_WORKLOAD_PROVIDER` and
   `BUNKHOUSE_GOOGLE_SERVICE_ACCOUNT`, and give the repo **Service Account Token
   Creator** on the service account.

   Or put a JSON key for the service account in the secret `BUNKHOUSE_GOOGLE_KEY` of
   the `bunkhouse-sync` environment. If `init` couldn't set up an environment, as on
   GitHub Free, use the repo's secrets, which anyone with write access can read.

A group's name is the start of its email address, so `ML-Research@example.com` becomes
`ml-research`.

## Microsoft Entra ID

You need an admin who can grant tenant-wide consent.

1. Under **App registrations**, register an app for this directory only, with no
   redirect URI. Note its **Application (client) ID**.
2. Under **API permissions**, add the Microsoft Graph application permissions
   `User.Read.All` and `GroupMember.Read.All`, then **Grant admin consent**.
3. Set the repo variable `BUNKHOUSE_MICROSOFT_CLIENT_ID`.
4. Give the job a credential. A federated credential for **GitHub Actions** is best,
   with entity type **Environment** named `bunkhouse-sync`, or **Branch** with your
   main branch if `init` didn't set up an environment.

   Or use a client secret, in the secret `BUNKHOUSE_MICROSOFT_CLIENT_SECRET` of the
   `bunkhouse-sync` environment, or the repo's if there's none. Client
   secrets expire, so put the date in a calendar.

Guests are left out, only direct members count, and a group's name is its mail
nickname when it has an email address or its display name for a security group,
lowercased.

## When things change in the directory

Someone suspended who comes back keeps their username and UID. Their admin account
stays locked on machines that saw the suspension until an admin runs
`bunkhouse sign --reinstate`, or removes it with
`bunkhouse person admin-key USER --remove`. Machines that didn't see it, such as ones
enrolled since, don't lock it.

A group renamed in the directory keeps its first name in the policy, which machines and
files use. A group that stops matching `groups.include` counts as gone.

## Next

[Tailscale](/docs/integrations/tailscale/) shows how to log in over your tailnet.
