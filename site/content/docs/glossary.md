---
title: "Glossary"
linkTitle: "Glossary"
description: "The words Bunkhouse uses, split into the ones you need on day one and the ones you'll meet later."
weight: 35
---

You need the first ten words to run a team on dev machines. The rest come with
protected machines, a second admin or a directory, and each links to the page that
covers it.

## Day one

| Word | What it means |
| :-- | :-- |
| Person | Someone on the team. They get one Linux account with the same username, UID and home path on every machine they can log in to. |
| Group | A set of people, such as `team` or `ml-research`. Tags give logins and `sudo` to groups. `init` makes `team` and puts you in it. |
| Tag | A kind of machine with its own access rules, such as `dev` or `gpu`. Each machine has one or more. |
| Machine | A Linux box you enrolled with `bunkhouse machine add`. Its tags decide who logs in and who has `sudo`. |
| Delegated | The kind of tag where people get `sudo` on their own account, as the policy repo says. Anyone who can merge can make someone root there, so it suits dev boxes. `init` makes `dev` delegated. |
| Policy repo | The private Git repo that holds people, groups, tags, machines, secrets and dotfiles as YAML. Every `bunkhouse` command that changes something edits it. See [How Bunkhouse works](/docs/how-it-works/#the-policy-repo). |
| Build job | The GitHub Actions workflow that turns the policy into the bundle and signs it. It runs on every merge to main and every four hours. |
| Bundle | The one signed file every machine reads. The build job publishes it to a second private repo. |
| Agent | `bunkhoused`, which runs as root on each machine. Every five minutes, plus up to a minute, it fetches the bundle and makes the machine match it. `sudo bunkhoused tick` skips the wait. |
| Secret | A value kept encrypted in the policy repo and given to the people and services allowed to read it, as an environment variable or a file. Root on a delegated machine can read it too. See [Secrets](/docs/guides/secrets/). |

## Later

| Word | What it means |
| :-- | :-- |
| Protected | The kind of tag where nobody's everyday account gets `sudo`. Root comes only from an admin account that admins signed for. See [Delegated and protected machines](/docs/concepts/delegated-and-protected/). |
| Admin-only | A protected tag with no everyday accounts at all, for production. |
| Admin | Someone who signs policy, listed with their signing key in `admins.yaml`. `init` makes you the first. An admin needn't have an admin account. |
| Admin account | A second Linux account, such as `tim-admin`, and the only way to root on a protected machine. See [Admin accounts and signing](/docs/concepts/admin-accounts-and-signing/). |
| Standing admin | Someone whose admin account is active on a tag all the time. |
| Approval | A signed grant that makes someone's admin account active on a tag or machine for up to 7 days. |
| Request | A pull request, made by `bunkhouse request admin`, that asks for an approval. It grants nothing by itself. See [Sudo and admin access](/docs/guides/sudo-and-admin-access/#ask-for-access). |
| Signature | Changes that could make someone root on a protected machine, or change which machines exist or where secrets go, need an admin's signature. Commands sign as they go, and `bunkhouse sign` signs a change made by hand. |
| Quorum | How many admins must sign each kind of change, set in `admins.yaml`. See [Two admins](/docs/concepts/admin-accounts-and-signing/#two-admins). |
| Anchor | One line starting `bha1:` that names your admins and a signed policy. Laptops, the build job and machines trust the policy only from it, so get it from an admin, never from the policy repo. See [The anchor](/docs/concepts/admin-accounts-and-signing/#the-anchor). |
| Bundle key | The key the build job signs bundles with. It lasts 90 days at most. See [The bundle key](/docs/how-it-works/#the-bundle-key). |
| Sync job | A job in the policy repo that mirrors people and groups from Google Workspace or Microsoft Entra ID. See [Google and Microsoft](/docs/integrations/google-and-microsoft/). |
