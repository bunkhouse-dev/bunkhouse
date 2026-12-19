# Building the bundle in GitHub Actions

`bunkhouse-build.yml` is a template for the one job that builds and signs a team's
bundle: a workflow in the policy repository that runs `bunkhouse build` on every push
to the default branch, every four hours, and by hand, one build at a time. It
publishes `bundle.json` by pushing to a second repository with a deploy key of its
own, and each machine fetches it over SSH with a read-only deploy key of its own.
Nothing else is needed: no server, no bucket, no token anyone has to make.

It is not this repository's CI. `bunkhouse init` sets all of this up: the two
repositories, the build job's deploy key, the environment and its secrets, the
variables, the ruleset and the workflow, and starts the first build. `bunkhouse init --check` says what has drifted
since. The steps below are what it does, for a team that sets it up by hand: copy
the workflow into your policy repository as `.github/workflows/bunkhouse-build.yml`.

GitHub Free refuses a ruleset for a private repository, and may refuse an
environment. Where GitHub refuses one, `bunkhouse init` says what going on without it
leaves open and asks. Without a ruleset, anyone with write access pushes to the
default branch unreviewed; the secrets are in the environment, which only that branch
deploys to, so anyone with write access can push a workflow there and read them.
Without an environment, the two secrets are repository secrets, which the job reads
without the `environment:` line, and so does a workflow on any branch. Either way,
everyone with write access can read the bundle key and the build job's deploy key:
that is fine only when everyone with write access is trusted like an admin.
`bunkhouse init --check` reports each, and `bunkhouse init --repair` adds each once
GitHub allows it.

## Set it up

1. **A repository for bundles.** Create a repository that holds nothing but
   `bundle.json`, for example `acme/bunkhouse-bundles`, and make it private. Keep it
   apart from the policy repository: the key each machine holds can then read bundles
   and nothing else. Each publish replaces the default branch with one commit that
   holds only `bundle.json`.

2. **The build job's deploy key.** Make an Ed25519 key with no passphrase, add its
   public half to the bundles repository as a deploy key with write access, and keep
   the private half nowhere but the secret below:

   ```sh
   ssh-keygen -t ed25519 -N '' -C 'bunkhouse build job' -f publish-key
   ```

   Delete `publish-key` once it is stored. Machines get read-only deploy keys of their
   own when they are accepted.

3. **The bundle key.** Make one on a machine you trust, and keep it nowhere else
   than the secret below:

   ```sh
   head -c 32 /dev/urandom | base64
   ```

   Its public half is what `admins.yaml` lists under `bundle_keys`. Print it with the
   key in the environment:

   ```sh
   BUNKHOUSE_BUNDLE_KEY=... bunkhouse build --print-public-key
   ```

4. **An environment** named `publish` in the policy repository, with its
   deployment branches limited to selected branches, and none selected yet: no
   branch deploys to it, so no workflow reads what it holds. Give it:

   | Kind | Name | Value |
   | :-- | :-- | :-- |
   | secret | `BUNKHOUSE_BUNDLE_KEY` | the bundle key from step 3 |
   | secret | `BUNKHOUSE_PUBLISH_KEY` | the private key from step 2 |
   | variable | `BUNKHOUSE_ANCHOR` | the builder's anchor: an admins record and a snapshot the admins have checked. `bunkhouse init` makes it a repository variable, so that the check on pull requests reads it too |
   | variable | `BUNKHOUSE_PUBLISH` | `github-ssh:acme/bunkhouse-bundles/bundle.json@main`, with the bundles repository's default branch |

   The anchor lives here and not in the policy repository, so that no proposed change
   can move it.

5. **Branch protection** on the default branch: a merge there is what the job builds.

6. **The default branch deploys to `publish`**, and it alone: add it to the
   environment's selected branches, as a branch and not a tag, once it is protected.
   Only then give anyone else write access to the policy repository.

7. **The first bundle.** Run the workflow by hand with mode `first-publish`. It
   publishes serial 1, and only if nothing is published yet. From then on pushes and
   the schedule publish the next serial.

## Running it

- **After admins sign a new admins record**, move `BUNKHOUSE_ANCHOR` to it. An older
  anchor still works; a newer one trusts less history.
- **Rotate the bundle key before it expires.** Admins add the new key to
  `admins.yaml` and sign; then replace the `BUNKHOUSE_BUNDLE_KEY` secret. A key lives
  at most 90 days. `bunkhouse check` warns from 21 days before, and from 14 days before
  `bunkhouse build` warns and the workflow's `expiry` job opens one issue in the policy
  repository so it is not missed.
- **Rotate the build job's deploy key** with `bunkhouse init --repair` after deleting
  the old deploy key, or by hand as in step 2: add the new key, replace the secret,
  then delete the old key.
- **A build that stops** says why in the job log. A stale build (a state older than
  the one published) needs nothing: the next run builds the newest state.
- **If the published bundle is lost, broken or went back** to an older one, no run
  publishes until an operator acts. Run the workflow by hand with mode `recover` and
  `recover_above` set to the highest serial that `bunkhouse status` shows on any host.
  If that is not known, raise `epoch` in `admins.yaml` instead. Scheduled runs never
  recover.

## Tailscale SSH rules

The workflow's second job, `tailscale`, runs after each publish. With a Tailscale
OAuth client in the `publish` environment it runs `bunkhouse tailscale sync`, which
puts the rules for the commit just built into Bunkhouse's own block of the tailnet
policy file and leaves the rest of the file as it is. Without one it prints one line
and stops. `bunkhouse init --tailscale` stores the client; by hand, add:

| Kind | Name | Value |
| :-- | :-- | :-- |
| secret | `BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID` | the OAuth client's ID |
| secret | `BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET` | its secret |
| variable | `BUNKHOUSE_TAILSCALE_TAILNET` | optional: the tailnet ID, when it is not the client's own |

The client can rewrite every rule of the tailnet, not only SSH, so anyone who can
read the environment can too. The job never adds Bunkhouse's block to a file that has
none: run `bunkhouse tailscale sync` once by hand, which shows the change and asks.
A failure of this job marks the run and leaves the published bundle in place; the
sync job's wait looks at the `build` job only.

## Machines

Each machine makes its own fetch key when it enrolls and prints it in its entry:

```sh
sudo bunkhoused enroll -anchor ... -bundle github:acme/bunkhouse-bundles
```

`bunkhouse machine accept` adds that key to the bundles repository as a read-only
deploy key titled `bunkhouse NAME`, and `bunkhouse machine remove NAME` deletes it.
The machine reads the default branch over SSH, to `github.com` or, where port 22 is
closed, `ssh.github.com` on port 443, and checks GitHub's host key against the keys
built into it.
