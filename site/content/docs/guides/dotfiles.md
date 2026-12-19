---
title: "Dotfiles"
linkTitle: "Dotfiles"
description: "Give the team a shared .bashrc, keep your own dotfiles on every machine, and never lose an edit."
weight: 60
---

Bunkhouse manages three sets of dotfiles:

- The team's, such as a shared `.bashrc`. Every everyday account gets them.
- Your own, on every machine you can log in to. Where yours and the team's share a
  path, yours wins.
- Your admin account's. Admins sign these, because they run in a session that can
  become root.

You change all of them from your laptop with `bunkhouse dotfiles`.

## Share a file with the team

<!-- tested -->
```sh
bunkhouse dotfiles status --as tim
bunkhouse dotfiles push --team .bashrc
```

`--as` tells it who you are the first time, and it remembers. `push --team` shows the
diff and who'll get the file, then proposes it once you confirm. Once it's merged and
built, people get it at their next login.

## Keep your own

<!-- tested -->
```sh
bunkhouse dotfiles push .vimrc
bunkhouse dotfiles status
bunkhouse dotfiles diff
```

Without `--team`, `push` proposes the file as yours, or every managed file you've
changed if you name none. `status` shows where each file comes from and whether
yours differs, and `diff` shows how.

To push a file you changed on a machine, run this on your laptop:

```sh
bunkhouse dotfiles push --from gpu-07 .bashrc
```

Machines hold no credentials for the policy repo, so `push` and `rm` only run on your
laptop. `status`, `diff` and `pull` work anywhere.

## Your edits are never lost

On a machine, Bunkhouse writes a dotfile only if it's missing, still exactly what
Bunkhouse wrote, or the copy `/etc/skel` put there when the home was made. A file you
changed stays as it is, and your next login prints:

```text
bunkhouse: .bashrc differs from the team's version (bunkhouse dotfiles diff .bashrc)
```

To take the policy's version instead:

<!-- tested -->
```sh
bunkhouse dotfiles pull .bashrc
```

It backs up your version under `~/.local/state/bunkhouse/backup/` first.

## Your admin account's dotfiles

An admin account gets none of your everyday dotfiles. To give it a prompt and aliases:

<!-- tested -->
```sh
bunkhouse dotfiles push --admin .bashrc
```

An admin sees the diff and signs in one step. Anyone else's change waits for an admin to run `bunkhouse sign --pr` on its pull request. A machine
installs them only when every file matches what the admins signed.

If you'd edited one on a machine, the machine saves your copy first. Only root can
read it, and `sudo bunkhouse status --host` lists it until root removes it.

## Stop managing a file

<!-- tested -->
```sh
bunkhouse dotfiles rm .vimrc
```

The copy in your home stays. On machines, your next login removes copies you never
changed and leaves the ones you did. `--team` does the same for a team file.

## What push refuses

`push` won't take `.ssh/authorized_keys`, because an account only ever uses the keys in
the policy. It also refuses symbolic links, directories and large files.

Anyone who can fetch a bundle can read every dotfile in it, admin ones included, so
keep tokens in [Secrets](/docs/guides/secrets/).

## A dotfiles repository of your own

If you keep dotfiles in a Git repository with chezmoi, yadm, stow or an
`install.sh`, list it under your username in `people/extras.yaml`:

```yaml
schema: 1
people:
  sarah:
    dotfiles:
      repo: "https://github.com/sarahk/dotfiles"
      method: chezmoi
```

It runs in the background once per home, at your first login after you add it, and
again when the repository or the method changes.

## Details

### Shared homes

With [shared homes](/docs/guides/nfs-and-shared-homes/#shared-homes), your dotfiles
and Bunkhouse's record of what it wrote (`~/.local/state/bunkhouse/`) are the same on
every machine that mounts them. So an edit on one machine counts as yours on all of
them, and a dotfiles repository runs once for all of them. Keep machine-specific setup
out of it.

`bunkhouse check` refuses a secret `home_link` that goes to some of the machines sharing
homes and not others.

## Next

[Shared folders and storage](/docs/guides/shared-folders-and-storage/) shows how to
give a project a folder its whole group can write to.
