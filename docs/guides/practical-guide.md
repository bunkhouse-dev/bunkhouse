# Running a team on Bunkhouse: a practical guide

Draft, 2026-12-17. Written against the third drafts of
[C1](../contracts/C1-policy-repo.md) and [C2](../contracts/C2-signed-envelopes.md).

Most of this guide was written before Bunkhouse was built. There, the plain-Linux
commands marked *checked* were run on Ubuntu 24.04 with accounts shaped like Bunkhouse
accounts. In [Secrets](#secrets) and [Dotfiles](#dotfiles), *checked* means it ran on
Bunkhouse itself, with its commands. The list is in
[What was checked](#what-was-checked). File names and commands can still change before
the contracts are frozen.

Short on time: read [The idea](#the-idea) and
[What kind of machine is it](#what-kind-of-machine-is-it). The rest is reference.

1. [The idea](#the-idea)
2. [Before the first machine](#before-the-first-machine)
3. [Windows](#windows)
4. [What kind of machine is it](#what-kind-of-machine-is-it)
5. [Which identity runs what](#which-identity-runs-what)
6. [Living with two accounts](#living-with-two-accounts)
7. [Shared folders](#shared-folders)
8. [Shared storage across machines](#shared-storage-across-machines)
9. [Secrets](#secrets)
10. [Dotfiles](#dotfiles)
11. [Deploying a service](#deploying-a-service)
12. [Ansible](#ansible)
13. [Databases](#databases)
14. [Job schedulers](#job-schedulers)
15. [Containers and GPUs](#containers-and-gpus)
16. [Kubernetes](#kubernetes)
17. [Other shared services](#other-shared-services)
18. [Tailscale](#tailscale)
19. [People joining, moving and leaving](#people-joining-moving-and-leaving)
20. [Syncing from Google or Microsoft](#syncing-from-google-or-microsoft)
21. [Who has access to what](#who-has-access-to-what)
22. [What needs an admin's key](#what-needs-an-admins-key)
23. [A worked example](#a-worked-example)
24. [What to avoid](#what-to-avoid)
25. [Open points](#open-points)
26. [What was checked](#what-was-checked)

## The idea

Bunkhouse gives every person one real Linux account, with the same name and the same
UID on every machine. The advice in this guide is to use that account as the identity
for everything else, and not to build a second identity system beside it.

Seven rules cover most decisions:

1. **One person, one account, never shared.** Nobody logs in as a team account.
   Shared work goes through groups.
2. **Software runs as its own local user.** Postgres runs as `postgres`, Slurm as
   `slurm`, your API as a user its systemd unit creates. Those users come from the
   package or the unit. They are not Bunkhouse accounts and should not be.
3. **A machine is protected unless people need root on it every day.** Dev boxes are
   delegated. Everything else is protected. Production is protected and admin-only.
4. **Root is a second account.** On a protected machine you are root only as
   `<you>-admin`, a separate account whose keys admins sign. It is standing for the
   one or two people who run the machine, and a ticket of at most 7 days for anyone
   else.
5. **Access follows groups from your directory.** Logins, shared directories,
   database roles and secret readers all name a group. Adding someone to the group in
   the directory is the whole change.
6. **Credentials are secrets, not files in home directories.** A person's token goes
   to a reader group. A service's credential is root-only, and systemd hands it to the
   service.
7. **Anything that must survive a person leaving does not run as that person.** When
   an account is removed, its sessions, crontab and timers go with it.

## Before the first machine

Everything Bunkhouse does starts from one Git repository, the policy repo. Set that up
with care before enrolling anything. `bunkhouse init` asks a few questions and sets up
everything in this section that GitHub allows through its API, and
`bunkhouse init --check` reports later drift from it. The advice below is what it
applies.

- **Keep the repo private and protect its main branch.** Whoever can merge there
  decides who may log in where, who is in each reader group, which SSH keys a person
  or a service account has, and root on every delegated machine. Require a review for
  every merge, and keep the list of people who can approve short.
- **Have two admins.** Admins sign what a merge alone cannot change: which machines
  exist and what kind they are, who is a standing admin, every admin account and its
  keys, which machines and which group a secret goes to, and every ticket. With the
  default quorums, changing the admins file takes two admins and everything else
  takes one. When you add the second admin later, `bunkhouse sign` asks whether both
  must sign changes to the admins, yes by default. An ordinary SSH key works for signing. A hardware security key is better
  if you have one, and the admins file can require them. Either way, each admin
  should register a second key and keep it somewhere else.
- **Admins and people who can merge are two lists.** They may overlap. A sensible
  start: everyone can open a pull request, a few can merge, two or three are admins.
- **The directory decides who exists.** People and groups come from Google Workspace
  or Microsoft Entra ID through the sync job, which writes them into the repo. A team
  with no directory adds people with a command. See
  [Syncing from Google or Microsoft](#syncing-from-google-or-microsoft).
- **One CI job builds and signs the bundle, and it is not your product's CI.** That
  job holds the bundle key. A stolen bundle key cannot grant root on a protected
  machine, but until it expires it can do everything a merge can. Run the job where
  code from pull requests never runs.
- **Plan to replace the bundle key before it expires.** A bundle key lives at most 90
  days. On GitHub, the build workflow warns and opens an issue in the policy repo 14
  days before it expires (and `bunkhouse check` warns from 21 days before); putting the
  date in a calendar is still good practice.
  Replacing it changes the admins file, so with the defaults two admins have to sign
  at least that often, and live tickets are approved again afterwards.
  `bunkhouse bundle-key replace` makes the new key and adds it to the admins file for
  `bunkhouse sign`; once that change is merged, the new key is stored where the build
  job reads it. If a bundle key may have been stolen, replace it at once with
  `--retire NAME`, which prints the old key's lines to delete in the same change.
- **On GitHub Free, give write access only to people you would make admins.** Free
  plans cannot protect a private repo's main branch. Anyone who can push can then push
  a workflow to main and read the bundle key from the build job. `bunkhouse init` says
  so when it sets up a repo without protection.

**No server to run.** Three things have to live somewhere, and GitHub can be all of
them: the policy repo, the job that builds and signs the bundle (a workflow in that
repo, run on every merge and on a timer), and the one file that machines fetch, in a
second private repo that holds nothing else. Nobody makes a token for any of it:
`bunkhouse init` needs only your own GitHub login. The build job pushes the file with
a key of its own that can write to that repo and nothing else, and each machine reads
it over an outgoing SSH connection, on port 22 or 443, with a read-only key it made
when it was enrolled. Taking a machine out takes its key away. Machines want a fresh
bundle regularly: with the default settings, if none arrives for 24 hours new sudo
stops, and after 7 days new logins stop. Open sessions go on. Another CI can run the
same build, as long as it publishes to GitHub or to a directory: in v1.0 the bundle
goes to GitHub or to a local path, and a storage bucket (S3, R2, GCS) comes after
v1.0. Without GitHub, a machine can read `bundle.json` from a local path: copy the
new file in under another name and rename it over the old one, so the agent never
reads a file half written.

**Installing Bunkhouse.** Each release is signed, and every install line checks the
signature against the release key built into it before anything is installed.

- **On your laptop**, macOS or Linux, without root. It puts `bunkhouse` in
  `~/.local/bin`:

  ```sh
  gh release download --repo bunkhouse-dev/bunkhouse --pattern install.sh --output - | sh
  ```

- **On a Windows laptop**, see [Windows](#windows).

- **On a machine**, Debian 12 or 13, Ubuntu 22.04, 24.04 or 26.04, RHEL, Rocky Linux or
  AlmaLinux 9 or 10, or Amazon Linux 2023, amd64 or arm64: `bunkhouse machine add
  --ssh root@HOST` installs the package from your laptop, enrolls the machine and
  accepts it, in one command (see [Adding a machine](#what-needs-an-admins-key)). It
  takes the `.deb` with `--deb` and, for the RHEL family, the `.rpm` with `--rpm`.
  Installing the package changes nothing about logins until the machine is enrolled;
  removing it (`apt-get remove bunkhouse`, `dnf remove bunkhouse`) puts the machine
  back as it was, leaving homes.
- **On the RHEL family** authselect owns `nsswitch.conf` and the PAM files, so enrolling
  selects a profile of Bunkhouse's own, `custom/bunkhouse`, made from the one the
  machine had, and removing the package selects the old one again. Enrolling refuses a
  machine whose authselect files were changed by hand, and says what to run. SELinux
  stays enforcing: the package loads a small policy module that lets sshd read
  Bunkhouse's keys and the programs that look up accounts read its table, and nothing
  more. The admin group is `wheel`.

The Bunkhouse repository is private for now, so these lines use your own GitHub login
(`gh`, or `GITHUB_TOKEN`) and a machine cannot download Bunkhouse by itself. Once it
is public they become `curl -fsSL https://bunkhouse.io/install.sh | sh`, and
`bunkhouse machine add` prints a line that installs and enrolls on the machine itself;
the switch is one setting, `packaging/release/base-url`.

Until then the jobs in the policy repo install Bunkhouse from source with one more
key, which can only read the Bunkhouse source. They cannot use a release: downloading
a private repository's release needs a token that can read the repository, and a
deploy key reads Git and nothing else. Every job in the policy repo can read that key,
including checks on pull requests from branches in the same repo. It goes away when
the jobs switch to the public release.

## Windows

`bunkhouse.exe` runs on Windows 10 and 11, on amd64 and arm64, and does what it does
on a Mac: `init`, `person`, `machine add` (with `--ssh` too), `sign`, `approve`,
`secret`, `dotfiles`, `check`, `build`, `status`, `tailscale` and `ansible`. The
machines still run Linux; the agent never runs on Windows. WSL works as
well: inside it, `bunkhouse` is the Linux command, installed with `install.sh`.

**Installing.** In PowerShell, without administrator rights:

```powershell
gh release download --repo bunkhouse-dev/bunkhouse --pattern install.ps1 --output - | Out-String | iex
```

It checks the release's signature with Windows' own `ssh-keygen`, puts
`bunkhouse.exe` in `%LOCALAPPDATA%\Programs\bunkhouse`, and adds that directory to your
PATH. Once the repository is public the line becomes
`irm https://bunkhouse.io/install.ps1 | iex`.

**OpenSSH.** Signing, `machine add --ssh` and `dotfiles push --from` use Windows' own
OpenSSH, `ssh.exe` and `ssh-keygen.exe` in `C:\Windows\System32\OpenSSH`, which is the
optional feature "OpenSSH Client", installed by default on current Windows. To sign
with a key held by the agent, start the agent's service once, in an administrator
PowerShell, and add the key as yourself:

```powershell
Get-Service ssh-agent
Set-Service ssh-agent -StartupType Automatic
Start-Service ssh-agent
ssh-add $env:USERPROFILE\.ssh\id_ed25519
```

Git for Windows has an `ssh` of its own in `usr\bin`, which is not on the PATH unless
you put it there; if you do, put `System32\OpenSSH` first.

**Security keys.** Windows' OpenSSH reaches a FIDO2 key through Windows' own
security-key dialog, which asks for the touch, and for the PIN when the key needs
one. The signature it writes is in the same format as on a Mac or Linux, and
Bunkhouse accepts it. Make the key with `ssh-keygen -t ed25519-sk`; if Windows'
`ssh-keygen` refuses that type, use `-t ecdsa-sk`, which signs just as well. Security
keys need Windows' OpenSSH 8.9 or later (`ssh -V`). This has not been tried with a
real key yet.

**Git and line endings.** Install Git for Windows. `bunkhouse init` writes a
`.gitattributes` holding `* -text` into the policy repository, so Git's
`core.autocrlf` never changes a line ending in what was signed. `bunkhouse check`
refuses a policy file with CRLF line endings and names that cause. A repository made
before this has no `.gitattributes`: add the line, commit it, and check the files out
again.

**Executable files.** Windows has no executable bit. Bunkhouse reads a dotfile's mode
from Git's index, and a command that writes an executable dotfile stages it as
executable. A dotfile that Git does not track yet, or any dotfile of a policy kept as
a plain directory (`--host dir`), has no mode Windows can tell, and `bunkhouse check`
says so: add it with `git add` (and `git update-index --chmod=+x FILE` if it is
executable), or check a plain directory on Linux or macOS. A home on Windows cannot
tell either: `dotfiles push` from it keeps the policy's mode for a file it already
manages and adds a new one as not executable, saying so each time. `--from MACHINE`
reads the file and its mode from a Linux home instead.

**Names.** `bunkhouse check` refuses, on every system, a path that a checkout on
Windows cannot hold: a device name such as `con` or `nul.txt`, a name ending in a dot
or a space, and two paths that differ only in case. So a policy made on Linux always
checks out on Windows.

**Keys and secrets.** Bunkhouse keeps its files in `%APPDATA%\bunkhouse`: the anchor,
settings, bundle keys and your laptop key for secrets. Each is readable by you alone,
which on Windows is an access control list that grants you, SYSTEM and
Administrators and nobody else. A key that anyone else can read is refused, with the
`icacls` command that fixes it. On a domain with roaming profiles, `%APPDATA%` is
copied to the profile server.

**Editing a secret.** `secret edit`, and `secret add` or `set` with no value given,
open `%VISUAL%` or `%EDITOR%`, else Notepad. The command is split as Windows splits a
command line, with no shell, so a path with spaces is quoted:
`$env:EDITOR = '"C:\Program Files\Notepad++\notepad++.exe" -multiInst -nosession'`.
Windows has no directory in memory, so while the editor is open the value is in a
file on disk, under `%LOCALAPPDATA%\bunkhouse\tmp`, readable by you alone, and it is
overwritten and removed when the editor closes. To keep a value off the disk, give it
with `--from-file`, or on standard input from Command Prompt (`bunkhouse secret set
NAME < value.txt`); PowerShell's pipe adds a line ending of its own.

**A terminal.** Bunkhouse asks its questions in a Windows console: PowerShell or
Command Prompt, in Windows Terminal or on their own. Git Bash's window is not a
console, so there Bunkhouse asks nothing and needs its answers as options, or runs
under `winpty bunkhouse ...`.

**What stays on Linux.** The sync job runs in CI on Linux, and `bunkhouse sync`
refuses on Windows. `bunkhouse status --host` runs on an enrolled machine.

## What kind of machine is it

Every machine carries one or more tags, and every tag is protected or delegated. The
choice is per machine and it is permanent: changing it means reinstalling the machine
and enrolling it again.

| Machine | Kind | Who may log in | Who is root |
| :-- | :-- | :-- | :-- |
| A team's dev box or sandbox | delegated | the team | the team, with `sudo` |
| Shared GPU or research box | protected | the research groups | admin accounts |
| Bastion or jump host | protected | everyone | admin accounts |
| Cluster login node | protected | everyone who submits jobs | admin accounts |
| Cluster compute node | protected | the same groups as the login node | admin accounts |
| Database server | protected | people who query from the box, or nobody | admin accounts |
| Production service box | protected, admin-only | nobody | admin accounts |
| Kubernetes node | protected, admin-only | nobody | admin accounts |
| CI runner that builds pull requests | protected, admin-only, on a tag of its own | nobody | admin accounts, and in practice any code a pull request runs |

- **Delegated means the directory and the policy repo decide root.** Anyone who can
  merge to the policy repo, and anyone who controls a directory group, can get root
  there. That is fine for a sandbox. Never send a secret you care about to a delegated
  tag.
- **Protected with logins** suits shared machines. People work there without sudo, and
  who may log in still follows the directory. Someone with merge rights can give
  themselves a login on such a machine, but never root.
- **Admin-only** suits production. No normal account exists on the machine at all, so
  nothing in the unsigned part of the repo reaches it. Every person who touches it
  does so through an admin account that admins signed.
- **When unsure, choose protected.** A protected machine can become admin-only later
  without re-enrolling. Nothing is lost by being strict: a person who needs root gets
  an admin account or a ticket.
- **Give each role its own tag**, such as `gpu`, `db`, `prod`. Tickets, standing
  admins and secrets are all scoped by tag, so tags are the unit of "who is root
  where".
- **Ubuntu 26.04 ships sudo-rs as `sudo`**, which cannot enforce the expiry of
  Bunkhouse's sudo rules, so enrolling switches `sudo` to classic sudo, installing it
  if needed, once classic sudo accepts the machine's own rules and keeps every local
  admin's sudo; `bunkhoused unenroll` switches it back.

**Making a tag.** `bunkhouse init` offers a first one: `dev`, delegated, where the
group `team` logs in and has sudo, with you in `team`. Each other tag is one command,
which takes its kind, who logs in and, on a delegated tag, who has sudo:

```sh
bunkhouse group add ml-research --member user:sarah --member user:priya
bunkhouse tag add gpu --protected --login group:ml-research \
    --standing-admin user:tim --allow-local-group render --local-group render=group:ml-research
bunkhouse tag set gpu --add-login group:ml-platform
bunkhouse tag show gpu
```

A person is `user:NAME` and a group `group:NAME`, always with the prefix. The command
writes `machines/gpu.yaml`, runs the checks, and commits the change or opens a pull
request, as `bunkhouse person add` does. What admins sign, the kind, the standing
admins and the allowed local groups, it signs in the same change, with your key; who
logs in and who has sudo it leaves unsigned. `tag set` never changes the kind: a
machine keeps its kind for life, so the way to another kind is a new tag and
enrolling the machine again. `tag remove` deletes a tag no machine carries and no
secret or ticket names. `group set ml-research --add-member user:jlee` changes a
group's members; a group mirrored from Google or Microsoft follows the directory and
is changed there.

The tag file is plain YAML, and writing it by hand, then running `bunkhouse sign`,
does the same:

```yaml
# machines/gpu.yaml
schema: 1
kind: protected
login: [group:ml-platform, group:ml-research]
standing_admins: [user:tim]
allowed_local_groups: [render]
local_groups:
  render: [group:ml-research]
```

`bunkhouse folder` changes `shared_folders`, and `addons` is written by hand in
v1.0; `bunkhouse tag show` lists them.

## Which identity runs what

| Need | Use | Why |
| :-- | :-- | :-- |
| A person doing their work | their own account | one name and UID everywhere |
| A person fixing a protected machine | their admin account | signed keys, standing or for the length of a ticket |
| A daemon from a package: Postgres, MySQL, Slurm, Docker, kubelet | the local user the package creates | it exists without Bunkhouse and nothing in the repo can touch it |
| A service you wrote | a systemd unit with `DynamicUser=yes`, or a local system user | the same |
| A job that owns files on storage shared between machines | a Bunkhouse service account | the same UID on every machine, never reused |
| An outside system that logs in over SSH, such as a deploy from CI or Ansible on delegated machines | a Bunkhouse service account with its own key | the key is in the repo and one commit removes it |
| Ansible on protected machines | the admin account of the person running it | only admin accounts get sudo there, and it is signed |

Four things to know about service accounts:

- **A service account is as trusted as the policy repo.** It is a normal account, so
  nothing about it is signed. Whoever can merge to the repo can add a key for it and
  log in as it. Do not make a service account the reader of a production credential.
- **Nobody can switch to one on a protected machine**, except root. There is no rule
  that lets a person run commands as a service account. On a delegated machine anyone
  with sudo can use `sudo -u <account>`.
- **It cannot take a local user's name.** A managed name may not equal a system user,
  and a host refuses to serve a name it already has locally. Do not call a service
  account `postgres` or `slurm`.
- **It gets a sub-ID block only when it is added.** A job that runs rootless
  containers needs one: give `--subids` to `bunkhouse service-account add`. One is
  never added later, because a block belongs to its UID from the start.

`bunkhouse service-account add`, `keys`, `remove`, `restore`, `show` and `list`
manage them, as `bunkhouse person` manages people. Each change is one commit and
needs no signature. A service account comes from the policy repo, never from the
identity provider, so a team with a directory adds its service accounts the same way.

## Living with two accounts

On a protected machine, a person who administers it has two accounts: `tim` for work
and `tim-admin` for changing the machine. They are separate Linux users on purpose.
Nothing the unsigned side controls, such as personal dotfiles, a shared home or a key
added through a merge, is ever on the path to root.

Why not `sudo` on your own account, as on any Linux box? Linux protects one account
from another. It does not protect an account from itself. A home that is the same on
every machine can be written by root of the least protected machine that mounts it,
so whatever runs from that home is only as trusted as that machine. Root on a
protected machine is therefore reached from an account whose home never leaves it.

- **Log in as yourself by default.** Use the admin account only to change the machine:
  install a package, edit a unit, fix a disk. Log in with `ssh tim-admin@gpu-1` and
  use `sudo` from there.
- **Give the admin account its own key**, ideally a hardware security key. Using the
  same key as your normal account is allowed, and then one stolen laptop key is root.
- **Its home is bare.** It is on the machine's own disk, the shell is `bash`, and it
  gets none of your personal dotfiles, secret variables or links. For a prompt and
  aliases, put a few small files in the signed admin dotfiles directory of the policy
  repo. Admins sign every change to them and they travel to every protected machine,
  so keep them short and put nothing private in them.
- **Do not do project work as the admin account.** It is in no project group, and the
  files it creates belong to it or to root. If you repair something in a shared
  directory, do it as the owner (`sudo -u sarah ...`) or hand the files back with
  `chown` afterwards.
- **Let Bunkhouse write the SSH config.** `bunkhouse ssh-config --write`, run on your
  own computer, writes an entry for the machines you may log in to, with your username
  and key, and, if you have an admin account, one that gives it your admin key:
  `ssh gpu-1` is you, `ssh aokafor-admin@gpu-1` is your admin account. The admin
  account's entry looks like this:

      Match user aokafor-admin
          IdentityFile ~/.ssh/id_ed25519_sk_admin
          IdentitiesOnly yes

- **Connect to the admin account from your own computer**, not by hopping from your
  normal session on the machine. A session that started from your shared home is not
  a safe place to type from on the way to root.

- **Without a standing entry**, ask an admin for a ticket: a tag and a number of
  hours, up to 7 days. When it ends, the account stops working and its sessions close.
- **On a delegated machine there is no second account.** You use `sudo` from your own.

## Shared folders

Give each project a folder owned by its group: one from the directory, or one that
`bunkhouse group add ml-research --member user:sarah` makes. Add the folder to the tag
of the machines that should have it, and Bunkhouse makes it there:

    bunkhouse folder add /data/ml-research --tag gpu --group ml-research \
        --needs-mount /data --read-only-for ml-readers

The command writes the entry in the tag file:

```yaml
# machines/gpu.yaml
shared_folders:
  - path: /data/ml-research
    group: group:ml-research
    needs_mount: /data              # optional
    read_only_for: group:ml-readers # optional
```

Each machine of the tag then has `/data/ml-research` owned by `root:ml-research`, mode
2770, with a default ACL:

- The setgid bit makes new files and directories belong to `ml-research` and not to
  the creator's private group.
- The default ACL makes them writable by the group, whatever the creator's umask.
  Without it a new file gets mode `rw-r--r--` under the usual umask of 022, and the
  rest of the group cannot change it.
- `read_only_for` lets a second group read the folder and not write in it. Everyone
  else cannot enter it.
- Membership of `ml-research` follows the directory, so joining and leaving the project
  needs no change on any machine.
- A removed person's files keep their name in listings, because the account stays as a
  locked entry and the UID is never given to anyone else.

Rules worth knowing:

- **Where.** The path is under `/data`, `/srv`, `/scratch`, `/shared` or `/mnt`, never
  `/home` or anywhere else, and at most 16 folders per tag.
- **`needs_mount`.** Name the mount point the folder belongs on. Until it is mounted,
  the machine makes nothing and says so in its journal, so a disk that failed to mount
  never gets a folder on the root disk by accident. Bunkhouse makes only the folder
  itself: create `/data`, or mount it, yourself.
- **A new top directory needs a restart.** The agent's service may write only under
  those five directories, and only those that existed when it started. Create
  `/scratch` later and run `sudo systemctl restart bunkhoused` once; until then the
  folder is reported as failed. A disk mounted on a directory that was there needs no
  restart.
- **Only the folder.** Bunkhouse sets the folder's own owner, mode and ACL when they
  drift, and never touches what is inside. It deletes nothing: take an entry out with
  `bunkhouse folder remove` and the folder and its files stay, unmanaged.
- **Signed on protected machines.** On a protected tag, `shared_folders` is part of
  what admins sign, like `allowed_local_groups`. On a delegated tag it is not.

Doing it by hand on a machine Bunkhouse does not manage (*checked*):

    install -d -m 2770 -g atlas /srv/atlas
    setfacl -d -m g::rwX /srv/atlas

## Shared storage across machines

What Bunkhouse gives shared storage is owners that are right everywhere: a person and
a group have the same UID and GID on every machine, so files written from one machine
belong to the same person on all of them.

- **NFS from one of your machines.** `bunkhouse nfs add projects --server-tag files
  --path /data/projects --mount-tags gpu --mount /shared/projects` has the one
  machine of `tag:files` export the directory with fixed settings (NFSv4,
  `root_squash`, `sync`, `manage-gids`) and every `gpu` machine automount it. On a
  tailnet the export is open to each `gpu` machine's tailnet address alone, and they
  mount from the server's tailnet name; machines off the tailnet need `--network
  10.0.0.0/24`. List the project's shared folder on `tag:files` at
  `/data/projects`, not on the machines that mount it. A mount never crosses kinds.
  ([C3](../contracts/C3-host-behaviour.md#nfs-exports-and-mounts); not yet checked on
  real hosts: `packaging/install/nfs-hosts-test.sh` is the test.)
- **Shared homes.** `bunkhouse nfs add home --server-tag files --path /data/home
  --homes --mount-tags dev,gpu --mount /shared/home` keeps every everyday account's
  home at `/shared/home/<name>` on the `dev` and `gpu` machines. The server makes the
  homes; admin homes stay on each machine's disk; Podman keeps its storage on each
  machine's disk. While the server does not answer, each machine holds the homes
  mount back from the first login or agent tick that finds it down: logins take
  seconds, start in `/` without the home, say why, and keep their logind session;
  the homes come back at the first tick after the server answers. ([C3](../contracts/C3-host-behaviour.md#shared-homes).)

For storage you run yourself, mount it on each machine as you would anyway, then list
the folder in the tag file with `needs_mount` naming the mount point. Each machine sets
the folder the same way, so it does not matter which one gets there first.

- **A NAS.** Use its NFS export the same way. Turn off any ID mapping or "squash all
  users" option, so that the NAS keeps the UIDs and GIDs the clients send.
- **AWS EFS.** Mount it with `amazon-efs-utils`
  (`fs-12345678:/ /data efs _netdev,tls 0 0`). EFS keeps the UIDs and GIDs it is sent.
  Do not use an access point that forces one user.
- **Google Filestore.** It is NFSv3: mount `10.0.0.2:/share /data nfs
  defaults,_netdev 0 0`.

Things to get right:

- **`sec=sys` trusts every client's root.** Plain NFS believes the UID a client sends.
  Root on any machine that mounts the export can act as anyone on it, `root_squash`
  or not, because root can become any user. Mount a share only on machines whose
  root you trust as much as its most sensitive file. In practice: do not mount a share
  that protected machines use on a delegated machine, where people have root.
- **The 16-group limit.** An NFS client sends at most 16 of a user's groups with each
  request. A person in more groups than that loses access to some directories with no
  error that explains it. Set `manage-gids=y` under `[mountd]` in `/etc/nfs.conf` on
  the server, so that the server looks the groups up for itself. The server then has
  to know the same accounts and groups, so enroll it and list those groups in its
  `login` (see [Open points](#open-points)).
- **Do not share `/home` across trust levels.** A shared `/home` lets a delegated
  machine, where people have root, plant a `.bashrc` for a person who later logs in on
  a protected machine. Share project and scratch directories widely, and share `/home`
  only between machines of the same kind and purpose. Admin accounts are not exposed
  to this, because their homes are always on the machine's own disk.

## Secrets

A secret is one encrypted file in the policy repo and one signed entry that says which
tags receive it and whether a group may read it. On a machine it is the file
`/run/bunkhouse/secrets/<name>`, in memory only. Nobody edits either by hand, or needs
to know SOPS or `age`: `bunkhouse secret` does every step, and says what happens next.
Marked *checked*, it ran with these commands on Debian 13 and Ubuntu 24.04 (see
[What was checked](#what-was-checked)).

**A person's credential**, such as a model hub token or a cloud key for research:

    bunkhouse secret add hf-token --tags gpu --group ml-research --env HF_TOKEN

It first says who gets it (*checked*):

    hf-token:
      Machines: gpu-1 (tag:gpu)
      Readers: root, and the group ml-research: sarah, tim
      Laptop keys: sarah, tim
      Variable: HF_TOKEN, in the readers' login shells

Then it takes the value: from your editor, from `--from-file`, or from standard input
when that is not a terminal, never from the command line. Where your editor has no
private directory in memory, as on macOS, you type or paste the value at a prompt that
does not show it, `Value (not shown):`. The prompt takes one line, so a value of more
than one line, such as a PEM key or a JSON credential, goes in a file given with
`--from-file`. An admin signs the entry and writes the encrypted file in the same step;
the next build publishes it and the machines pick it up within minutes (*checked*).

- On `gpu-1` the file is owned by `root:ml-research` with mode 0440. Members read it;
  anyone else who may log in there is refused (*checked*).
- `HF_TOKEN` is set in login shells, bash and zsh, as `ssh gpu-1` starts. It is not
  set in `ssh gpu-1 command`; read the file there (*checked*). zsh gets it through
  one line that enrolling adds to `/etc/zsh/zprofile`, `/etc/zprofile` on the RHEL
  family (*checked*); if zsh is
  installed after the machine was enrolled, run the enroll line again.
- `--link .config/wandb/key` in place of `--env` puts a link to the file in each
  reader's home at login, for tools that want a file (*checked*). Something already at
  that path is left alone and reported.
- On a machine, `bunkhouse secret list` shows you the secrets there that are for you:
  the path, whether you can read it, and the variable (*checked*).
- Logging in and copying files with `scp` and `sftp` work as before: Bunkhouse prints
  nothing into a session without a terminal (*checked*).

The tool keeps `secrets/access.yaml` in one fixed form, so that every tool and every
reviewer reads it the same way. A change to it shows in a pull request like this:

```yaml
schema: 1
secrets:
  hf-token:
    generation: 1
    machines:
      - "tag:gpu"
    reader_group: "group:ml-research"
    env_var: "HF_TOKEN"
```

Admins sign which group reads a secret. They do not sign who is in the group. Anyone
who controls that directory group, or can merge to the policy repo, can join it. So a
reader-group secret suits a credential the whole group is trusted with, and nothing
more valuable than that.

**If you are not an admin,** `bunkhouse secret add` proposes the entry and says what
comes next: "An admin signs this change. Then run bunkhouse secret set hf-token on it;
the value is kept nowhere until then." Until an admin has signed, `set` refuses with
"hf-token's entry changed and is not signed: run bunkhouse sign, or ask an admin"
(*checked*).

**Every reader who wants the value on a laptop needs a laptop key.**
`bunkhouse secret key` makes it, as a file only you can read (not a hardware key), and
proposes its public half (*checked*). After that:

| To | Run |
| :-- | :-- |
| change the value | `bunkhouse secret set NAME`, or `bunkhouse secret edit NAME` (*checked*) |
| read it | `bunkhouse secret get NAME` (*checked*) |
| see every secret, who reads it, where it goes | `bunkhouse secret list` (*checked*) |
| let another group read it, or stop one | `bunkhouse secret grant NAME group:G`, `revoke NAME group:G` (*checked*) |
| send it to more machines, or fewer | `bunkhouse secret grant NAME tag:T`, `revoke NAME tag:T` |
| give it a new value after someone left | `bunkhouse secret rotate NAME` (*checked*) |
| see what a leaver could read | `bunkhouse secret rotation-checklist USER` (*checked*) |

- `edit` opens your editor on a private copy in memory (mode 0600, in a 0700 directory
  on `tmpfs`) and removes it when you close the editor (*checked*). Your editor may
  keep swap or backup files elsewhere. On macOS there is no such directory, so `edit`
  refuses: give the new value with `set`, at its prompt or with `--from-file`.
- A secret has one reader group. Granting a second one is refused with what to do
  instead (*checked*).
- `revoke` says who loses the secret, that their sessions on its machines end when
  the machines apply the change, and to rotate it: whoever could read it may have
  kept a copy (*checked*). After `revoke group:...` the secret is root-only, so no
  laptop can read it, and a later `grant` asks for the value again (*checked*).
- Before a group's secret is delivered, a machine ends any process of someone outside
  the group that still holds the group's ID, for example one started before they left
  it (*checked*).
- Every error names the secret and the fix: a group name with a typo ("did you mean
  ml-research?"), a machine where a tag belongs ("secrets go to tags, not machines"),
  a value too big for its file, with the largest that fits, a tag no machine has yet
  (*checked*).

**Machines added and removed.** `bunkhouse machine accept` encrypts the group secrets
of the new machine's tags for it in the same change, so they arrive with no other step
(*checked*). A root-only secret is something nobody away from its machines can read:
`accept` says to run `bunkhouse secret sync NAME` once the change is merged and built,
and that has a machine that already holds it encrypt it again, over SSH as your admin
account with `sudo` (*checked*). `bunkhouse machine remove` encrypts the secrets again
without the machine, names the root-only ones to `sync` in the same way, and lists
everything the machine could read, to rotate if it is not trusted any more
(*checked*).

**What a machine refuses.** A file that is not the one signed for this secret, such
as another secret's file put under its name or a file of an earlier generation, is
not delivered, the copy the machine had is removed, and the agent's log says
`secret not delivered` with the command that puts it right (*checked*).

**For a service**, such as a database password or an API key for production, list the
systemd units that use it:

    bunkhouse secret add api-db-password --tags prod --services api.service

With no `--group` the file is readable by root alone: mode 0400 on every machine of the
tag, read by an admin account with `sudo` (*checked*). On each of those machines the
agent writes a drop-in for `api.service` that has systemd hand it a private copy as the
service starts, whether it runs as root or as its own `User=` (*checked*), or with
`DynamicUser=yes`. The service reads it with one line:

    password=$(cat "$CREDENTIALS_DIRECTORY/api-db-password")

Nothing unsigned is involved: admins signed the secret's scope and the list of units,
and only an admin account can install or change a unit.

- **A service keeps the copy it was started with** (*checked*). After a new value,
  `sudo bunkhouse status` on the machine lists the unit as stale, with the command
  that restarts it (*checked*). With `--restart auto` the agent restarts each running
  unit once for each new value, by itself (*checked*). Neither ever starts a unit that
  is not running.
- **When the machine loses the secret, or the unit leaves the list**, the agent
  removes the drop-in and restarts the unit, whatever `--restart` says, so that it
  loses its copy (*checked*). A service that cannot run without it then fails, and
  `bunkhouse status` shows that. Unenrolling a machine does the same for every unit
  (*checked*).
- **Use `DynamicUser=yes`, or a local user nobody can log in as.** With a fixed
  `User=`, every other process of that user can read the credential too (*checked*).
  So a service that holds a credential never runs as a Bunkhouse service account that
  has SSH keys.
- **A template** is listed by each instance, `worker@gpu0.service`. A bare
  `worker@.service` gets nothing, because it would reach every instance.
- **Inside a container** systemd may skip a credential with no error: it did inside an
  unprivileged LXC or Incus container (*checked*, systemd 255), and under rootless
  podman with `CAP_SYS_ADMIN` added (systemd 257). The agent's drop-in checks that the
  credential is there before the service starts, so such a start fails rather than
  runs without it. Under rootless podman a unit with `DynamicUser=yes` does not start
  at all.
- **If the unit starts before the secret has arrived**, as after a reboot, it runs
  without the credential until the agent hands it over, and is then stale.
  `Restart=on-failure` and a check of your own make it wait instead.

**A daemon that insists on its own key file**, such as the MUNGE key or a TLS private
key that must be owned by the daemon's user. Keep the secret root-only and let the
unit copy it into place as root before the daemon starts (*checked*). The `+` runs
that one line as root even though the service does not:

```ini
# /etc/systemd/system/munge.service.d/key.conf
[Service]
ExecStartPre=+/usr/bin/install -o munge -g munge -m 0400 /run/bunkhouse/secrets/munge-key /etc/munge/munge.key
```

The daemon's copy is as old as its last start, so restart it after the secret changes.

Other things worth knowing:

- A secret's value is text, in a file of at most 1 MiB. Encode binary material
  yourself, for example as base64. A key that is only random bytes, like the MUNGE
  key, can simply be generated as text. The more recipients, the less fits: a value
  that is too big is refused with the largest that fits (*checked*).
- Rotate every secret a person could read when they leave:
  `bunkhouse secret rotation-checklist USER` lists them, each with its `rotate`
  command (*checked*). Bunkhouse stops delivering a secret to them. It cannot make
  them forget it.

## Dotfiles

Bunkhouse puts three kinds of dotfiles in place, and `bunkhouse dotfiles` changes all
three from your laptop. You never need to know where they live in the policy repo.

- **The team's**, which every normal account gets: a shared `.bashrc`, say.
- **Your own**, which win over the team's on the same path. They follow you to every
  machine where you may log in (*checked*).
- **Your admin account's**, which are signed, because they run in a session that can
  become root.

Both of the first two arrive in your home when you log in (*checked*). Your personal
dotfiles repository (`repo` and `method` in `people/extras.yaml`) still works as
before: it runs once per machine, at your first login there, in the background, and
`bunkhouse dotfiles status` shows when it last ran.

**Changing them**, on your laptop:

    bunkhouse dotfiles status            # what is managed for you, and how yours differ
    bunkhouse dotfiles diff .vimrc       # the policy's version against yours
    bunkhouse dotfiles push .vimrc       # propose your .vimrc for every machine
    bunkhouse dotfiles push              # propose every managed file you changed
    bunkhouse dotfiles pull .bashrc      # take the policy's version; yours is kept
    bunkhouse dotfiles rm .vimrc         # stop managing it; your copy stays

The first time, say who you are with `--as sarah`; it is kept. `push` shows the diff,
checks the files, commits the change and proposes it for review; once it is merged and
built, the file arrives at your next login on each machine (*checked*). Machines hold
no policy credentials, so `push` and `rm` run on your laptop. To push a file you
changed on a machine, read it from there over SSH (*checked*):

    bunkhouse dotfiles push --from gpu-1 .bashrc

`bunkhouse dotfiles push --team .bashrc` changes the team's file. It says who that
reaches, "3 people (tim, sarah, priya)", and asks first (*checked*).

**Your edits are never lost without a notice.** On a machine, Bunkhouse writes a team
or own file only where it is missing, where it still holds exactly what Bunkhouse last
wrote, or where it still holds the copy `/etc/skel` put there when your home was made;
that copy is kept in `~/.local/state/bunkhouse/backup/` (*checked*). A file you changed
stays as it is when the policy's version moves on (*checked*), and your next
interactive login prints one line (*checked*):

    bunkhouse: .bashrc differs from the team's version (bunkhouse dotfiles diff .bashrc)

On that machine, `bunkhouse dotfiles status` says you changed it, `bunkhouse dotfiles
diff .bashrc` shows how, and `bunkhouse dotfiles pull .bashrc` takes the policy's
version and says where yours is kept (*checked*). A file that leaves the policy is
removed only if you never changed it. A symbolic link or a directory where a managed
file goes is left alone and reported.

**Your admin account's dotfiles**, from your laptop:

    bunkhouse dotfiles push --admin .bashrc

An admin sees the content diff and signs in the same step (*checked*). Anyone else's
change is proposed, and the command says which admin runs `bunkhouse sign` on it.

- The files go into the admin account's home only when the bundle carries every one of
  them with the signed content. A bundle that lacks one writes none of them and the
  machine says why, in the account's login notices and in `bunkhouse dotfiles status`;
  a bundle whose content does not match its signed hash is refused whole (*checked*).
- A file is written again only when its signed entry changes. If you edited it as
  `tim-admin`, your copy is kept first, readable by root alone, and
  `bunkhouse dotfiles status` as `tim-admin` says where (*checked*):
  `/var/lib/bunkhouse/admin-dotfiles-replaced/tim-admin/<serial>/.bashrc`.
  `sudo bunkhouse status --host` lists each kept copy until root removes it.
- Keep them short and put nothing private in them: they reach every protected machine
  where you are an admin.

**What push refuses**, each with the reason and the fix: `.ssh/authorized_keys`,
because an account only ever uses the keys in the policy (*checked*); a file over
64 KiB, with its size and the limit (*checked*); a symbolic link or a directory, which
Bunkhouse does not carry.

**When a machine becomes admin-only**, every normal account's sessions there end, its
secret links are removed, and the rest of its home stays (*checked*).

## Deploying a service

Start from the limit. On a protected machine, nothing that logs in from outside can
become root: a normal account has no sudo, and an admin-only machine has no normal
account at all. So a CI system cannot push a release to production over SSH and
restart the service. That is intended. A stolen CI credential cannot log in to
production.

### The machine pulls

*Checked.* CI's only power is to publish a signed release. A timer on the machine
fetches the newest one, checks the signature against a key that an admin installed,
and switches to it. The signature is OpenSSH's own (`ssh-keygen -Y`), so nothing extra
is installed on either side.

In CI, with `N` a build number that only goes up:

    tar -czf api-$N.tar.gz -C build .
    printf 'version=%s\nfile=api-%s.tar.gz\nsha256=%s\n' "$N" "$N" \
      "$(sha256sum api-$N.tar.gz | cut -d' ' -f1)" > release.txt
    ssh-keygen -Y sign -f release_key -n api-release release.txt
    # upload api-$N.tar.gz, release.txt and release.txt.sig

On the machine, an admin installs the public half of the release key, the updater and
three units:

    # /etc/api/allowed_signers
    release namespaces="api-release" ssh-ed25519 AAAA...

```bash
#!/bin/bash
# /usr/local/sbin/api-update
# Pull the newest signed release, check it, switch to it. Runs as root from a timer.
set -euo pipefail
url=https://releases.example.internal/api
signers=/etc/api/allowed_signers
root=/opt/api
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

curl -fsS -o "$work/release.txt" "$url/release.txt"
curl -fsS -o "$work/release.txt.sig" "$url/release.txt.sig"
ssh-keygen -Y verify -f "$signers" -I release -n api-release \
  -s "$work/release.txt.sig" < "$work/release.txt" >/dev/null

version=$(sed -n 's/^version=\([0-9]\{1,9\}\)$/\1/p' "$work/release.txt")
file=$(sed -n 's/^file=\(api-[0-9]\{1,9\}\.tar\.gz\)$/\1/p' "$work/release.txt")
sha=$(sed -n 's/^sha256=\([0-9a-f]\{64\}\)$/\1/p' "$work/release.txt")
[ -n "$version" ] && [ -n "$file" ] && [ -n "$sha" ]

current=$(cat "$root/version" 2>/dev/null || echo 0)
[ "$version" -gt "$current" ] || exit 0      # nothing new, and never go back

curl -fsS -o "$work/$file" "$url/$file"
echo "$sha  $work/$file" | sha256sum -c --quiet
install -d "$root/releases/$version"
tar -xzf "$work/$file" -C "$root/releases/$version" --no-same-owner
chmod 755 "$root/releases/$version"   # the archive's top directory may be private
ln -sfn "releases/$version" "$root/current.new"
mv -T "$root/current.new" "$root/current"
echo "$version" > "$root/version"
systemctl restart api.service
```

```ini
# /etc/systemd/system/api-update.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/api-update

# /etc/systemd/system/api-update.timer
[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target

# /etc/systemd/system/api.service
[Service]
DynamicUser=yes
ExecStart=/opt/api/current/run
Restart=on-failure
```

- **What it refuses:** an archive changed after signing, a manifest changed after
  signing, and a manifest signed with another key. An older release that someone puts
  back is ignored. So the place the releases are stored does not have to be trusted.
- **What the release key is worth.** Whoever holds it decides what code runs on those
  machines, and the updater unpacks it as root. Treat it as a production credential:
  keep it in the CI system's secret store and let only the release job on the main
  branch use it.
- **Add the service's credentials** to `api.service` with `LoadCredential=`, as under
  [Secrets](#secrets). If the release store needs a token, make that a root-only
  secret too; the updater runs as root and can read it.
- **The first install, and later changes to the units,** are an admin's work, under
  their admin account. A configuration tool that works over SSH with sudo can run as
  that account: [Ansible](#ansible) says how.

### CI pushes, on delegated machines only

For staging and internal tools, a push is simpler. Create a service account, give the
CI system its private key, and list the account under `login` and `sudo` on a
delegated tag:

    bunkhouse service-account add deploy "Deploy from CI" --key ci-deploy.pub
    bunkhouse tag set staging --add-login user:deploy --add-sudo user:deploy

CI and the policy repo are then root on those machines, which is what delegated
means. Do not do this on a machine that holds a secret you care about.

## Ansible

**Use Ansible for your machines, Bunkhouse for your people.** A team that already
configures its machines with Ansible keeps doing so. It stops writing playbooks for
users, keys, sudo rules and dotfiles, and Bunkhouse stops at the account: it never
installs a package or edits a configuration file.

| Ansible | Bunkhouse |
| :-- | :-- |
| packages, configuration files, services, mounts, firewall rules | people and service accounts: names, UIDs, keys, groups |
| the local users that packages and your own daemons run as | who may log in where, and sudo |
| what is on the machine | admin accounts, tickets, secrets and dotfiles |

### How Ansible logs in

Ansible logs in over SSH like anyone else, so it gets an identity from the policy repo,
and removing that identity is one commit.

**On delegated machines,** a service account with its own key, listed under `login`
and `sudo` on the tag:

    ssh-keygen -t ed25519 -N '' -C ansible -f ansible
    bunkhouse service-account add ansible "Ansible" --key ansible.pub
    bunkhouse tag set dev --add-login user:ansible --add-sudo user:ansible

The first command takes the next UID from the sequence people take from, and records
it in `retired-ids` for good; the second changes the tag's lists in place. The files
then hold:

```yaml
# people/service-accounts.yaml
schema: 1
service_accounts:
  ansible:
    uid: 10050
    name: "Ansible"
    status: active

# people/keys/ansible.pub
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... ansible

# machines/dev.yaml
schema: 1
kind: delegated
login: [group:engineering, user:ansible]
sudo: [group:engineering, user:ansible]
```

Give Ansible the private half, `ansible`, and set `ansible_user: ansible`. The sudo
rule the machine writes is `ansible ALL=(ALL:ALL) NOTAFTER=... NOPASSWD: ALL`, so
`become: true` works with no password. None of this is signed: whoever can merge to
the policy repo can give Ansible root on delegated machines, which is what delegated
means. `bunkhouse service-account remove ansible` takes it away in one commit, and
every machine locks the account; `bunkhouse service-account keys ansible --key
new.pub` replaces its key.

**On protected machines,** a service account never gets sudo: only admin accounts do,
and their keys and sudo are signed. So Ansible runs as the admin account of the
person running the playbook, from their own computer:

```yaml
# people/admin-keys/tim.pub (signed)
sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAA... tim-admin

# machines/prod.yaml (kind and standing_admins are signed)
schema: 1
kind: protected
admin_only: true
standing_admins: [user:tim]
```

    ansible-playbook -i bunkhouse-inventory -l bunkhouse_protected -u tim-admin --become site.yml

Someone who is not a standing admin asks for a ticket (`bunkhouse approve`), and the
playbook works for as long as the ticket runs. With a security key, each SSH
connection asks for a touch. Ansible keeps a connection open for 60 seconds by
default; for a long run, raise it in `ansible.cfg`:

```ini
[ssh_connection]
ssh_args = -C -o ControlMaster=auto -o ControlPersist=30m
```

Nothing unattended becomes root on a protected machine over SSH, Ansible included.
For scheduled runs there, let the machine pull, as under
[The machine pulls](#the-machine-pulls): `ansible-pull` from a root timer, with
`--verify-commit` against a key an admin installed. This has not been checked.

### What playbooks must leave alone

- **Never manage a Bunkhouse account or group with `ansible.builtin.user`,
  `ansible.builtin.group` or `ansible.posix.authorized_key`.** A local user or group
  with the name or ID of one the machine serves is a clash (C3, "A local account that
  collides"): the agent stops serving that account on the machine, withdraws its keys,
  sudo and groups, and reports a fault until an operator clears it. The person is
  locked out of that machine. Keys in `~/.ssh/authorized_keys` are never accepted.
- **Put people in local groups with the policy**, under `local_groups` on the tag, not
  with `user: groups=... append=true`. On a protected tag the group must be on the
  signed `allowed_local_groups`.
- **Local users for daemons are fine**, made with `system: true` below UID 10000, with
  a name that is not a person's or a service account's.

### What playbooks can rely on

- **Names and IDs.** A username and its UID, and a group from `groups.yaml` or the
  directory and its GID, are the same on every machine and are never reused. A
  playbook can write `owner: sarah` or `group: ml-research`, and a shared mount can
  carry the IDs. Count on a name only on machines where the account may log in.
- **Whether an account is here.** The agent writes `/run/bunkhouse/accounts/<name>.json`
  for each normal account that may log in on the machine and each active admin
  account. A play that hands a directory to `sarah` can wait for that file first. It
  reports what the agent did; writing to it changes nothing.

### The inventory

`bunkhouse ansible inventory` prints the machines of the accepted policy as an Ansible
inventory script does. Ansible runs an inventory script with `--list` alone, so wrap
the command in two lines:

```sh
#!/bin/sh
exec bunkhouse ansible inventory --dir ~/policy --domain example-tailnet.ts.net "$@"
```

Make it executable and use it as an inventory: `ansible -i bunkhouse-inventory gpu -m
ping`.

- A group per tag, named as the tag without `tag:`, with the variable
  `bunkhouse_kind`: `protected` or `delegated`.
- The groups `bunkhouse_protected` and `bunkhouse_delegated`, whose children are the
  tags of that kind. Put `ansible_user: ansible` in `group_vars/bunkhouse_delegated.yml`.
- For each machine, `bunkhouse_tags`, and with `--domain`, `ansible_host` as the name
  in that domain, such as a tailnet's MagicDNS name.

A machine is listed once an admin has accepted it: machines and kinds come from the
signed snapshot, checked as `bunkhouse build` checks it. In Git, the accepted policy is
the branch `origin/HEAD` names, so fetch first, or give `--rev`. A tag whose name has a
`-` makes Ansible warn that the group name is not a valid variable name; the group
still works in host patterns.

### The role

`packaging/ansible/roles/bunkhouse_agent` installs the agent and enrolls the machine,
for machines that Ansible sets up before Bunkhouse knows them. It checks the release's
`SHA256SUMS` against the release key and the package against it, as
`install-machine.sh` does, runs `bunkhoused enroll` with the anchor, bundle, tags and
kind, and prints the entry for `bunkhouse machine accept`. Run again with the same
values, it changes nothing; with another kind or other tags it refuses and says why.
`bunkhouse_state: absent` removes the package, which unenrolls the machine and leaves
homes in place. Its [README](../../packaging/ansible/roles/bunkhouse_agent/README.md)
lists the variables.

## Databases

### PostgreSQL

*Checked with PostgreSQL 16.*

- **The server** runs as the package's `postgres` user on a protected `db` tag.
- **People log in with peer authentication.** Over the local socket, Postgres asks the
  kernel which Linux user is connecting and accepts the role of the same name. No
  database password exists for any person.
- **Narrow the packaged rule first.** Debian and Ubuntu ship `local all all peer`,
  which lets any Linux account in as the database role of the same name. Someone who
  can merge to the policy repo can create an account with any free name, for example
  the name of your application's role, and log in as that role with no password
  (*checked*). In `pg_hba.conf`, replace that line so that peer login works only for
  roles the mirror script made:

      local   all   +bunkhouse   peer

  Leave the `postgres` line as it is. Narrow or remove the `local replication all
  peer` line in the same way. Applications keep their own lines, with a password.
- **Groups become roles.** Keep one role without login for each Bunkhouse group and
  give it the grants. Each person is a login role that is a member of the group roles.

      CREATE DATABASE atlas;
      REVOKE ALL ON DATABASE atlas FROM PUBLIC;
      GRANT CONNECT, CREATE ON DATABASE atlas TO atlas;

- **Bunkhouse does not create database roles.** The script below mirrors Linux groups
  into Postgres. Run it as `postgres` from a timer.

```bash
#!/bin/bash
# sync-pg-roles: mirror Linux groups into Postgres roles. Run as the postgres user.
# Usage: sync-pg-roles GROUP...
# It touches only roles it made itself, which it marks as members of "bunkhouse".
set -euo pipefail
for group in "$@"; do
  members=$(getent group "$group" | cut -d: -f4 | tr ',' ' ')
  psql -v ON_ERROR_STOP=1 -qAt -d postgres <<SQL
DO \$\$
DECLARE
  want text[] := coalesce(string_to_array(nullif('$members', ''), ' '), '{}');
  mine text[];
  m text;
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bunkhouse') THEN
    CREATE ROLE bunkhouse NOLOGIN;
  END IF;
  SELECT coalesce(array_agg(u.rolname::text), '{}') INTO mine
    FROM pg_auth_members am
    JOIN pg_roles g ON g.oid = am.roleid
    JOIN pg_roles u ON u.oid = am.member
    WHERE g.rolname = 'bunkhouse';
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$group') THEN
    EXECUTE format('CREATE ROLE %I NOLOGIN IN ROLE bunkhouse', '$group');
  ELSIF '$group' <> ALL (mine) THEN
    RAISE WARNING 'role "%" was not made by this script: left alone', '$group';
    RETURN;
  END IF;
  FOREACH m IN ARRAY want LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = m) THEN
      EXECUTE format('CREATE ROLE %I LOGIN IN ROLE bunkhouse', m);
    ELSIF m <> ALL (mine) THEN
      RAISE WARNING 'role "%" was not made by this script: left alone', m;
      CONTINUE;
    END IF;
    IF NOT pg_has_role(m, '$group', 'MEMBER') THEN
      EXECUTE format('GRANT %I TO %I', '$group', m);
    END IF;
  END LOOP;
  FOR m IN SELECT u.rolname FROM pg_auth_members am
           JOIN pg_roles g ON g.oid = am.roleid
           JOIN pg_roles u ON u.oid = am.member
           WHERE g.rolname = '$group' AND u.rolname <> ALL (want) LOOP
    EXECUTE format('REVOKE %I FROM %I', '$group', m);
  END LOOP;
END \$\$;
SQL
done
```

  The script never adopts a role that was in the database before it. It marks the
  roles it creates as members of `bunkhouse`, warns about any other role with a
  wanted name, and leaves that role alone. It also puts names straight into SQL,
  which is safe only because Bunkhouse names are lowercase letters, digits, `_` and
  `-`. Do not point it at other groups.

- **From a laptop**, forward the socket over SSH. Postgres sees the Linux account that
  SSH logged in as, so peer authentication still applies and no port is opened:

      mkdir -p /tmp/pg
      ssh -N -L /tmp/pg/.s.PGSQL.5432:/var/run/postgresql/.s.PGSQL.5432 db-1 &
      psql -h /tmp/pg -U sarah atlas

- **The superuser is root.** `sudo -u postgres psql` needs sudo, so on a protected
  machine the database administrators are the people with an admin account on the
  `db` tag: standing for whoever runs the database, a ticket for a one-off migration.
- **An application on another machine** cannot use the socket. Give it a password in a
  root-only secret, handed over with `LoadCredential=` as above, and limit its line in
  `pg_hba.conf` to its address and to `scram-sha-256` over TLS.
- **When a person leaves**, their Linux account is locked, so they can no longer reach
  the socket, and the next run of the script takes them out of the group roles. Their
  login role and the objects it owns stay. Have people create shared tables as the
  group role (`SET ROLE atlas`) so that nothing important is owned by one person.

### MySQL and MariaDB

*Checked with MariaDB 10.11 and MySQL 8.0.* Both have the same idea under different
names: a user who is accepted because the Linux account of the same name connected
over the local socket.

    -- MariaDB
    CREATE USER sarah@localhost IDENTIFIED VIA unix_socket;
    CREATE ROLE atlas_rw;
    GRANT ALL ON atlas.* TO atlas_rw;
    GRANT atlas_rw TO sarah@localhost;
    SET DEFAULT ROLE atlas_rw FOR sarah@localhost;

    -- MySQL
    CREATE USER 'sarah'@'localhost' IDENTIFIED WITH auth_socket;
    CREATE ROLE atlas_rw;
    GRANT ALL ON atlas.* TO atlas_rw;
    GRANT atlas_rw TO 'sarah'@'localhost';
    SET DEFAULT ROLE atlas_rw TO 'sarah'@'localhost';

- `root@localhost` already works this way in the Debian and Ubuntu packages, so the
  database superuser is again whoever can be root on the machine.
- Mirror groups into roles with a script of the same shape as the Postgres one.
- Debian ships MariaDB only. Ubuntu ships both.
- Forwarding the socket over SSH should work as it does for Postgres. It has not been
  checked.

### Stores with no idea of users

Redis and similar servers cannot tell one Linux user from another. Let a Unix socket's
group be the gate. Have the server listen on a socket owned by a local group, and map a
Bunkhouse group onto that local group:

```sh
bunkhouse tag add cache --protected --login group:ml-platform \
    --allow-local-group redis --local-group redis=group:ml-platform
```

or by hand:

```yaml
# machines/cache.yaml
schema: 1
kind: protected
login: [group:ml-platform]
allowed_local_groups: [redis]
local_groups:
  redis: [group:ml-platform]
```

On a protected tag, admins sign `allowed_local_groups`. What they are signing is that
membership of that local group is not a way to root on those machines. Bunkhouse
refuses the well-known dangerous ones outright: `root`, `sudo`, `admin`, `wheel`,
`disk`, `kmem`, `shadow`, `staff`, `docker`, `lxd`, `incus-admin` and `libvirt`.

## Job schedulers

### Slurm

Slurm runs each job as the Linux user who submitted it, and it needs that user to have
the same UID and groups on the controller, the login nodes and every compute node.
Keeping that true is most of the work of running a small cluster, and it is exactly
what Bunkhouse provides.

- **Daemon users stay local.** Use the `slurm` and `munge` users from the distribution
  packages. Slurm wants `slurm` to have the same UID on every node, and the Ubuntu
  package gives it a fixed one (64030, *checked*). The `munge` user gets whatever
  system UID is free, which is fine: it only owns files on its own machine.
- **The MUNGE key** is one shared secret for the whole cluster. Make it a root-only
  secret on the cluster's tag and copy it into place with the drop-in shown under
  [Secrets](#secrets).
- **Logins.** List the same groups in `login` on the login nodes and the compute
  nodes. A job cannot start on a node where its user does not exist. The controller
  also looks up each user and their groups, so it needs the same groups listed (see
  [Open points](#open-points)).
- **Keeping people off compute nodes.** Slurm's `pam_slurm_adopt` allows SSH to a
  compute node only for a user with a job running there, and puts the session inside
  the job's limits. Bunkhouse adds a PAM session hook of its own. The two together
  have not been tested.
- **Slurm's own accounts and limits** live in its accounting database and are managed
  with `sacctmgr`. Bunkhouse does not touch them. Mirror groups into Slurm accounts
  with a script, as with database roles.
- **The accounting database password** in `slurmdbd.conf` is a root-only secret.
- **Storage.** A job needs the same paths on the login node and the compute node, so
  the cluster needs shared project and scratch directories. See
  [Shared storage across machines](#shared-storage-across-machines), including the
  warning about `/home`.
- **Root on the cluster** is an admin account, as anywhere else. Slurm's operator and
  administrator levels are separate from Linux root and are handed out inside Slurm.

### Other schedulers

- **HTCondor, Grid Engine, PBS and LSF** follow the Slurm model: jobs run as the
  submitting Linux user, and the same advice applies.
- **Ray, Dask, Spark standalone, Airflow, Prefect and similar** run every task as the
  one user that started the workers. They have no per-person identity. Choose one of
  two shapes:
  - Each person starts their own cluster under their own account, on a shared box or
    inside a Slurm job. Every task then has that person's access and nothing else.
  - It runs as a shared service under a local system user. Then everything the service
    can read is readable by everyone who can submit work to it, whatever its own login
    page says. Give it only credentials that all of its users may have.

### Scheduled jobs

A person's own `crontab` and user timers run as that person and are removed with their
account. That is right for personal jobs and wrong for the team's nightly job. Put a
team job in a system timer that an admin installs and that runs as a local system
user, or submit it through the scheduler from a service account.

## Containers and GPUs

- **The `docker` group is root.** Anyone in it can start a container that mounts the
  machine's disk. Bunkhouse refuses it on protected machines, along with `lxd`,
  `incus-admin` and `libvirt`.
- **Use rootless Podman on protected machines.** Every person has a block of 65,536
  subordinate IDs, written to `/etc/subuid` and `/etc/subgid` on each machine they
  can log in to, which is what rootless containers need. The machine's own lines in
  those files are left as they are. Keep each person's container storage on a local
  disk: rootless storage on NFS does not work well.
- **On a delegated machine** you may map a group onto `docker`. People there have sudo
  already, so it gives away nothing new.
- **GPUs.** NVIDIA device files are normally open to every user, so no group is
  needed. For devices that are gated by `render` or `video`, sign that group into
  `allowed_local_groups`. NVIDIA's container toolkit supports rootless Podman through
  CDI; this has not been checked here.
- **Sharing GPUs between people** is scheduling, which Bunkhouse does not do. Use
  Slurm, or agree among yourselves.

## Kubernetes

Kubernetes has its own identities. People reach the API with certificates or single
sign-on, permissions are RBAC, and pods run as numeric UIDs that have nothing to do
with accounts on the nodes. Bunkhouse does not reach inside a cluster. Its job is the
machines underneath.

- **Nodes are protected and admin-only.** Root on a worker node can read the secrets
  of every pod scheduled there. Root on a control-plane node is cluster admin. Nobody
  needs a normal login on a node.
- **Break-glass cluster admin through a ticket.** With kubeadm, the cluster admin
  credentials sit on each control-plane node in `/etc/kubernetes/admin.conf`, readable
  by root. An admin approves a ticket for you on the control-plane tag, you log in as
  `<you>-admin`, and you run:

      sudo kubectl --kubeconfig /etc/kubernetes/admin.conf get nodes

  That is a signed, logged path to cluster admin that expires by itself, with no
  long-lived admin credential on anyone's laptop.
- **Day-to-day `kubectl` access** should come from the same directory as everything
  else: single sign-on for the API server, and RBAC bindings to the same groups.
  Bunkhouse does not set this up.
- **Pods that share storage with people.** If pods write to a file system that people
  also use from login boxes, run the pods with Bunkhouse's numbers so that ownership
  lines up:

  ```yaml
  securityContext:
    runAsUser: 10043              # UID of the service account atlas-train
    runAsGroup: 10043
    supplementalGroups: [40102]   # GID of the group atlas
  ```

  The numbers come from the policy repo and are never reused, so it is safe to write
  them into manifests. This is the one good use of a Bunkhouse service account with
  Kubernetes: it reserves a UID that nothing else will ever get. It needs no SSH key.
- **Nodes that come and go.** Each machine is enrolled once, and admins sign its entry
  in the host list. That suits machines that have names. For autoscaled nodes, build
  an image with no SSH access at all and do not enroll them. The same goes for managed
  clusters where you never log in to a node.

## Other shared services

- **Notebooks.** The simple shape is the best one: each person runs Jupyter under
  their own account, bound to localhost, and reaches it with `ssh -L`. For JupyterHub,
  have it start each person's server as their real Linux user, and sign people in
  through your directory. Bunkhouse accounts have no passwords, so the hub's default
  password login cannot work. Not checked here.
- **Dashboards and internal web apps** such as MLflow, Grafana or TensorBoard are
  services: a local system user, a root-only secret if they need one, and their own
  sign-in in front.
- **Bastion.** A protected machine where everyone may log in and nothing else lives.
  Use `ProxyJump` and not agent forwarding. Because each person's keys are the same on
  every machine, nothing more is needed.
- **CI runners.** A runner executes code from pull requests, so treat its machine as
  untrusted. Give it a machine and a tag of its own, send it no secret you care about,
  and never place it on a machine where people work.
- **Deploys from CI** are under [Deploying a service](#deploying-a-service).

## Tailscale

Tailscale gets you to the box. Bunkhouse gives you a real account on it. The two fit
together, and nothing about Bunkhouse needs Tailscale: plain OpenSSH works over a
tailnet like over any other network.

**Join machines as tagged devices.** Bring each machine up with an auth key and its
Bunkhouse tag, under the same name: `tailscale up --advertise-tags=tag:dev`. A tagged
device is owned by the tag, not by the person who added it, so it stays when they
leave and no person's own rules reach it. Every tag a machine carries must be listed
under `tagOwners` in the tailnet policy file.

**Tailscale SSH only on delegated machines.** On those, `tailscale set --ssh` lets
people in with their Tailscale login and no SSH key. Tailscale SSH never creates an
account: it looks the name up with `getent`, which finds the accounts Bunkhouse
serves.

**Protected machines keep OpenSSH,** with the policy keys, the security key and the
tickets. Tailscale itself runs there as anywhere; only its SSH server stays off:

- Once on, it takes port 22 on the machine's tailnet address and never hands a
  connection to OpenSSH, so the admin accounts' signed keys are never asked for.
- It skips sshd and every `authorized_keys` lookup. Who may log in as which account
  is then whatever the tailnet policy file says, and whoever edits that file decides
  who is root, outside every signature.

**Bunkhouse holds protected machines to it.** Enrolling a protected machine with
Tailscale SSH on is refused, with the command that turns it off:
`tailscale set --ssh=false`. After enrollment the agent asks `tailscaled` at every run
(`tailscale debug prefs`, which reads the setting without changing anything). If
Tailscale SSH is on, or the agent cannot tell, no admin account is active on that
machine: each is locked, its keys and sudo rule go, and its sessions are ended. The
agent reports it in `bunkhouse status` and the journal, and the admin accounts come
back at the next run after it is turned off. People's own accounts are untouched.
A machine without Tailscale, or with `tailscaled` stopped, has nothing to check, and
delegated machines are not checked.

**Remove the two defaults.** A new tailnet's policy file has an SSH rule that lets
every member log in as `root`, and as any account that is not root
(`autogroup:nonroot`), on devices they own. Take both out of that rule, or delete the
rule if nobody uses Tailscale SSH on their own computers. Never write either one in a
rule that reaches a Bunkhouse tag.

**Let Bunkhouse keep the rules in step.** Tailscale SSH needs a rule in the tailnet
policy file for each person and machine tag. `bunkhouse tailscale sync` writes them
through Tailscale's API, and the build job runs it after every publish, so a person
who joins or moves gets their rule with the next bundle and nobody pastes anything.
It makes one rule for each person and delegated tag where they may log in, from their
directory email to their own account, and keeps them in a block of its own at the end
of the `ssh` section:

```
"ssh": [
	// Your own rules, for your laptops, stay as they are.
	{"action": "check", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]},
	// bunkhouse: begin, generated, do not edit
	// Made by bunkhouse tailscale sync from the accepted policy: one rule for
	// each person and delegated tag where they may log in. Change the policy,
	// not these lines; the next sync writes them again.
	// Left out: tim: no email in people/people.yaml
	{"action": "accept", "src": ["priya@example.com"], "dst": ["tag:dev"], "users": ["priya"]},
	{"action": "accept", "src": ["sarah@example.com"], "dst": ["tag:dev"], "users": ["sarah"]},
	// bunkhouse: end
],
```

- It changes only the lines between `// bunkhouse: begin` and `// bunkhouse: end`.
  Every other byte of the file stays as it was, comments and formatting included.
- It never writes a rule for a protected tag, an admin account, `root`,
  `autogroup:nonroot` or `localpart:`, and lists anyone left out, such as a person
  with no email.
- It has Tailscale validate the new file first and writes nothing if Tailscale finds
  an error. It writes only over the version it read: if someone saved the file in
  between, it reads it again, up to three times, and never overwrites their edit.
- It refuses to touch a file with two blocks, a marker anywhere but on its own line in
  the `ssh` list, or anything else it cannot change safely, and says what to fix.
- It warns, and the build job is marked failed, about rules outside the block that
  reach a protected tag, grant `root`, `autogroup:nonroot` or `localpart:` on a
  Bunkhouse tag, or let someone log in as another account, and about machines whose
  tags are missing from `tagOwners`. The bundle stays published either way.

**Set it up once.**

1. In Tailscale's admin console, go to **Settings**, **Trust credentials**, select
   **Credential**, then **OAuth**. Under **Policy File**, choose **Write**. Tailscale
   requires `devices:core:read` and `devices:posture_attributes` with it; take no
   other scope. Select **Generate credential** and copy the client ID and the secret:
   the secret is shown only once.
   An Owner, Admin, Network admin or IT admin of the tailnet can do this.
2. On your laptop, put both in the environment, the secret without echo, and store
   them as the build job's secrets:

   ```sh
   export BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_ID=k123CNTRL
   read -rs BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET && export BUNKHOUSE_TAILSCALE_OAUTH_CLIENT_SECRET
   bunkhouse init --tailscale
   ```

   It checks the client by reading the policy file, says what holding it allows, and
   asks before it stores it. If it says the build workflow is out of date, run
   `bunkhouse init --repair`. Set `BUNKHOUSE_TAILSCALE_TAILNET` to the tailnet ID too
   if the client belongs to another tailnet than the one to write.
3. Once, by hand, in the policy's working copy: `git fetch`, then
   `bunkhouse tailscale sync`. It shows the block it adds and asks; `--dry-run` shows
   it without asking. The build job never adds a block to a file that has none, it
   only keeps one in step.
4. If you pasted rules for Bunkhouse tags before, delete them: the block holds them
   now, and a pasted rule goes stale when someone moves.

Without the client, the build job's `tailscale` job prints one line and stops. A
plain API access token in `BUNKHOUSE_TAILSCALE_API_TOKEN` also works for
`bunkhouse tailscale sync` run by hand; it acts as the person who made it, and expires
within 90 days.

**What the credential can do.** The OAuth client can rewrite the whole tailnet
policy file, not only the `ssh` section: every network rule, group, tag owner and
setting in it. Bunkhouse writes only its block, but anyone who can read the build
job's secrets, or change the workflow that reads them, holds that power too. Guard it
as you guard the bundle key. If your team will not hand a policy-file credential to a
build job, paste the rules instead.

**Or paste the rules by hand.** `bunkhouse tailscale ssh-rules` prints the same rules
as the `ssh` section of a policy file, with a header that lists the tags and anyone
left out. Paste it over the `ssh` section, keeping your own rules for your computers
off Bunkhouse tags. Before you save, run
`bunkhouse tailscale ssh-rules --check policy.hujson` on the edited file: it gives
the warnings above, and that rules are missing or stale against the policy, and exits
non-zero on a warning. Run both again after people join or move. A new person has no
rule until you do, and can still use OpenSSH with their key.

**Removal does not wait for the rules.** A removed person's account is locked on every
machine: it has a `nologin` shell and no keys. A person who lost their login on a
machine's tags has no entry in that machine's account table at all, so `getent` finds
nobody to log in as. The rules follow anyway, so that the policy file says what is
true: with the next bundle when the build job syncs them, or when you paste again.

**Emergency root is the console.** No rule gives anyone root over Tailscale SSH. If a
delegated machine's accounts or sudo are broken, use the machine's own console or the
cloud provider's; on a protected machine, the admin account over OpenSSH, and the
console after that.

**Not checked against a real tailnet.** The commands are tested against policy files
and against a stand-in for Tailscale's API that follows its documentation; neither
`bunkhouse tailscale sync` nor `init --tailscale` has run against Tailscale itself,
so run `bunkhouse tailscale sync --dry-run` first. Not checked: Tailscale SSH logging
in to a Bunkhouse account; whether Tailscale matches the email in
`people/people.yaml` (written in lower case) with the person's Tailscale login, which
with Microsoft Entra may be the user principal name and not the mail address; whether
the session hook runs under Tailscale SSH, so that secret variables and links appear;
and what a locked account with a `nologin` shell can still do through Tailscale SSH
without a shell, such as port forwarding or SFTP. Until that last one is checked, a
person's rules must go when they do: the build job's sync takes them out with the
next bundle; with pasted rules, paste again.

## People joining, moving and leaving

- **Joining.** Add the person to the directory and to their groups. The sync job
  writes the change into the policy repo, and their account appears on every machine
  their groups may log in to. They add their SSH public key with a pull request.
- **Moving teams.** Change their groups in the directory. Logins, shared directories,
  secrets and, through the mirror scripts, database roles all follow. A team with no
  directory runs `bunkhouse group set ml-research --add-member user:jlee` and
  `--remove-member` instead.
- **Needing root once.** One pull request adds their admin key, an admin signs it, and
  an admin approves a ticket for a tag and a number of hours. When the ticket ends,
  the admin account stops working and its sessions are closed.
- **Leaving.** Remove them from the directory. With the next bundle their account is
  locked on every machine, their sessions end, and their admin account stops working
  with no signature from anyone. One signed pull request then removes their admin key,
  standing entries and tickets for good.

Bunkhouse does not clean up outside Linux. When a person leaves, also:

- rotate every secret they could read;
- replace the key of any service account whose private key they could reach;
- remove them from Kubernetes, cloud consoles and anything else with its own users.
  Those should follow the directory too.

## Syncing from Google or Microsoft

> **Not yet tested against the real services.** The sync job, both backends and
> their credential flows are tested only against fakes that follow Google's and
> Microsoft's documentation. Every console step below is from that documentation and
> has not been walked through. Run `bunkhouse sync --dry-run` before the first real
> run.

`bunkhouse init` asks where your people come from: nowhere (you add them by hand),
Google Workspace, or Microsoft Entra ID. With a directory it writes:

- `sync.yaml`, which names the provider and your Google domain or Entra tenant. It
  mirrors only groups whose names start with `bh-`. Widen `groups.include` in
  a pull request when you want more.
- `usernames.go`, the rule that turns a new person into a username.
- `.github/workflows/bunkhouse-sync.yml`, the job that runs it, every hour and by
  hand.

It also adds you as nobody: the job's first run adds you, as it adds everyone else.
After that run, add your login key as `people/keys/USERNAME.pub` in a pull request.

### What the job does

Each run reads every user and every matching group with its direct members. If any
page fails, the run changes nothing.

1. **Removals first.** People who are suspended or deleted at the directory, groups
   that are gone, and members who left are committed as one change. If more people
   would be removed or taken out of a group than `max_removals_per_run` (5 to start
   with), the run stops and names them. Check them. Then run the job by hand with `confirm_removals` set to
   exactly those usernames, or raise the cap in a pull request.
2. **Then additions and changes, once the removals are live.** The job waits for the
   build job to publish a bundle that contains the removals. It polls GitHub's list of
   build runs every 20 seconds for up to 30 minutes, until a successful run on the
   main branch is at that commit or after it. Only then does it add new people, new
   groups, new members and changed names. This order means a person moved from one
   group to another never holds both at once.

One bad entry, such as a display name with a `:` or a group name that is already
taken, is skipped and reported, and the rest still goes in. The run then fails, so
the job's red mark tells you to look.

Both phases are commits by `bunkhouse sync`. They may change only
`people/people.yaml`, `people/idp-groups.yaml` and appended lines of `retired-ids`
(check 13). The job checks that before it pushes. The build job checks it again
before it signs anything: every commit the sync job made, and every commit its
GitHub App pushed, is compared with its parent across the whole repository, and one
that touches anything else stops the build. The job never sees the bundle key. It
runs in its own environment, `bunkhouse-sync`, which holds only the directory
credentials and, if there is one, the app's key.

### How the job pushes

`bunkhouse init` looks at the main branch's rules and picks one of two ways.
`bunkhouse init --check` says which is set up.

**No pull-request rule** (for example a private repo on GitHub Free, where GitHub
refuses rulesets). The job pushes with its own `GITHUB_TOKEN`, which can write
contents and start workflows and nothing more. Nothing is stored. GitHub starts no
workflow for a push made with that token, so after each push the job starts the
build workflow itself and names the commit it followed.

What this protects on GitHub Free: the job holds no credential that outlives the
run, and its token cannot change workflow files. What it does not protect: anyone
with write access can push anything to main, as they could before. The build checks
only commits made as the sync job. That keeps the sync job from being more than the
sync job. It is not review.

**A ruleset that requires pull requests.** Only actors on the ruleset's bypass list
can push to main, so `bunkhouse init` makes a GitHub App for the job. It takes two
clicks in the browser: one to create the app from the settings init fills in, and one
to install it. When you install it, choose **Only select repositories** and pick the
policy repo alone. init refuses an app that can reach more.

- The app has **Contents: read and write** and **Metadata: read**, and nothing else.
  It has no Workflows permission and no Administration permission.
- The app is the only entry on the ruleset's bypass list.
- A second ruleset, `bunkhouse: keep main`, has no bypass at all. It forbids force
  pushes to main and deleting it, for the app too.
- The app's private key is the secret `BUNKHOUSE_SYNC_APP_KEY` of the
  `bunkhouse-sync` environment. Its ID is the variable `BUNKHOUSE_SYNC_APP_ID`.
- Each run mints a token for the policy repo alone that lasts an hour.

Anyone who steals the app's key can push changes to the people files without review.
The build will refuse to publish a push that touches anything else. Rotate the key
under the app's settings if you think it leaked, then run `bunkhouse init --repair`.

If you add or remove the pull-request rule later, the job's next push is refused. The
job then says to run `bunkhouse init --repair`, which switches it to the other way.

> **Not yet tested against real GitHub:** the app's bypass of the ruleset for a
> direct push, and GitHub refusing a workflow change pushed by either credential.
> GitHub's documentation implies both and states neither.

### Usernames

The starter `usernames.go` takes the first letter of the given name and the whole
family name, lowercased: Ana Okafor becomes `aokafor`. Only the letters a to z are
kept, after common accents are folded (Zoë Ünal becomes `zunal`). If the name is
taken, or retired, it takes more letters of the given name (`anokafor`,
`anaokafor`), then adds numbers (`aokafor2`, `aokafor3`). A person with only one
name gets that name. If the names give no letters at all, as with names written only
in Chinese characters, it uses the email's local part with everything but a to z and
0 to 9 removed. It never uses the local part as it is.

Change the rule in a pull request. It is ordinary Go in a small subset that
`bunkhouse check` explains when you step outside it. A username, once given, never
changes: the rule decides only for people who are new.

### Google Workspace

You need a super admin for the Admin console and a Google Cloud project.

1. In the Cloud console, choose or create a project and enable the **Admin SDK API**.
2. Under **IAM & Admin > Service accounts**, create a service account, for example
   `bunkhouse-sync`. Give it no roles. Note its email and, under **Advanced settings**,
   its **Client ID**, a long number.
3. In the Admin console, open **Security > Access and data control > API controls >
   Manage Domain Wide Delegation**, choose **Add new**, enter that Client ID, and
   these three scopes, comma-separated. They are read-only:

   ```text
   https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/admin.directory.group.readonly,https://www.googleapis.com/auth/admin.directory.group.member.readonly
   ```

4. Choose the admin the job acts as. Google lets a delegated service account only do
   what an admin user may do. A dedicated user with an admin role that can only read
   users and groups is better than your own account. In the policy repo, under
   **Settings > Secrets and variables > Actions > Variables**, set
   `BUNKHOUSE_GOOGLE_SUBJECT` to that user's email.
5. Give the job a credential, in one of two ways.

   **Workload identity federation (no key to leak).**
   - In the Cloud console, enable the **IAM Service Account Credentials API** and the
     **Security Token Service API**.
   - Under **IAM & Admin > Workload Identity Federation**, create a pool, for example
     `github`, with an OIDC provider, for example `github`, whose issuer is
     `https://token.actions.githubusercontent.com`. Keep the default audience.
   - Map `google.subject` to `assertion.sub` and `attribute.repository` to
     `assertion.repository`. Set the condition to
     `assertion.repository == "OWNER/REPO"` with your policy repo.
   - On the service account, under **Permissions**, grant **Service Account Token
     Creator** to the principal
     `principalSet://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/github/attribute.repository/OWNER/REPO`.
   - Set the variables `BUNKHOUSE_GOOGLE_WORKLOAD_PROVIDER` to
     `projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/github/providers/github`
     and `BUNKHOUSE_GOOGLE_SERVICE_ACCOUNT` to the service account's email.

   **A key file.** Under the service account's **Keys**, add a JSON key. Put the whole
   file into the secret `BUNKHOUSE_GOOGLE_KEY` of the `bunkhouse-sync` environment, then
   delete your copy. An organisation policy may forbid keys. If it does, use
   federation.

6. Run the workflow **Bunkhouse sync** by hand from the Actions tab and read its log.

A group's name in the policy is the local part of its email address, lowercased:
`ML-Research@example.com` becomes `ml-research`. A suspended or archived user is
removed, and comes back with the same username if they are restored.

### Microsoft Entra ID

You need an admin who can grant tenant-wide consent, such as a Privileged Role
Administrator.

1. In the Entra admin center, under **Identity > Applications > App registrations**,
   choose **New registration**. Name it, for example `bunkhouse-sync`. Choose
   **Accounts in this organizational directory only** and no redirect URI. Note the
   **Application (client) ID** and the **Directory (tenant) ID**. `bunkhouse init
   --directory microsoft --tenant TENANT_ID` puts the tenant in `sync.yaml`.
2. Under **API permissions**, choose **Add a permission > Microsoft Graph >
   Application permissions**. Add `User.Read.All` and `GroupMember.Read.All`, then
   **Grant admin consent**. Both only read.
3. In the policy repo, set the variable `BUNKHOUSE_MICROSOFT_CLIENT_ID` to the
   client ID.
4. Give the job a credential, in one of two ways.

   **A federated credential (no secret to leak).** Under **Certificates & secrets >
   Federated credentials**, choose **Add credential > GitHub Actions deploying Azure
   resources**. Enter the organisation and the policy repo, entity type
   **Environment** and the name `bunkhouse-sync`. That makes the subject
   `repo:OWNER/REPO:environment:bunkhouse-sync`, with the issuer
   `https://token.actions.githubusercontent.com` and the audience
   `api://AzureADTokenExchange`. If GitHub refused the environment, so that the job
   runs without one, use entity type **Branch** and `main` instead.

   **A client secret.** Under **Certificates & secrets > Client secrets**, add one.
   Put its value into the secret `BUNKHOUSE_MICROSOFT_CLIENT_SECRET` of the
   `bunkhouse-sync` environment. It expires: put the date in a calendar.

5. Run the workflow **Bunkhouse sync** by hand and read its log.

Entra guests, whose `userType` is `Guest`, are left out. A person's email is their
`mail`, or their user principal name when they have none. A mail-enabled group's name
is its `mailNickname`, and a security group's name (with no email address) is its
`displayName`, both lowercased. Only direct members count: a group inside a group adds
nobody. A disabled account is removed, and a deleted one too.

### When things change at the directory

- **Someone is suspended and comes back.** They are removed, then restored under the
  same username and UID. If they had an admin key, their admin account stays held
  until an admin signs again. The job says so.
- **A group is renamed.** It keeps its first name in the policy, because machines and
  files use it. The job notes the new address.
- **A group's address moves to a new group.** The old group is removed. The new one
  is skipped while its name is taken, and the job says so. Give it a free address.
- **A group stops matching `include`.** That counts as gone. If it matches again
  later, it comes back under its first name.

## Who has access to what

`bunkhouse access` reads the accepted policy and says, for each tag, who can log in,
who has root and how, who gets each local group and who reads each secret. It applies
the rules the machines apply: removed people count for nothing, sudo, local groups and
secrets reach only people who may log in there, an admin account works only while its
owner is active, and a ticket shows only while machines would honour it. A machine
with several tags is shown again with what they give it together.

```
$ bunkhouse access
Organisation  org-7f3k2m9xq4
Accepted      origin/main
Tickets       as of 2026-12-17T10:00:00Z

tag:gpu, protected
  Machines      gpu-1, gpu-2, gpu-3
  Log in        priya, sarah
  Admins        ben-admin, standing, locked: ben is not active
                sarah-admin, ticket until 2026-12-17T14:00:00Z
                  apr-01jf3k9t7q2m8x4v6b0n5c1d2a: "debug OOM"
                tim-admin, standing
  Local groups  render: priya, sarah
  Secrets       deploy-key, root only
                hf-token, group ml-readers: priya, sarah
...
```

`bunkhouse access --person sarah` shows the same for one person. After someone
leaves, it lists what is still signed for them, such as `ben-admin` above. `--json`
gives the same report to scripts.

## What needs an admin's key

Most changes need no signature. An admin touches a security key only for the changes
that a merge alone must not be able to make.

| Change | Who | Touch a key? |
| :-- | :-- | :-- |
| Add or remove a person, or change their groups | the directory, through the sync job; or one command | no |
| A person's SSH keys | the person, with a pull request; or `bunkhouse person keys`, which brings the keys that came from their GitHub account up to date | no |
| Who may log in where; sudo on a delegated machine; a group's members | anyone who can merge, with `bunkhouse tag set` or `bunkhouse group set` | no |
| A new tag, its standing admins and allowed local groups | an admin, with `bunkhouse tag add` or `tag set` | yes, in the same command |
| A secret's new value; dotfiles | anyone who can merge | no |
| Add or remove a machine, or change its tags | an admin | yes, once for the change, however many machines |
| Root on a protected machine | an admin | yes: once for a standing admin, or for each ticket (at most 7 days) |
| A new admin account, or a change to its keys | an admin | yes |
| A new secret, or a change to who reads it | an admin | yes |
| Revoke a ticket | an admin | yes |
| Change the admins, or replace the bundle key (at least every 90 days) | two admins, or one in a team of one | yes |

**Adding a machine**, start to finish. On a laptop, an admin runs the command that
adds a machine with its tags. It prints one line. That line is run on the new machine,
or put in its start-up script: it installs the agent, makes the machine's own keys
and prints a short entry. The admin pastes the entry back, sees in plain words what
is about to be signed, and touches the key. Accepting the entry also lets the
machine's own read-only key fetch the bundle; with GitHub, the machine waits for that
and then sets itself up. Any admin can accept, from any clone of the policy repo, with
their own GitHub login (*checked*). After the merge the machine is live within minutes.

While the Bunkhouse repository is private, the machine cannot download Bunkhouse, so
the admin does it all from the laptop instead:

```sh
bunkhouse machine add --tags dev --ssh root@dev-2
```

It copies the package for the machine over SSH, checked against the release key,
installs it, enrolls the machine, shows the entry, and asks for the one touch to sign
it. `--deb FILE`, or `--rpm FILE` for the RHEL family, takes a package downloaded
before, with the release's `SHA256SUMS` and `SHA256SUMS.sig` beside it.

**Removing a machine** is one command too. It takes the machine's entry out, signed
like any change to the list of machines, and takes away the machine's key at once, so
it gets no further bundle.

**Removing never needs a key.** Taking a person out of the directory locks their
account everywhere with no signature. A signature is needed only to tidy up what was
signed for them.

## A worked example

A ten-person machine learning team with two dev boxes, four GPU boxes, a database
server and two inference machines. Its tags, as commands:

```sh
bunkhouse tag add dev --delegated --login group:engineering --sudo group:engineering \
    --local-group docker=group:engineering
bunkhouse tag add gpu --protected --login group:ml-research --login group:ml-platform \
    --standing-admin user:tim --allow-local-group render --local-group render=group:ml-research
bunkhouse tag add db --protected --login group:ml-research --login group:ml-platform \
    --standing-admin user:priya
bunkhouse tag add prod --protected --admin-only --standing-admin user:priya --standing-admin user:tim
```

and the files they write:

```yaml
# machines/dev.yaml: sandboxes, the team has root
schema: 1
kind: delegated
login: [group:engineering]
sudo: [group:engineering]
local_groups:
  docker: [group:engineering]
```

```yaml
# machines/gpu.yaml: shared research boxes, no sudo
schema: 1
kind: protected
login: [group:ml-platform, group:ml-research]
standing_admins: [user:tim]
allowed_local_groups: [render]
local_groups:
  render: [group:ml-research]
```

```yaml
# machines/db.yaml: Postgres, people query through the socket
schema: 1
kind: protected
login: [group:ml-platform, group:ml-research]
standing_admins: [user:priya]
```

```yaml
# machines/prod.yaml: inference, nobody but admin accounts
schema: 1
kind: protected
admin_only: true
standing_admins: [user:priya, user:tim]
```

```yaml
# secrets/access.yaml, as bunkhouse secret add writes it
schema: 1
secrets:
  hf-token:
    generation: 1
    machines:
      - "tag:gpu"
    reader_group: "group:ml-research"
    env_var: "HF_TOKEN"
  models-deploy-key:
    generation: 1
    machines:
      - "tag:prod"
```

`hf-token` is the research credential, for people; `models-deploy-key` is the
production credential, for the service, root only.

What this gives:

- Everyone in engineering has root on the dev boxes and can use Docker there.
- Researchers work on the GPU boxes under their own accounts, with rootless Podman and
  a shared `/srv/atlas`. Tim can be root there as `tim-admin`. Anyone else needs a
  ticket.
- Researchers query Postgres as themselves, with no passwords. Priya is the database
  administrator because she is the standing admin on `db`.
- Nobody has an account on the inference machines except `priya-admin` and
  `tim-admin`. The model server runs under a user its unit creates and gets
  `models-deploy-key` from systemd.

**A team of one** uses the same layout. You are the only admin and every quorum is 1.
Make your own dev box delegated and everything that holds customer data protected, so
that a stolen laptop key alone is not root on it.

## What to avoid

- A login that several people share, such as `ubuntu` or `deploy` used by hand.
- The team's nightly job in one person's `crontab`.
- The `docker` group on a machine where not everyone should be root.
- Credentials copied into home directories or dotfiles.
- A service account as the reader of a production secret.
- Database passwords for people, where socket authentication is available.
- One `/home` shared between dev boxes and protected machines.
- A delegated tag on anything that holds a secret you would mind losing.
- A service that holds a credential running as an account people can log in to.
- `ansible.builtin.user` or `group` for a name or ID that Bunkhouse manages.

## Open points

Things this guide could not settle, because the contracts do not settle them yet:

- **Machines that must know accounts without admitting them.** An NFS server that
  looks groups up for itself, and a Slurm controller, need to resolve every user and
  group but do not need anyone to log in. Today the only way to make a machine know a
  group's members is to list the group in `login`, which also lets those people in by
  SSH, without sudo.
- **A shared `/home` of your own.** Bunkhouse creates `/home/<username>` on each
  machine. How that works when `/home` is a network mount you run is not specified;
  use a homes export of `bunkhouse nfs` instead (below).
- **Starting a service after its secret has arrived**, and restarting it when the
  secret changes. The guide uses `Restart=on-failure` and a restart by hand. The
  agent's own unit names, ordering and any change hook are for contract C3.
- **Bunkhouse machines that are themselves containers.** systemd credentials did not
  work inside an unprivileged container, so the service pattern above needs another
  hand-off there.
- **`pam_slurm_adopt` beside Bunkhouse's PAM hook** is untested.
- **Switching to a service account on a protected machine** is deliberately not
  offered. If non-admins turn out to need it often, it is the first thing to add.
- **A hook after each change.** Database roles follow a timer, and a service is
  restarted by hand after its secret changes. A command that the agent runs after it
  has applied a change would replace both. It is not in v1.0.
- **Many machines at once.** Every new machine is added to the signed host list, so
  enrolling takes an admin's signature. One signature can cover a batch, but nothing
  enrolls machines without a person.

## What was checked

On 2026-12-17, on Ubuntu 24.04 (systemd 255), with local users and groups given
Bunkhouse-shaped IDs: UID 10001 with a private group of the same number, and a group
with GID 40102. None of it involved Bunkhouse itself. These ran in containers:

| Check | Result |
| :-- | :-- |
| Postgres 16 peer login as the matching role; another user asking for that role | accepted; refused |
| The packaged `local all all peer` with a Linux account named like an application's role | logged in as that role, with its privileges and no password |
| The same after the rule is narrowed to `+bunkhouse` | refused; people the script made still get in; the application still gets in with its password |
| The role sync script: add, run twice, swap members | roles and memberships follow the Linux group; a person who left the group loses its grants |
| The script meets a role or a group role that was there before | it warns and leaves it alone, and grants nothing through it |
| Postgres peer login through an SSH-forwarded socket | accepted as the SSH login; asking for `postgres` refused |
| MariaDB 10.11 `unix_socket` and MySQL 8.0 `auth_socket`, with a default role | accepted; another user asking for that name refused |
| Shared directory with setgid and a default ACL | new files and directories group-owned and group-writable; a non-member is refused |
| `ExecStartPre=+install` copying a root-only file for a daemon user | the daemon reads its own copy, mode 0400 |
| The `slurm` and `munge` users from the Ubuntu packages (Slurm 23.11) | `slurm` is UID 64030; `munge` got a free system UID |

The systemd credential checks ran on an Ubuntu 24.04 virtual machine, because they
behave differently in a container:

| Check | Result |
| :-- | :-- |
| `LoadCredential=` with `DynamicUser=yes` | the service reads the credential and cannot read the source file; another user is refused |
| The same with a fixed `User=` | a second session of that user reads the credential |
| The source file changes while the service runs | the service keeps the old value until it is restarted |
| The source file is missing at start | the start fails: "Failed to set up credentials" |
| The same unit inside an unprivileged Incus container | no credential, no error, the service starts; with the `test` line the start fails |

The pull deploy ran in a container, with OpenSSH 9.6 and a local web server as the
release store:

| Check | Result |
| :-- | :-- |
| First release, then a newer one | installed and the service restarted on each, running as its dynamic user |
| Run again with nothing new | no change |
| Archive changed after signing | refused, the old release keeps running |
| Manifest signed with another key | refused |
| Manifest edited after signing | refused |
| An older signed release put back | ignored |
| A release archive built in a private directory | the service could not read it until the updater set the mode; the script now does |

Not checked: Slurm running jobs, the MUNGE key drop-in with MUNGE itself, NFS, Podman,
GPUs, Kubernetes, JupyterHub, Ansible under an admin account, and MySQL through a
forwarded socket.

Secrets and dotfiles ran on Bunkhouse itself on 2026-12-18, with its commands, in
rootless containers on Debian 13 and Ubuntu 24.04: a laptop with three people, their
keys and their copies of the policy, and four machines, `gpu-1` and `gpu-2` on the
protected tag `gpu`, `inf-1` on the admin-only tag `inference` and `dev-1` on the
delegated tag `dev` (`packaging/install/container-test-secrets.sh`). The same run
checks the secret files against the real `sops` and `age`, and service accounts.

| Check | Result |
| :-- | :-- |
| `secret add` for a group, with `--env` | one step for an admin; `root:<group>` 0440 on the tag's machines only; members read it and have the variable in bash and zsh login shells, not in `ssh host command`; others refused |
| `secret add` with no group | `root:root` 0400; the admin account reads it with `sudo` |
| `--link` | a link in each reader's home at login |
| A process of a non-member holding the group's ID | ended before the secret is delivered |
| `secret edit` | the private copy was 0600 in a 0700 directory on `tmpfs`, and is gone afterwards |
| `secret revoke group:...`, then `grant` | root-only at once, the members' sessions ended; `grant` asks for the value and gives it back |
| Another secret's file, and an earlier generation's file, merged under a secret's name | not delivered, the machine's copy removed, reported |
| A non-admin's `secret add` | proposed; `set` refused until an admin signed, then accepted |
| `machine accept`, `machine remove` | group secrets encrypted for or without the machine in the same change; root-only ones resealed on a machine with `secret sync` |
| The team's `.bashrc`, then a new version over a person's edit | arrived at login; the edit kept, a one-line notice, `status`, `diff`, `pull` with a backup |
| A person's own `.vimrc` | proposed from the laptop, arrived on another machine |
| Admin dotfiles: a bundle without a file's content, one with wrong content, then a new signed version | nothing written and the reason shown; refused whole; written, the account's edit kept root-only |
| `dotfiles push` of `.ssh/authorized_keys`, of a 65 KiB file, `--from gpu-1` | refused, refused, read over SSH |
| A tag becomes admin-only | normal accounts' sessions ended and their secret links removed |
| `service-account add ansible`, then `tag set dev --add-login user:ansible --add-sudo user:ansible`, as under [Ansible](#ansible) | the next UID after the people's, no sub-ID block; on `dev-1` it logged in with its key and was root with `sudo -n`, under the sudo rule the guide gives; it did not log in on `gpu-1` |
| `service-account add batch-runner --subids`, given login on the protected tag `gpu` | the same UID on `gpu-1` and `gpu-2`, its block in `/etc/subuid`, `sudo` refused; a file it wrote on `gpu-1`, copied to `gpu-2` by number, was its own there |
| `bunkhouse access`; `service-account remove ansible` | marked "(service account)"; no longer logs in, its entry locked with the same UID |
| `bunkhoused unenroll` | `/etc/zsh/zprofile` as it was before enrolling |

The release ran on 2026-12-18 in rootless containers on Debian 13 and Ubuntu 24.04,
built as the release workflow builds it and signed with throwaway keys, served from a
local directory (`packaging/install/container-test-release.sh`).

| Check | Result |
| :-- | :-- |
| `install.sh` as a person, from an address and through GitHub's API | `bunkhouse` in `~/.local/bin`, with the line that puts it on the PATH |
| A tarball, a `SHA256SUMS` or a package changed by one byte | refused, saying which, and nothing installed |
| `install-machine.sh` | the package installed; `nsswitch.conf`, sshd's configuration for root and for a managed name, the sudo, PAM and profile files, `zprofile`, `passwd` and `group` byte for byte as before; the service neither enabled nor running |
| The apt repository, with the key the package installs | accepted by apt; with `InRelease` changed, refused |
| `install-machine.sh` with the enroll options | installs and enrolls in one line; once listed, a managed account logs in |
| The package installed again on an enrolled machine | the agent restarted, logins go on |
| `apt-get remove bunkhouse` | unenrolled: every file above as before installing, the service and the programs gone, homes left |
| `dpkg --purge bunkhouse` | `/var/lib/bunkhouse` gone, homes left |

The Ansible role ran on 2026-12-18 with ansible-core 2.19 from Debian 13, in a rootless
container, against the container itself (`packaging/install/container-test-ansible.sh`).
It installed the package that `packaging/release/release.sh` builds, with
`SHA256SUMS` signed by a throwaway release key.

| Check | Result |
| :-- | :-- |
| A package changed after signing; `SHA256SUMS` signed by another key; no kind given | refused with the reason, nothing installed |
| The first run | installed, enrolled, the entry printed and recorded; once the entry was in a bundle, `sarah` logged in |
| The same run again | nothing changed |
| Other tags; another kind | refused with the reason, nothing changed |
| New tags with `bunkhouse_retag` | recorded; the next run changed nothing |
| `bunkhouse_state: absent`, twice | the package removed and the machine unenrolled, the host's logins as before, homes left; then nothing changed |
| The inventory's expected output, through an inventory script | `ansible-inventory` and host patterns read the tag and kind groups and `bunkhouse_kind` |

Not checked: Ansible itself over SSH, as a service account or an admin account, and
`ansible-pull`. An SSH login and `sudo -n` as a service account on a delegated machine
are checked, with secrets and dotfiles above.

The Windows command ran on 2026-12-18 on GitHub's `windows-latest` runner (Windows
Server 2025), with Git for Windows 2.56 and Windows' own OpenSSH 9.5, which the
tests found first on PATH:

| Check | Result |
| :-- | :-- |
| The tests of every package the command links | passed, except those for a Linux host or a shell script, which run on Linux |
| `init --host git`, `person add`, `sign`, `machine accept`, `secret key`, `add` and `get`, `build` to a directory, then `check` after Git checked the files out again with `core.autocrlf` on | each succeeded; the files kept their line endings |
| `secret edit` with a PowerShell script as the editor | the script edited the value in its file; the new value was kept and the file's directory removed |
| A key file that Everyone can read | refused, with an `icacls` command; after running it, accepted |
| `install.ps1` through `irm \| iex`, in PowerShell 7 and Windows PowerShell 5.1, from a release served locally | installed, on the user's PATH, and again over itself; a changed zip and an unsigned `SHA256SUMS` refused with the reason |

Not checked on Windows: a security key through Windows Hello, Windows 10 and its
older OpenSSH, arm64, Notepad as the editor, a domain account's roaming profile,
and Git Bash's window.

The RHEL family ran on 2026-12-18 in rootless containers on Rocky Linux 9.9 and 10.3,
AlmaLinux 9.9 and Amazon Linux 2023, with the same scripts as above.

| Check | Result |
| :-- | :-- |
| Enrolling with authselect as the image has it, with no profile, and with `sssd with-mkhomedir` | `custom/bunkhouse` selected with the old profile's features; unenroll selects the old one again, or restores the backup; `/etc` outside `/etc/authselect` byte for byte as before |
| authselect files changed by hand | enrolling refuses and says what to run |
| A delegated machine: SSH, `sudo` through `wheel`, a shared folder, unenroll | all four images |
| OpenSSH 8.7 (Rocky 9.5) and 9.9 | the drop-in is read before the distribution's own files, `sshd -T` shows it |
| The policy module, built with `selinux-policy-devel` | loads on all four; sshd reads the keys, the account lookup reads the table, nothing writes them |
| The `.rpm` from the release: `dnf` repository, a changed `repomd.xml`, reinstall, `dnf remove` | as for the `.deb` on Rocky 9 |
| The Ansible role on Rocky 9 (ansible-core 2.14) | as on Debian |

Not checked: SELinux enforcing, because a container cannot load a policy module; that
needs a real Rocky 9 machine. Two checks fail in these containers and wait for the
same machine. On systemd 252 (RHEL 9, AlmaLinux 9, Amazon Linux 2023), a root process
started with `sudo` survives the end of an admin's ticket, because logind there makes
no session for the login. On RHEL 9's systemd 252, a service with a fixed `User=`
cannot read its secret, because the credential directory loses its ACL when the
drop-in's `test` line runs; Amazon Linux 2023's systemd 252 reads it. Rocky 10
(systemd 257) passes both.
