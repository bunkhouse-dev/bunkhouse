# C1: the policy directory

**Status:** draft, not frozen.

This document fixes the files in the policy directory, names and IDs, what
`bunkhouse check` enforces, and the size limits. The signed objects
(`admins.chain.json`, `privileged.sig.json`, approval tickets) and the steps by which a
tool or a host accepts them are defined in [C2](C2-signed-envelopes.md). What a host
does after it has accepted a bundle is in [C3](C3-host-behaviour.md). What Bunkhouse
protects against, with every stated limit, is in [security-model.md](security-model.md).

## Conventions

The contracts use these terms.

- **The policy directory** is the tree of files that this document describes. A
  **state** of the policy directory is all of its files as they are at one moment.
- **The accepted policy** is the state of the policy directory that is in force.
- **A proposed change** is a state of the policy directory that someone wants to
  become the accepted policy.
- To **accept** a proposed change is to make it the accepted policy. Every state that
  has been the accepted policy is an **accepted state**, and the accepted states have
  an order.
- **The base** is the accepted policy that a change is compared with. Which state
  that is in each case is under "What `bunkhouse check` enforces".
- **The builder** is whatever runs `bunkhouse build`: it checks an accepted state,
  builds a bundle from it and publishes the bundle (C2).
- **The published state** is the accepted state the last bundle was built from.
- **Write access to the policy directory** is the ability to accept a change, and so
  to decide which state is the accepted policy.

A policy directory is often held in Git, where the accepted policy is the main branch
and a proposed change is a branch; nothing in the contracts depends on that.

The **identity provider** (IdP) is where the organisation keeps its people and
groups. The sync job mirrors it ("`sync.yaml`"). A team can work without one.

The files and their values follow these rules.

- Policy files are UTF-8 without a byte order mark, with LF line endings and a final
  newline. This is about the policy files. The files under `dotfiles/`,
  `people/dotfiles/` and `people/admin-dotfiles/` are arbitrary bytes and travel as
  they are.
- A policy directory held in Git has a `.gitattributes` at its root that holds the
  line `* -text`, so that Git converts no line ending on any system and every
  checkout holds the bytes that were signed. `bunkhouse init` writes it.
- On a system whose files have no executable bit, such as Windows, a file is
  executable in the policy directory when what holds the directory records it so
  (for Git, its index). A file with no such record has no known mode.
- Timestamps are RFC 3339 in UTC with a `Z`, to the second: `2026-12-17T09:30:00Z`.
- Durations match `^[1-9][0-9]{0,5}[mhd]$`: a whole number and one unit, `m` for
  minutes, `h` for hours or `d` for days. Examples: `30m`, `24h`, `7d`.
- Except for display names (`name`), every value is printable ASCII.

### The tree

- **Required files.** `admins.yaml`, `admins.chain.json` and `privileged.sig.json`
  must exist. Every other file and directory is optional, and a missing one means
  empty: no people, no groups, no hosts, no secrets, no tickets. `usernames.go` is
  needed only when `sync.yaml` exists.
- **Regular files only.** Tools read the files this document names, under the policy
  root, and nothing else. Each must be a regular file. A symlink is an error wherever
  it sits in the named files or under `people/`, `machines/`, `secrets/`, `approvals/`,
  `requests/` and `dotfiles/`. So is a path that resolves outside the policy root.
- In those six directories a file that this document does not name is an error.
  Example: `machines/notes.txt`. Other files at the root, such as a README or the
  builder's configuration, are ignored.
- **Paths that Windows can hold.** No segment of a path the tools read is a name that
  Windows keeps for a device (`con`, `prn`, `aux`, `nul`, `com0` to `com9`, `lpt0` to
  `lpt9`, in any case, with or without an extension), and none ends in a dot or a
  space. No two of those paths differ only in case. So a policy directory made on
  Linux checks out on Windows as it is. Example: `people/keys/con.pub` is an error.

### Names

| Kind of name | Rule |
| :-- | :-- |
| Username (person or service account) | `^[a-z][a-z0-9_-]{0,25}$`, does not end in `-admin`, and its derived name is free (below) |
| Admin account name | a person's username followed by `-admin` |
| Group name (a managed group) | `^[a-z][a-z0-9_-]{0,31}$`, and does not end in `-admin` |
| Tag, host and secret name | `^[a-z][a-z0-9-]{0,62}$` |
| Add-on name | `^[a-z][a-z0-9-]{0,62}$` |
| NFS export name | `^[a-z][a-z0-9-]{0,62}$`, unique in the whole policy directory |
| Local group name (in `local_groups` and `allowed_local_groups`) | `^[a-z_][a-z0-9_-]{0,31}$` |
| Admin name (a key under `admins` in `admins.yaml`) | follows the username pattern; it is a label |
| Bundle key name | `^[a-z][a-z0-9-]{0,31}$` |

**The derived name must be free.** A username is refused, at allocation and by
`bunkhouse check`, if `<username>-admin` is a reserved name, is a refused local group,
or starts with a reserved prefix. So `bunkhouse` and `systemd` are not usable
usernames, because `bunkhouse-admin` and `systemd-admin` start with reserved prefixes,
and neither is `incus`, because `incus-admin` is a refused local group. The rule covers
service accounts too, although they never get an admin account: one rule for every
username.

**No device names.** A new username, at allocation and in `bunkhouse person add`, is
not a name Windows keeps for a device (`con`, `prn`, `aux`, `nul`, `com0` to `com9`,
`lpt0` to `lpt9`), because its key file could not be checked out there ("Paths that
Windows can hold").

**The `-admin` ending** is kept for admin accounts. It is refused in usernames and in
the names of managed groups, and nowhere else. A local group named in `local_groups`
may end in `-admin`, since the name points at a group that already exists on the
machine, for example `incus-admin` on a delegated tag. Tag, host and secret names may
end in `-admin` too.

**Refused local groups.** These local groups give root, or close to it, on a default
install: `root`, `sudo`, `admin`, `wheel`, `disk`, `kmem`, `shadow`, `staff`, `docker`,
`lxd`, `incus-admin` and `libvirt`. None may appear in a protected tag's
`allowed_local_groups`. The list is a floor that catches the well-known cases. It is
not a judgment that every other group is harmless.

**What signing an allowed group means.** Putting a group on a tag's
`allowed_local_groups` accepts everything that group can do on every machine with that
tag, now and later. Bunkhouse cannot judge that, and the unsigned layer then decides
who is in the group. Examples of what a harmless-looking name can carry: `dialout` may
reach another machine's serial console, `input` can read the keyboard of the console,
and a group that can write a file a root service reads is root. `bunkhouse sign` shows
every allowed group before it asks for a touch. Each host also runs its own checks
before it adds anyone ([C3](C3-host-behaviour.md#host-safety-conditions)).

### References

A reference is a prefix and a name: `user:sarah` (a person or service account),
`group:ml-research` (a group from `groups.yaml` or `people/idp-groups.yaml`),
`tag:gpu`. Every field that names one of these uses the prefix.

### YAML profile

One profile for every YAML policy file, so that two loaders cannot read the same file
in two ways. Secret files are the exception: they follow
[the SOPS profile](#the-sops-profile).

- Allowed: block mappings, block sequences, flow sequences of scalars (`[a, b]`), the
  empty sequence `[]`, the empty mapping `{}`, comments. Not allowed: anchors, aliases,
  tags, merge keys, any other flow mapping, block scalars (`|`, `>`), multi-document
  files, nulls, floats.
- An empty collection is written `[]` or `{}`. A key with nothing after it is a null,
  and an error. Example: an organisation with no hosts yet writes `hosts: {}`.
- The loader does not let the YAML library decide types. It reads each scalar as its
  source text plus whether it was quoted, then converts by the type of the field:

| Field type | Accepted |
| :-- | :-- |
| Integer | unquoted, `^(0\|[1-9][0-9]*)$`, at most 2^53 - 1 |
| Boolean | unquoted `true` or `false` |
| Timestamp, duration | quoted or unquoted, in the forms above |
| Size | quoted or unquoted, `^[1-9][0-9]{0,5}[KMGT]$`: a whole number and one unit, where K, M, G and T are 1024, 1024^2, 1024^3 and 1024^4 bytes |
| Decimal | unquoted in the Integer form, at most 999999; or quoted, `^(0\|[1-9][0-9]{0,5})(\.[0-9]{1,2})?$`. A fraction is always quoted, since a policy file holds no floats |
| String, reference | double-quoted or single-quoted; or unquoted if it matches `^[A-Za-z/_][A-Za-z0-9_./:@-]*$` and is not `null`, `true`, `false`, `yes`, `no`, `on`, `off`, `y` or `n` in any letter case |

- Mapping keys are unquoted. A key that is a name follows the name rule of what it
  names: a username under `people`, a group name under `groups`, a secret name under
  `secrets`, a bundle key name under `bundle_keys`, and so on. The loader reads a key
  as text, never as a number or a boolean: under `people`, the key `no:` is the
  username `no`.
- In a file that people own, `schema: 1` is the first key. Comments and blank lines
  may come before it.
- Example: `shell: /usr/bin/zsh` is fine.
  `home_link: .aws/credentials` is an error because it starts with a dot; write
  `home_link: ".aws/credentials"`.
  `idp_id: 118234567890123456789` is an error because the field is a string; write it
  quoted.

## Who writes each file

Every file is of exactly one kind.

- **Tools own it.** A tool writes the whole file in one fixed form. People do not edit
  it by hand, except `secrets/access.yaml`, which a person may edit by hand as long as
  it stays in that form. `bunkhouse check` re-renders the file and fails if the bytes
  differ.
- **People own it.** Tools never rewrite it. Where a tool adds to it, the tool appends
  text at the end and changes nothing else. Seven exceptions: in `machines/enrolled.yaml`
  a tool may take out one host's entry, or replace or add the `fetch_key` line of one
  host's entry, and changes no other line; in `groups.yaml` a tool may add one
  member to, or take one out of, a group whose `members` is a list on one line, or
  take out the entry of a group that nothing refers to, the last one leaving
  `groups: {}`, and changes no other byte of the file; in `machines/<tag>.yaml` a tool
  may write a new file, delete the file of a tag that no host carries and nothing
  names, add an item to or take one out of a list written on one line, add a line
  `NAME: [REF]` under `local_groups` or take out one whose list it empties, with the
  `local_groups` line when no entry is left, add an entry to a `shared_folders` list
  written in block style, take one out, with the `shared_folders` line when no entry is
  left, or replace, add or take out one entry's `group`, `needs_mount` or
  `read_only_for` line, add an entry at the end of `nfs_exports` or `nfs_mounts`
  written as a block list, an entry per item, or take one entry out, with the key's
  line when no entry is left, set or add a line under `user_limits`, take out
  `user_limits` with every line under it, and add a key that the file lacks at its
  end, and changes no other byte of the file; in `people/keys/<username>.pub` a
  tool that reads the person's keys from GitHub may take out a key line whose comment is
  `github:HANDLE` and whose key GitHub no longer lists for that handle, only after it
  has shown the change and been given a yes. It never takes out a line without that
  comment, and changes no other byte of the file; in `people/service-accounts.yaml`
  `bunkhouse service-account remove` and `restore` may change the `status` value of one
  entry, in the value's own quoting, and change no other byte of the file; and in the
  `people/keys/<username>.pub` of a service account, `bunkhouse service-account keys`
  may take out each key line whose key it was not given, and changes no other byte of
  the file; and `bunkhouse person admin-key` may write a new
  `people/admin-keys/<username>.pub` with LF line endings, whatever the endings of the
  keys it was given, and with `--remove` may delete that file and every file under
  `people/admin-dotfiles/<username>/`.

```
admins.yaml                       people; root of trust. Tools may append a bundle key
admins.chain.json                 tools (`bunkhouse sign`); signed history, see C2
privileged.sig.json               tools (`bunkhouse sign`); signed snapshot, see C2
retired-ids                       tools (allocator, `bunkhouse sign`); append-only log
usernames.go                      people; username function, run only at allocation time
sync.yaml                         people; what the sync job mirrors
groups.yaml                       people; Linux-only groups. The allocator appends new groups
people/people.yaml                tools (sync job, or by hand); people, UIDs, sub-ID blocks, status
people/idp-groups.yaml            tools (sync job); groups mirrored from the identity provider
people/extras.yaml                people; shells, personal dotfiles
people/service-accounts.yaml      people; the allocator appends new accounts. Tools may change
                                  one entry's status
people/keys/<username>.pub        people; SSH keys of a normal account. Tools may append a line,
                                  take out a github: line GitHub no longer lists, and take out
                                  a service account's key line that it was not given
people/keys/<username>.age        people; laptop age recipients. Tools may append a line
people/dotfiles/<username>/       people; a normal account's own dotfiles
people/admin-keys/<username>.pub  people; SSH keys of an admin account. Signed.
                                  `bunkhouse person admin-key` writes, appends to and
                                  deletes it
people/admin-dotfiles/<username>/ people; files for an admin account's home. Signed.
                                  `person admin-key --remove` deletes them
machines/<tag>.yaml               people; what a tag grants. `bunkhouse tag` and
                                  `bunkhouse folder` write and change it in place, line
                                  by line
machines/enrolled.yaml            people; hosts, keys, tags. `bunkhouse enroll` output is appended;
                                  tools may take out an entry or replace its `fetch_key`
secrets/access.yaml               tools (`bunkhouse secret`); where each secret goes and
                                  who reads it. Signed. Hand edits keep the fixed form
secrets/<name>.sops.yaml          tools (`bunkhouse secret`); one encrypted secret per file
approvals/<approval_id>.json      tools (`bunkhouse approve`); signed tickets, see C2
approvals/revoked                 tools (`bunkhouse approve --revoke`); revoked ticket IDs
requests/<request_id>.yaml        tools (`bunkhouse request admin`); a request for an
                                  approval ticket. Grants nothing. `bunkhouse approve`
                                  deletes it
dotfiles/                         people; team baseline for normal accounts
shares.yaml                       reserved for a later version; must be absent in v1.0
```

**Fixed form for YAML that tools own** (`people/people.yaml`, `people/idp-groups.yaml`,
`secrets/access.yaml`, `requests/<request_id>.yaml`):

- `schema: 1` is the literal first line. Two-space indentation. Block style only,
  except that an empty list is written `[]` and an empty mapping `{}`.
- A list that is not empty has one item per line, written as `- ` and the value, two
  spaces deeper than its key (the `members` list under "`people/idp-groups.yaml`"
  shows it).
- Keys in the order shown in this document. An optional key that is unset is left out.
- Integers unquoted. Every other value double-quoted, escaping only `"` and `\`. That
  is enough, because a display name may not contain control characters or the Unicode
  line and paragraph separators, and every other value is printable ASCII.
- No comments, no blank lines, no trailing spaces.
- People in ascending `uid` order, groups in ascending `gid` order, secrets by name in
  byte order. `members`, `machines` and `services` sorted by byte value.

**Fixed form for JSON that tools own** (`admins.chain.json`, `privileged.sig.json`,
`approvals/<approval_id>.json`): two-space indentation, one member or element per line,
members in RFC 8785 order, strings escaped as RFC 8785 does, `[]` and `{}` for empty
values, a final newline.

**Secret files are their own kind.** `bunkhouse secret` writes each
`secrets/<name>.sops.yaml` whole. `bunkhouse check` cannot re-render one, because it
cannot decrypt it; it checks the file against the SOPS profile instead.

**Appending to YAML that people own.** Four files take appended entries: `admins.yaml`
(under `bundle_keys`), `groups.yaml` (under `groups`), `people/service-accounts.yaml`
(under `service_accounts`) and `machines/enrolled.yaml` (under `hosts`). In each, that
mapping must be the last top-level key, in block style with two-space indentation.
`bunkhouse check` fails if it is not. A tool that cannot append safely prints the lines
for a person to paste. That includes a mapping that is still written `{}`.

**Line files** (`*.pub`, `*.age`, `retired-ids`, `approvals/revoked`): one entry per
line. In the `.pub` and `.age` files, blank lines and lines starting with `#` are
ignored, and a key or recipient that appears on two lines of one file is an error.

## Names and IDs

| Range | Use |
| :-- | :-- |
| Below 10000 | OS accounts and unmanaged local users. Never allocated. |
| 10000-24999 | People and service accounts. UID, and the same number as private GID. |
| 25000-39999 | Admin accounts. Always the owner's UID plus 15000. Never allocated. |
| 40000-40099 | Built-in groups. 40000 is `bunkhouse-people`. |
| 40100-59999 | Groups |
| 60000 and up | Never a managed UID or GID |
| 1879048192-2147352575 | Sub-ID blocks of 65,536 |

Rules:

- **Allocation is monotonic.** The next UID, GID or sub-ID block is the one after the
  highest ever allocated in its range, as recorded in `retired-ids`. Gaps are never
  filled. The first UID is 10000, the first GID 40100, the first block starts at
  1879048192, and block *k* starts at 1879048192 + 65536 × *k*.
- **Bindings are permanent.** Once a name is bound to an ID, that name never maps to
  another ID and that ID never maps to another name. v1.0 has no rename.
- **Sub-ID blocks.** Every person gets one. A service account gets one only when asked
  for at allocation. A block belongs to one UID forever and is never reused. The pool
  holds 4,094 blocks, so an organisation can allocate at most 4,094 accounts with a
  block over its lifetime.
- **Reserved names.** A managed name may not equal a well-known system user or group
  (`root`, `daemon`, `adm`, `sudo`, `wheel`, `admin`, `docker`, `lxd`, `libvirt`,
  `disk`, `shadow`, `users`, `staff`, `nobody`, `nogroup` and every other user and group
  name in the base install of the five supported OS versions), or start with `systemd-`
  or `bunkhouse-`. The list is a data file with a version, published with each
  release. Changing it is a contract change. It catches clashes early and proves
  nothing about a given machine: every host checks each name and ID against the
  accounts and groups it really has, whatever the list says (C3, R9). The tag name
  `enrolled` is reserved, because `machines/enrolled.yaml` is the host list.
- **The `-admin` ending belongs to admin accounts.** No person, service account or
  managed group may have a name ending in `-admin`. Example: a group called `db-admin`
  in `groups.yaml` fails `bunkhouse check`; `db-admins` is fine.
- **One built-in group.** Every host serves a group named `bunkhouse-people`, GID 40000,
  that holds every Bunkhouse account on that host: people, service accounts, admin
  accounts and locked entries. The sshd configuration uses it to apply Bunkhouse's key
  rules to those accounts only. It is not written in the policy files and grants
  nothing.

## Accounts

Every account has exactly one source. There is no merging between the two layers.

| Kind | Created by | Travels in | Name | UID | Owner |
| :-- | :-- | :-- | :-- | :-- | :-- |
| Person | the sync job, in `people/people.yaml` | outer bundle | from `usernames.go` | 10000-24999, allocated | none |
| Service account | a person, in `people/service-accounts.yaml` | outer bundle | chosen | 10000-24999, allocated | none |
| Admin account | a person, by adding `people/admin-keys/<username>.pub` | signed snapshot | `<username>-admin` | owner's UID + 15000 | the person `<username>` |

People and service accounts are **normal accounts**. They come only from the unsigned
files: their keys, their status and their group memberships are unsigned. Two signed
things still refer to them. An admin account's name and UID are derived from its
owner's, and a secret's signed entry names its reader group with the group's GID. An
**admin account** is a second account for one person, used only to be root on protected
machines. It comes only from files that admins sign. A username or managed group name
ending in `-admin`, or an ID in 25000-39999, in the unsigned files fails
`bunkhouse check`, and a bundle that carries one is rejected by every host (C2).

| | Normal account | Admin account |
| :-- | :-- | :-- |
| Home | `/home/<username>` | `/var/lib/bunkhouse/admin-homes/<name>`, on the machine's own disk, created empty |
| Shell | `shell` from `extras.yaml` if the host lists it in `/etc/shells`, else `/bin/bash` | `/bin/bash`, fixed |
| SSH keys | `people/keys/<username>.pub` only | `people/admin-keys/<username>.pub` only |
| Dotfiles | the team baseline, its own files in `people/dotfiles/<username>/` and personal dotfiles, unsigned | only the signed files in `people/admin-dotfiles/<username>/` |
| Session hook | yes | never |
| Secret links and variables | yes | never |
| Groups | as the policy says | its private group and `bunkhouse-people` only |
| Sub-ID block | a person: always. A service account: only if one was asked for | never |
| Can log in on | hosts where one of the tags lists it in `login` | protected hosts where it is active |
| sudo | on delegated hosts only | `ALL`, while the account is active |
| Local groups | on delegated hosts, any the tag names; on protected hosts, only groups the tag's signed `allowed_local_groups` lists | never |

- **Policy keys only.** A Bunkhouse account accepts only the keys above. A key in the
  account's own `~/.ssh/authorized_keys` is never accepted.
- **No login, nothing else.** A normal account gets keys, sudo, local groups, sub-IDs,
  a home, the session hook and secret links on a host only if it is in `login` of one
  of the host's tags. Example: suppose a delegated tag's file lists `group:engineering`
  under `sudo` and only `user:sarah` under `login`. Only `sarah` gets sudo on those
  machines.
- **An admin account is an owned account.** It works only while its owner is an active
  person. The rule is under "Ownership" below.
- **Locked entries.** A removed person or service account keeps an entry on every host
  that serves normal accounts, and so does an admin account on a protected host where
  it is not active: the same name and UID, a `nologin` shell, no group beyond its
  private group and `bunkhouse-people`, and no accepted keys. File listings still show
  the account's name, and the name can never be taken by a local account.
- When an admin account is active, and how its login and sudo expire, is in C3
  ("[Active or locked](C3-host-behaviour.md#active-or-locked)",
  "[The window](C3-host-behaviour.md#the-window)").

### Ownership

An account may have an **owner**. An owner is always a person: an entry in
`people/people.yaml`, never a service account and never an account that itself has an
owner. An account that has an owner is an **owned account**.

**An owned account is disabled whenever its owner is not an active person.** Disabled
means that every host that serves the account serves it as a locked entry, whatever
else the policy says about it, and ends what it is running.

- Whether the owner is active always comes from the unsigned files, because that is
  where a person's `status` lives. This holds whichever layer the owned account itself
  comes from.
- In v1.0 the only owned accounts are admin accounts. The owner of `<username>-admin`
  is the person `<username>`. No field records it; it follows from the name.
- People and service accounts have no owner. A service account is disabled only by
  setting its own `status` to `removed`, by hand or with
  `bunkhouse service-account remove`.
- The builder always writes the owner's entry into the bundle, since entries are never
  deleted. What a host does with a bundle that lacks it, and how a host decides that
  an owner is active, is in [C2](C2-signed-envelopes.md#ownership).
- What the rule ensures, and what it does not, is in
  [security-model.md](security-model.md#suspended-held-revoked).

### Suspended and revoked

Disabling an admin account through its owner is a **suspension**. It is not the end of
that person's privileged access. What each of the words below ensures, what a host's
hold adds, and the limits are in
[security-model.md](security-model.md#suspended-held-revoked).

- **Suspended:** the unsigned files show the owner as not active. The same files can
  show the owner as active again. A host that saw the suspension records a **hold** on
  the account. A **reinstatement** is the signing, made with `bunkhouse sign`, that
  ends a hold, by raising the account's `since` in the snapshot ("Signing, co-signing
  and the release check").
- **Revoked:** admins sign a snapshot that no longer has the admin account, because
  its key file was deleted and its standing entries were removed. Separately, if the
  person was a signing admin, a signed admins record removes them from `admins.yaml`.

**What is still outstanding.** For each removed person, `bunkhouse check` reports as
one follow-up finding everything privileged that is left:

1. their admin account, that is the file `people/admin-keys/<username>.pub`;
2. each `standing_admins` entry that names them;
3. every ticket in `approvals/` that names their admin account, has not expired and is
   not revoked;
4. their entry in `admins.yaml`, if an admin there has their username as its name.

This stays a follow-up. It must never block the build that removes the person.
`bunkhouse sign` and `bunkhouse approve` show the same list before they ask for a
touch, so an admin who signs anything sees it.

## Machine tags

Every tag is one of two kinds. The kind is signed.

- **Protected** (the default). Root is reachable only through admin accounts. A normal
  account never gets sudo there, and joins a local group only if admins signed that
  group as allowed on the tag.
- **Delegated.** sudo and local groups attach to normal accounts, and who gets them
  follows the unsigned files, which for people means the identity provider. The
  organisation accepts that the bundle key and the identity provider are trusted for
  root on those machines. There are no admin accounts and no approval tickets on a
  delegated machine.

A machine's tags must all be of one kind. A host tagged `[tag:gpu, tag:dev]`, where
`gpu` is protected and `dev` is delegated, fails `bunkhouse check`.

**How a grant ends** matters when choosing a tag's kind and its allowed groups. A grant
that lapses, because no new bundle arrived, is withdrawn without ending open sessions:
on a delegated machine an open session that holds `docker` keeps root for as long as
it lives. C3 has the rule and its consequences
("[Lapse and loss](C3-host-behaviour.md#lapse-and-loss)").

**A machine keeps its kind.** A host key belongs to one kind for life.

- `bunkhouse check` compares with the base and blocks two changes: a tag whose
  `kind` changes, and a host entry that moves to tags of the other kind.
- Changing a machine's kind means removing its entry from `machines/enrolled.yaml`,
  reinstalling the machine, and enrolling it again with a new host key and a new `age`
  key.
- From delegated to protected, the reinstall is the point: people had root on the
  machine, and whatever they left would be inside the protected boundary.
- From protected to delegated, the reinstall is not enough. Rotate every secret the
  machine could decrypt as well. Its old `age` key opens every earlier version of
  those secrets in earlier states of the policy directory, and on a delegated machine
  root follows the unsigned layer.
- The host enforces the same thing. It is given its kind when it enrolls and records
  it before any snapshot names it. A snapshot that lists it under the other kind makes
  it withdraw everything and report (C3, R5). `bunkhouse machine add` prints the kind
  of the machine's tags in the line that enrolls it. It refuses tags of two kinds,
  and a tag that has no `machines/<tag>.yaml` yet.
- `bunkhouse check` sees only the base and the change in front of it. What was
  removed in an earlier change it knows from `retired-ids`: a host key or an `age`
  recipient is never listed again once its entry was removed, and a tag name never
  comes back with the other kind ("`retired-ids`").
- Making a protected tag `admin_only` is not a change of kind and needs no
  re-enrollment. On each host it ends everything the normal accounts had there before
  any admin account becomes active (C3, R6).

## Files

### `admins.yaml`

```yaml
schema: 1
org_id: org-7f3k2m9xq4        # random, fixed forever, pinned by hosts at enrollment
epoch: 1                      # raised only to recover from a poisoned serial (C2)
quorum:
  admins: 2                   # distinct admins needed to change this file
  privileged: 1               # ... to sign privileged.sig.json
  approval: 1                 # ... to sign an approval ticket
ttl:
  login: 7d                   # how long a host trusts a bundle for ordinary logins
  privileged: 24h             # ... for admin accounts and sudo
require_security_keys: true   # optional; leave out to allow any of the four key types
admins:
  tim:
    keys:
      - "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t... yubikey-1"
      - "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t... yubikey-backup"
  priya:
    keys:
      - "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTY... yubikey"
bundle_keys:
  build-2026-12:
    ed25519: "6Hk0mXxq0G2hO1dK5U2cQ1p0b3o9Jm0Zr8mY3nE2x1A="
    not_after: 2027-03-01T00:00:00Z
```

An **admin** is an entry here: a name and its signing keys. Admins sign policy. Being
an admin and having an admin account are separate things: `sarah` can have
`sarah-admin` without being listed here.

- `org_id` matches `^org-[a-z0-9]{10}$` and never changes. `epoch` starts at 1.
- **An admin's name is a label.** It follows the username pattern. By convention it is
  the person's username, and the list of what is outstanding for a removed person
  relies on that. It need not be a person in `people/people.yaml`: when an organisation
  starts, nobody is. `bunkhouse check` reports, as a follow-up, an admin name that
  matches no active person. There are 1 to 32 admins.
- **Being listed here is what gives signing authority.** A person's status in the
  identity provider does not change it
  ([security-model.md](security-model.md#suspended-held-revoked)).
- **Security keys are optional.** An admin key is of one of the four types allowed for
  login keys (`people/keys/`), 1 to 4 per admin. With `require_security_keys: true` only
  the two `sk-` types are allowed, and `bunkhouse check` refuses the file until every
  admin key is one. The setting is optional and is either `true` or left out. Only a
  security key needs a touch. A key kept in a file or in an agent signs for whatever can
  use it, so the tools recommend one that asks the admin each time it is used
  ([L13](security-model.md#limits)). A key line may end with a comment, which is for
  people and is left out of the signed record. **A key may appear only once in the
  file.** One key under two admin names fails `bunkhouse check`. Over the whole history
  of the file, a key that was listed under one name is never listed under another (C2).
- Each of the three quorums is at least 1 and at most the number of admins. Quorums
  count distinct admins, not keys. The values shown are the defaults, and
  `bunkhouse init` writes them when there are two or more admins.
- `ttl.privileged` is at least `5m` and at most `ttl.login`. `ttl.login` is at most
  `30d`. A host may shorten these locally but never lengthen them.
- There are 1 to 8 bundle keys. A key's name matches `^[a-z][a-z0-9-]{0,31}$`.
  `not_after` is required and is at most 90 days after the moment the change is signed.
  A listed key's `ed25519` and `not_after` never change; a longer life means a new key
  under a new name. A key that was removed from this file is never listed again, under
  any name (C2).
- The file has no version number. The version lives in `admins.chain.json`, and
  `bunkhouse sign` adds one record there for every change to this file.
- **Every change to this file also signs the snapshot again.** The snapshot and
  every ticket name the admins record they were signed under (C2). A change here
  therefore needs a new record and a new snapshot that names it, and tickets that
  were live must be approved again. This includes each bundle key rotation, so at
  least every 90 days.

### `retired-ids`

Plain text, one entry per line, only ever appended to:

```
uid 10042 sarah 2026-12-17
subid 1881800704 sarah 2026-12-17
gid 40107 ml-research 2026-12-17
host_key ed25519:mC5uQ0c2b2p4d1Jx... gpu-3 2026-12-16
age_recipient age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq gpu-3 2026-12-16
tag gpu protected 2026-12-16
```

Admin accounts have no lines here. Their names and UIDs follow from their owners'.

**Host keys, recipients and tags.** The file also records every `host_key` and
`age_recipient` that `machines/enrolled.yaml` ever listed, each with the host name it
was first listed for, and every tag name with its kind. `bunkhouse sign` appends the
line the first time it signs one, and nothing ever gets a second line.

- A `host_key` or an `age_recipient` belongs to the host name on its line. It is
  **retired** from the moment `machines/enrolled.yaml` stops listing it, and it is
  never listed again, under that name or any other. So a host cannot be renamed: it
  is enrolled again under the new name.
- A tag name whose file was deleted comes back only with the kind on its line.
- `bunkhouse check` blocks a change that breaks either rule (check 16), and
  `bunkhouse secret set` refuses to encrypt to a retired recipient.

### `usernames.go`

```go
package usernames

import (
	"strconv"
	"strings"
	"unicode"
)

func Username(email, givenName, familyName string, attempt int) string
```

The file is needed only when `sync.yaml` exists.

- The sync job interprets this file. It is never compiled into anything and nothing
  else runs it.
- It may import only `strings`, `unicode` and `strconv`. The identifiers it can reach
  are Go's builtins and these 15 functions: `strings.ToLower`,
  `strings.ToUpper`, `strings.TrimSpace`, `strings.Split`, `strings.Fields`,
  `strings.Map`, `strings.ReplaceAll`, `strings.HasPrefix`, `strings.HasSuffix`,
  `strings.Index`, `strings.Repeat`, `unicode.IsLetter`, `unicode.IsDigit`,
  `unicode.ToLower` and `strconv.Itoa`. Nothing else from those packages is reachable.
  Files, the network, the environment, the clock, `unsafe` and `reflect` are not
  reachable.
- **The child process.** The function runs in a child process of the sync job, one
  child per person to allocate. The child has an empty environment and no file
  descriptors beyond its three standard pipes. The source of this file and the four
  arguments reach it on standard input, and the result comes back on standard output.
  The child has 2 seconds for loading the file and all its attempts, and a limit of
  1.5 GB on the memory it allocates (its data limit). The limits protect the job from a slow or greedy
  function. They are not a security boundary.
- **The function is code in the policy directory, with the sync job's rights.** Whoever
  can accept a change to this file can do what the sync job can
  ([security-model.md](security-model.md#limits)). So the sync job holds a read-only
  credential for the identity provider and write access to the policy directory, and it
  never holds the bundle key.
- **The child never has the identity provider's credentials.** They are not in its
  environment, not in its input and not in any descriptor it holds. The order in which
  the sync job does things does not matter for this.
- **The interpreter runs a subset of Go.** Functions declared at the top level,
  constants and variables; the types `bool`, `int`, `rune`, `byte` and `string`,
  slices of them, and functions; `if`, `for` (with `range` over a string, a slice or an
  integer), `switch`, `break`, `continue`, `return`, assignments and function literals;
  the builtins `len`, `cap`, `append`, `copy`, `make` of a slice, `min`, `max` and
  `panic`; and conversions among those types. Maps, structs, arrays, pointers,
  methods, type declarations, generics, goroutines, channels, `defer`, `goto` and
  labels are outside it. So is any other integer type.
- It is called only when a person is first allocated. `attempt` starts at 0 and goes up
  by one while the result is invalid, reserved or taken, up to 99. `email`, `givenName`
  and `familyName` are the person's at the identity provider (the table under
  "`sync.yaml`"); a name the identity provider does not have is `""`.
- If it crashes, exceeds a limit, or no attempt gives a usable name, that person is not
  allocated in this run. The run still makes every other change, removals included,
  and exits non-zero.
- The result is written to `people/people.yaml` and never computed again.

### `sync.yaml`

```yaml
schema: 1
provider: google
domain: "<organisation domain>"
groups:
  include: ["ml-*", "engineering"]      # group names at the identity provider; globs allowed
max_removals_per_run: 5
```

```yaml
schema: 1
provider: microsoft
tenant: "<directory (tenant) ID>"
groups:
  include: ["ml-*", "engineering"]
max_removals_per_run: 5
```

- `provider` is `google` (Google Workspace) or `microsoft` (Microsoft Entra ID).
- With `google`, `domain` is present and `tenant` is not. `domain` is a DNS name:
  `^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`. The job mirrors the users and groups of
  that domain.
- With `microsoft`, `tenant` is present and `domain` is not. `tenant` is the
  directory's tenant ID, written in lower case:
  `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`. The job mirrors
  the users and groups of that tenant.
- `groups.include` has 0 to 64 patterns. A pattern matches `^[a-z0-9_*-]{1,64}$`. A
  `*` stands for any run of characters that are allowed in a group name, including
  none. There is no other wildcard. A pattern is compared with a group's **name at
  the identity provider** (the table below).
- `max_removals_per_run` is an integer from 0 to 10000. The default is 5.
- **Read-only.** The job's credential for the identity provider is not in the policy
  directory. It grants reading and nothing else: with `google`, the scopes
  `admin.directory.user.readonly`, `admin.directory.group.readonly` and
  `admin.directory.group.member.readonly`; with `microsoft`, the application
  permissions `User.Read.All` and `GroupMember.Read.All`.

**What the job reads.** The field names are the identity provider's own: the Admin SDK
Directory API for `google`, Microsoft Graph v1.0 for `microsoft`.

| | `google` | `microsoft` |
| :-- | :-- | :-- |
| The people | every user of the domain | every user of the tenant whose `userType` is not `Guest` |
| A person's `idp_id` | the user's `id` | the user's `id` (the object ID) |
| Suspended | `suspended` or `archived` is true | `accountEnabled` is false |
| `email` | `primaryEmail` | `mail`, or `userPrincipalName` when `mail` is empty |
| `name` | `name.fullName` | `displayName` |
| `givenName`, `familyName` for `usernames.go` | `name.givenName`, `name.familyName` | `givenName`, `surname` |
| A group's `idp_id` | the group's `id` | the group's `id` (the object ID) |
| A group's name at the identity provider | the local part of its `email` | its `mailNickname` when it has `mail`, else its `displayName` (since portal-created security groups get a random `mailNickname`) |
| `idp_email` | the group's `email` | the group's `mail`; absent when it has none |
| Members | the members of type `USER` | the members that are users |

- A group's name at the identity provider is compared and used with ASCII letters in
  lower case.
- **Direct members only.** A group that is a member of a mirrored group adds no one,
  with either provider. To nest groups, mirror both and nest them in `groups.yaml`.
- A member who is not a person in `people/people.yaml`, such as an Entra guest, is not
  in `members`.
- A person is deleted when the listing no longer has their `idp_id`. A deleted and a
  suspended person are both `removed`; the difference is not recorded.

**Mirrored groups.**

- A mirrored group is identified by its `idp_id`, never by its email.
- Its Linux name is chosen once, when the group is first mirrored: its name at the
  identity provider at that moment. The name does not follow a later change there. The
  sync job updates `idp_email` and the name stays.
- A mirrored group is **gone** when the listing no longer has its `idp_id`: it was
  deleted, or its name at the identity provider no longer matches `include`. If it
  is listed again later, it is active again under its first name.
- A new group is skipped and reported when the name derived for it is not a valid
  group name, is reserved, is already taken, or is retired in `retired-ids`. Example: a
  new IdP group takes over the address of a group that was deleted last year. It has
  another `idp_id`, the old name is retired, and it is not mirrored until someone
  gives it an address that yields a free name.

**A run.**

1. The job reads the identity provider: every account, and every group that matches
   `include` with its members. It acts only on a complete listing. Any API error, and
   any page it could not fetch, aborts the run with no change. A request that the
   identity provider throttles may be tried again a bounded number of times first.
2. It works out the removals: people whose account at the identity provider is suspended
   or deleted, groups that are gone, and members who left a group.
3. **The cap.** If phase one would take access from more than `max_removals_per_run`
   people, by moving them to removed or taking them out of a group, a group that is
   gone included, the run changes nothing, in either phase, and fails with their names.
   A group renamed at the identity provider so that it no longer matches `include`
   counts every member. A person confirms by running the job again with the exact set
   of people it may take access from; the run then goes ahead only if the people it
   finds are exactly that set. The other way is to raise the cap in a proposed change.
4. **Phase one: removals.** One change with every removal. It is accepted, and the
   bundle built from it is published, before phase two starts. Nothing in phase two
   can fail phase one. A run with no removals of its own still waits until the
   accepted policy is published before phase two, since an earlier run's removals may
   not be.
5. **Phase two: additions and changes.** One change with new people, new groups, new
   members, changed names and addresses, and people who came back. A failure here
   never undoes phase one. For a person who comes back and has a file in
   `people/admin-keys/`, the run reports that their admin account needs a
   reinstatement ("Suspended and revoked").
6. **A failure for one entry in phase two skips that entry.** The cases: the username
   function fails for a person, a display name breaks its rule, a group's name cannot
   be used, a pool of IDs or sub-ID blocks is exhausted. The entry is left as it was,
   it is reported, the rest of the phase goes ahead, and the run exits non-zero.
7. A person who could not be allocated is in no `members` list until they are.

Example: six people are suspended at the identity provider on one day and the cap is 5.
The run fails and names the six. An admin checks the names and runs the job again with
those six names. Phase one makes the six removals, and the bundle that locks their
accounts is published, whatever happens to the new joiner whose display name contains a
colon.

### `people/people.yaml`

Written in the fixed form, by the sync job or, in a team with no identity provider, by
the by-hand command (below).

```yaml
schema: 1
people:
  sarah:
    uid: 10042
    subid_start: 1881800704
    name: "Sarah Chen"
    email: "<work email>"
    idp_id: "118234567890123456789"
    status: "active"
```

- `name` is the display name: UTF-8, 1 to 128 bytes, with no `:`, no control character
  (U+0000 to U+001F and U+007F to U+009F), neither of the Unicode line and paragraph
  separators (U+2028, U+2029), no character that changes the direction of text
  (U+202A to U+202E, U+2066 to U+2069), no byte order mark (U+FEFF) and neither of
  U+FFFE and U+FFFF, which no policy file holds. It is copied byte for byte, with no Unicode
  normalisation.
- `email` is 3 to 254 printable ASCII characters with exactly one `@`, no space, and
  at least one character on each side of the `@`. It is for people to read, and it is
  the person's tailnet login for Tailscale SSH rules, where no two active people may
  share it, ignoring case. The rule generator makes no rule for a person whose email is
  missing, is not a plain address a rule can name, or is shared, and lists who it left
  out. It is required for a person from the identity provider and optional for one
  added by hand.
- `idp_id` is the IdP's own ID for the account: 1 to 64 characters of `[A-Za-z0-9._-]`.
  It identifies the person and never changes. No two people have the same `idp_id`. A
  new account at the identity provider that reuses an old email address is a new person.
  A person added by hand has no `idp_id`.
- `status` is `removed` when the account at the identity provider is suspended or
  deleted, and `active` otherwise. Leaving every mirrored group does not change it.
- `removed_at` is a timestamp that comes after `status`. It is present exactly when
  `status` is `removed`: `removed_at: "2026-12-17T09:30:00Z"`.

**Without an identity provider.** A team that has no `sync.yaml` adds its people by
hand.

- A command adds, removes and restores a person (`bunkhouse person add`, `remove` and
  `restore`). It writes this file in the fixed form, so the file stays tool-owned and
  nobody edits it by hand.
- `add` takes the username and the display name, and an email if wanted. The username
  must pass the name rules; `usernames.go` is not used. The command allocates the UID
  and the sub-ID block and appends to `retired-ids`, exactly as the sync job does.
- `remove` sets `status: "removed"` and `removed_at`. `restore` sets the person active
  again. Neither needs a signature. Removing someone who owns an admin account
  suspends that account, and hosts hold it, as after a removal at an identity provider.
- **One mode for each organisation.** With `sync.yaml`, every person has an `idp_id`
  and the by-hand command refuses to run. Without it, no person has one, and
  `people/idp-groups.yaml` must be absent or empty: groups are written by hand in
  `groups.yaml`. `bunkhouse check` blocks a tree that mixes the two.
- Nothing removes a person automatically in this mode. Offboarding is a person running
  `remove`, and then dealing with what is still outstanding ("Suspended and revoked").
- Not in v1.0: moving a by-hand team onto an identity provider, which needs each
  existing person tied to an account there once.
- Example: Tim works alone and has no identity provider. After `bunkhouse init` he
  runs `bunkhouse person add tim "Tim"`, adds `people/keys/tim.pub` and
  `people/admin-keys/tim.pub`, makes himself a standing admin on his protected tags,
  and runs `bunkhouse sign`.

### `people/idp-groups.yaml`

Written by the sync job in the fixed form.

```yaml
schema: 1
groups:
  ml-research:
    gid: 40107
    idp_id: "03q5sasy1abc123"
    idp_email: "<group email>"
    status: "active"
    members:
      - "user:priya"
      - "user:sarah"
```

- `idp_id` follows the same rule as a person's. No two groups have the same `idp_id`.
  A person and a group may share one, since the two are never compared.
- `idp_email` follows the rule for `email`. It is absent for a group that has no
  address at the identity provider.
- `status` is `active` or `removed`. A group that disappears from the identity provider
  stays here with `status: "removed"` and `members: []`.
- `members` holds `user:` references to people in `people/people.yaml`.

### `groups.yaml`

```yaml
schema: 1
groups:
  atlas:
    gid: 40102
    members: [user:sarah, group:ml-platform]
  ml-readers:
    gid: 40112
    members: [group:ml-research, group:ml-platform]
```

- Members are users or other groups, from this file or from `people/idp-groups.yaml`.
  Cycles are an error. Hosts receive groups already flattened to usernames.
- No IdP group may share a name with a group here.
- Membership of every group follows the unsigned files. No group is pinned by a
  signature.
- An entry may be deleted only when nothing refers to it. Its name and GID stay retired.

### `people/extras.yaml`

```yaml
schema: 1
people:
  sarah:
    shell: /usr/bin/zsh
    dotfiles:
      repo: "https://<host>/<path>/dotfiles"
      method: chezmoi                   # chezmoi | yadm | stow | install.sh
```

- Keyed by the username of a person or service account. Every key is optional.
- `shell` matches `^/[A-Za-z0-9._/-]{1,63}$`.
- `dotfiles`, when present, has both `repo` and `method`. `repo` is an `https://` URL
  of at most 200 characters. `method` is one of the four values shown.
- Nothing here reaches an admin account.

### `people/service-accounts.yaml`

```yaml
schema: 1
service_accounts:
  batch-runner:
    uid: 10043
    name: "Batch runner"
    status: active
```

- A service account is a normal account that people define by hand. Hosts treat it
  exactly like a person. It takes its UID from the same sequence as people, and
  `subid_start` is present only if a block was asked for.
- `uid`, `name` and `status` are required. `name` follows the rule for a person's
  `name`. `status` is `active` or `removed`. It is set by hand, or by
  `bunkhouse service-account remove` and `restore`, which change that value alone.
- It may have keys in `people/keys/` and an entry in `extras.yaml`. It may not have a
  file in `people/admin-keys/`.
- `bunkhouse service-account add` appends an entry and its `retired-ids` lines. It
  allocates a sub-ID block only when given `--subids`. It runs with or without
  `sync.yaml`, because a service account never comes from an identity provider.

### `people/keys/`

- `<username>.pub`: one SSH public key per line, `type base64 [comment]`, no options
  field, at most 16 keys. Allowed types: `sk-ssh-ed25519@openssh.com`,
  `sk-ecdsa-sha2-nistp256@openssh.com`, `ssh-ed25519`, `ecdsa-sha2-nistp256`. No RSA.
  A key is at most 1,024 characters, its type and base64 together; the comment is not
  counted (C2).
- A normal account's keys come only from this file.
- `<username>.age`: one `age` recipient per line, for laptop decryption, at most 8.
- Every `age` recipient in the policy directory, for hosts and laptops, is a classic
  X25519 recipient: `^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$`.
- A key that appears on two lines of a `.pub` file is an error, whatever the comments
  say. So is a recipient on two lines of an `.age` file.
- **Comments are for the policy directory.** A comment after a key is allowed here, in
  `people/admin-keys/` and in `admins.yaml`. Tools parse the first two fields of every
  key line and write the key out again from the parsed form (C2). A line whose key
  does not survive that is an error. The comment is dropped: it is in no bundle, no
  snapshot and no admins record, and C2 rejects a payload key that has one.

### `people/dotfiles/`

`people/dotfiles/<username>/` is a tree of regular files for the home of one normal
account: the account's **own dotfiles**. It is optional.

- `<username>` is a person in `people/people.yaml` or a service account in
  `people/service-accounts.yaml`.
- Paths follow the rules of `dotfiles/`: 1 to 8 segments, each matching
  `^[A-Za-z0-9._-]{1,64}$`, none equal to `.` or `..`, no symlinks. At most 64 files,
  each at most 64 KiB. The files are arbitrary bytes. A file travels with mode 0755 if
  it is executable in the policy directory and 0644 otherwise.
- They are not signed, and admin accounts never receive them, as for the team
  baseline.
- They travel in the outer bundle for an account whose `status` is `active`
  ([C2](C2-signed-envelopes.md#outer-bundle)). The files of a removed account stay
  here and travel in no bundle.
- **Own files win.** On a host the account gets its own files after the team
  baseline, and where both have a file at the same path, it gets its own
  ([C3](C3-host-behaviour.md#dotfiles-of-a-normal-account)).
- Their content travels in every bundle, so everyone who can fetch a bundle can read
  it. Nothing private belongs in them.
- Example: Sarah wants her own `.vimrc` and the team baseline has another. A proposed
  change adds `people/dotfiles/sarah/.vimrc`, with no signature. Once it is built,
  each host where she may log in gives her that `.vimrc` and the team's other files.

### `people/admin-keys/`

`<username>.pub`, in the same format as `people/keys/<username>.pub`, with 1 to 8 keys.

- The file's existence registers the admin account `<username>-admin`. `<username>` must
  be a person in `people/people.yaml`, not a service account.
- A key may appear in only one file in this directory.
- The same key may also be in the person's `people/keys/` file or in `admins.yaml`.
- Adding, changing or deleting a file here changes the signed snapshot, so it needs
  `bunkhouse sign`. Before it asks for a touch, `sign` lists the live tickets for that
  account, because a ticket follows whatever keys the account has (C2).
- `bunkhouse person admin-key <username> --key FILE` writes the file, or appends the
  keys it lacks, and `--remove` deletes it, with the person's `standing_admins`
  entries and their files in `people/admin-dotfiles/`. Each signs the change when an
  admin runs it.
- Example: Sarah needs root on `inf-1` for four hours and has no admin account yet. One
  proposed change adds `people/admin-keys/sarah.pub`, an admin runs `bunkhouse sign`,
  and the same admin runs `bunkhouse approve` for `sarah-admin` on `tag:inference`
  (C2).

### `people/admin-dotfiles/`

`people/admin-dotfiles/<username>/` is a tree of regular files for the home of
`<username>-admin`. It is optional. This is the only way anything reaches an admin
account's home from the policy directory.

- The directory may exist only for a person who has a file in `people/admin-keys/`.
- Paths follow the rules of `dotfiles/`: 1 to 8 segments, each matching
  `^[A-Za-z0-9._-]{1,64}$`, none equal to `.` or `..`, no symlinks. At most 32 files,
  each at most 64 KiB. The files are arbitrary bytes. A file travels with mode 0755 if
  it is executable in the policy directory and 0644 otherwise.
- `.ssh/authorized_keys` and `.ssh/authorized_keys2` are refused. They would have no
  effect, because an account accepts policy keys only.
- **The files are signed by hash.** The snapshot lists, for each admin account, the
  path, mode and SHA-256 of every file here (C2). Adding, changing or deleting a file
  changes the snapshot, so it needs `bunkhouse sign`, which shows the content diff
  before it asks for a touch. Whoever signs is approving code that will run in a
  session that can become root.
- The content travels in the bundle beside the snapshot. A host installs an admin
  account's files only if every one of them matches its signed hash, and otherwise
  installs none ([C3](C3-host-behaviour.md#admin-dotfiles-on-a-host)).
- Nothing is fetched from anywhere and nothing is run to install the files. There is
  no `repo` and no `method` here. A person who keeps their dotfiles somewhere else
  copies the files they want into this directory.
- Example: Tim wants his prompt and aliases when he is `tim-admin`. He adds
  `people/admin-dotfiles/tim/.bashrc`, runs `bunkhouse sign`, and touches his key. On
  each protected host where `tim-admin` is active, the agent writes that `.bashrc`
  into `/var/lib/bunkhouse/admin-homes/tim-admin/`.

### `machines/<tag>.yaml`

A protected tag:

```yaml
# machines/gpu.yaml
schema: 1
kind: protected
login: [group:ml-research, group:ml-platform]
standing_admins: [user:tim]
allowed_local_groups: [render]
local_groups:
  render: [group:ml-research]
addons: [postgres-roles]
shared_folders:
  - path: /data/ml-research
    group: group:ml-research
    needs_mount: /data
    read_only_for: group:ml-readers
user_limits:
  memory: 64G
  cpus: 16
  tasks: 4096
```

A protected tag with no normal accounts:

```yaml
# machines/inference.yaml
schema: 1
kind: protected
admin_only: true
standing_admins: [user:priya, user:tim]
```

A protected tag for one file server, and a tag that mounts its export:

```yaml
# machines/files.yaml
schema: 1
kind: protected
login: [group:ml-research]
shared_folders:
  - path: /srv/projects/ml-research
    group: group:ml-research
nfs_exports:
  - name: projects
    path: /srv/projects
    network: ["10.0.0.0/24", "fd00:1::/64"]
    address: files-01.internal
```

```yaml
# machines/gpu.yaml, after the keys above
nfs_mounts:
  - from: tag:files
    export: projects
    path: /shared/projects
```

A delegated tag:

```yaml
# machines/dev.yaml
schema: 1
kind: delegated
login: [group:engineering]
sudo: [group:engineering]
local_groups:
  docker: [group:engineering]
addons: [postgres-roles]
```

| Key | Allowed on | Signed | Meaning |
| :-- | :-- | :-- | :-- |
| `kind` | both | yes | `protected` or `delegated`. A file without it is protected. It never changes ("Machine tags"). |
| `login` | both | no | Users and groups whose normal accounts may log in. Default empty. |
| `admin_only` | protected | yes | `true`: these machines serve no normal account at all, not even a locked entry. Default `false`. |
| `standing_admins` | protected | yes | People whose admin accounts are always active here. `user:` references to people who have a file in `people/admin-keys/`. Default empty. |
| `allowed_local_groups` | protected | yes | Local groups that normal accounts may be added to on these machines. At most 16. No name from the refused list ("Names"). Default empty. |
| `sudo` | delegated | no | Users and groups whose normal accounts get `sudo` for every command. Default empty. |
| `local_groups` | both | no | For each local group name, the users and groups added to it. On a protected tag every name must be in that tag's `allowed_local_groups`. Default empty. |
| `addons` | both | on a protected tag: yes. On a delegated tag: no | Add-ons that run on these machines: a list of add-on names ("Names"). The names `postgres-roles` and `mysql-roles` (which also covers MariaDB) are reserved for add-ons that a later version of Bunkhouse brings, and a later version also runs a team's own ([C3](C3-host-behaviour.md#add-ons)). Default empty. |
| `shared_folders` | both | on a protected tag: yes. On a delegated tag: no | Folders on these machines that a managed group owns and works in ([C3](C3-host-behaviour.md#shared-folders)). A list of at most 16 entries. Each has `path` and `group`, and may have `needs_mount` and `read_only_for`. Default empty. |
| `nfs_exports` | both | on a protected tag: yes. On a delegated tag: no | Directories that the tag's one machine exports over NFS ([C3](C3-host-behaviour.md#nfs-exports-and-mounts)). A list of at most 8 entries. Each has `name` and `path`, and may have `network`, `address` and `homes`. Default empty. |
| `nfs_mounts` | both | on a protected tag: yes. On a delegated tag: no | Exports that these machines mount. A list of at most 16 entries. Each has `from`, `export` and `path`. Default empty. |
| `user_limits` | both | no | What each person's own account may use on these machines, so that one person's jobs cannot take a whole machine ([C3](C3-host-behaviour.md#per-person-limits)). A mapping with at least one of `memory`, `cpus` and `tasks`. Default: no limit. |

- A key on the wrong kind of tag is an error, not ignored. `sudo` in a protected tag's
  file fails `bunkhouse check`.
- A `login` or `local_groups` key that is left out becomes an empty list in the
  bundle, and so does `sudo` in a delegated tag's file. A protected tag has no `sudo`
  member, in its file or in the bundle (C2).
- **`sudo` and `local_groups` reach only accounts that may log in.** An account that
  these keys name and that no `login` list of the host's tags names gets nothing on
  that host ("Accounts").
- With `admin_only: true`, `login`, `allowed_local_groups`, `local_groups`,
  `shared_folders`, `nfs_exports` and `nfs_mounts` must be absent or empty, and
  `user_limits` absent.
- In the example above, admins signed that `render` is safe to hand out on `tag:gpu`.
  Who is in `ml-research`, and so who gets `render`, follows the identity provider.
  Adding `docker` to `allowed_local_groups` fails `bunkhouse check`, and a
  `local_groups` entry for `video` fails it too, until an admin signs `video` onto the
  list. What that signature accepts is under "Names".
- A local group name in `local_groups` may not be the name of a managed group.
- **`shared_folders`**, one entry per folder:
  - `path` is an absolute path in normal form: `/` and then segments of 1 to 64
    characters of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, none of them `.` or `..`, at
    most 128 characters in all. It is under `/data`, `/srv`, `/scratch`, `/shared` or
    `/mnt`, and never one of them itself.
  - `group` is a `group:` reference to a group of `groups.yaml`, which owns the folder
    and writes in it.
  - `needs_mount`, optional, is a path of the same form that is the folder or a
    directory above it. Until it is a mount point the machine makes nothing there.
  - `read_only_for`, optional, is a `group:` reference to another group of
    `groups.yaml`, which may read the folder and not write it.
  - No two entries of one tag share a path or have one inside the other. With
    `admin_only: true`, `shared_folders` must be absent or empty.
  - Taking an entry out stops the machines managing the folder. They delete nothing.
  - A shared folder is never at or inside one of its own tag's `nfs_mounts` paths.
    Root on an NFS client is squashed, so those machines could not set the folder's
    owner, mode or ACL. It is listed on the export's tag instead, at its path there,
    and the export's machine keeps it for every machine that mounts it.
- **`nfs_exports`**, one entry per export:
  - `name` is an NFS export name ("Names"). No two exports in the policy directory
    share a name, so a mount and `bunkhouse nfs` name an export by its name.
  - `path` is the directory exported, under the rules of a shared folder's `path`:
    under `/data`, `/srv`, `/scratch`, `/shared` or `/mnt`, never one of them
    itself. No two exports of a tag share a path or have one inside the other.
  - `network`, optional, is a list of 1 to 16 networks that may mount it, each IPv4
    or IPv6 in CIDR form, written as its network address and prefix length
    (`10.0.0.0/24`, `fd00:1::/64`), quoted, each once. A wildcard, `0.0.0.0/0` and
    `::/0` are refused. Without it the export is open to the tailnet address of each
    machine that mounts it, and to nothing else (C3).
  - `address`, optional, is where the other machines reach the server: a host name
    in lower case or an IP address. Without it they use the server's tailnet name
    when both are on one tailnet, or else the name the machine was enrolled under
    (C3).
  - `homes`, optional, is `true` for an export that holds the homes of the normal
    accounts of the machines that mount it, and is left out otherwise (C3, "Shared
    homes"). A tag mounts at most one homes export, and so does a machine through
    all its tags. A secret with `home_link` goes to every tag that mounts a homes
    export or to none of them.
  - **A tag with `nfs_exports` has exactly one machine**, the file server. A tag
    with exports and no machine, or with two, fails `bunkhouse check`.
  - **Not on an admin-only tag.** An admin-only machine serves no normal account,
    so its NFS server could not look up the groups of the people whose files it
    holds. A file server's tag lists in `login` the groups that own its folders;
    being protected, it gives none of them sudo.
  - The NFS settings are fixed (C3): there are no options to set.
- **`nfs_mounts`**, one entry per mount:
  - `from` is a `tag:` reference to a tag with an export named `export`.
  - `path` is where it is mounted, under the same rules as an export's `path`. No
    two mounts of a tag share a path or have one inside the other, and no two
    mount the same export.
  - **Kinds never mix.** The tag that mounts an export and the export's tag are of
    the same kind. Root on any machine that mounts an export can act as anyone on
    it, `root_squash` or not, so root on a delegated machine would reach what the
    protected machines keep there.
  - Not on an admin-only tag: no normal account is served there, and its root and
    admin accounts reach the share only as nobody.
  - **On one machine**, across its tags: it does not mount an export that it serves
    itself, and no two of its exports and mounts share a path or have one inside
    the other, except one mount that two tags name the same way.
  - Taking an entry out unmounts the export from those machines. Nothing on the
    share is deleted.
- **`user_limits`** caps each person's own account on these machines:
  - `memory`, a Size from 256M to 1024T: the memory the account's processes may hold
    together.
  - `cpus`, a Decimal from 0.01 to 4096: how many CPUs' worth of time they may use
    together. `cpus: 16`, or `cpus: "0.5"` for half of one CPU.
  - `tasks`, an integer from 64 to 4194304: how many processes and threads they may
    run together.
  - Each is optional, and at least one is given. A limit that is not given is not
    limited.
  - They apply to people's normal accounts that may log in on the machine. Never to a
    service account, an admin account, a local account or root, so an admin fixing a
    full machine is not held by them.
  - A limit grants nothing, so it is not signed on either kind of tag, like `login`.
  - On a host with several tags, each limit is the lowest that any of its tags sets.
    A tag that does not set a limit adds none.
  - What a host does with them, and what they do not cover, is in C3.
- **`addons`** only names what runs. On a protected tag the key is signed, like
  `allowed_local_groups`; on a delegated tag it is not. A machine that does not have
  an add-on skips it and reports it. What an add-on does, and that it never decides a
  login, a key, sudo or a group, is in [C3](C3-host-behaviour.md#add-ons).
- **A host with several tags** gets the union of what they grant: logins, standing
  admins, sudo, local groups. A local group grant on a protected tag is checked against
  the allowed list of the tag that makes it, not against the other tags' lists.
  Restrictions combine the strict way: the host is admin-only if any of its tags is,
  and each per-person limit is the lowest of its tags'.
  C3 (R15) gives the one way a host works this out, including for a tag whose unsigned
  part is missing from a bundle.
- Someone who is not in `standing_admins` gets root on a protected tag through an
  approval ticket (C2), which names their admin account. A ticket for a tag covers
  every machine that carries the tag while the ticket runs, including one enrolled
  later.

### `machines/enrolled.yaml`

```yaml
schema: 1
hosts:
  gpu-3:
    host_key: "ed25519:mC5uQ0c2b2p4d1Jx..."     # Bunkhouse host identity, not the SSH host key
    age_recipient: age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq
    tags: [tag:gpu]
    enrolled_at: 2026-12-16T09:30:00Z
    fetch_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-3"
```

- The whole entry is signed, `enrolled_at` included, except `fetch_key`. It takes
  effect only once it is in `privileged.sig.json`.
- `host_key` is `ed25519:` and the base64 of the 32-byte public key. A host has 1 to 16
  tags. No two hosts share a name, a `host_key` or an `age_recipient`.
- An entry never moves to tags of the other kind ("Machine tags").
- A `host_key` and an `age_recipient` stay with the host name they were first listed
  for, and neither is listed again once it has been taken out ("`retired-ids`").
- Before it asks for a touch, `bunkhouse sign` lists the live tickets for a tag whose
  set of hosts changes (C2).
- **`fetch_key`** is optional: an ssh-ed25519 public key, as a line of
  `authorized_keys`, with a comment or none and no options. It is present for a host
  that reads the bundle over SSH with a key of its own
  ([C2, "Publishing"](C2-signed-envelopes.md#publishing)); the host makes the key at
  enrollment and prints it in its entry. No two hosts share a `fetch_key`.
- `fetch_key` is not carried in the snapshot or the bundle, and no signature covers it.
  It decides which key the publishing location lets read the bundle, and nothing a
  host does. The admin tools set the publishing location up from it: accepting the
  entry lets the key read the bundle, taking the entry out stops it, and
  `bunkhouse init --check` reports a key the location lets in that no entry lists, and
  an entry whose key it does not let in. A change to it is reviewed like any change to
  this file.
- Enrolling a host again under the same name, `host_key` and `age_recipient` with a new
  key replaces the `fetch_key` line of its entry.

### `secrets/access.yaml`

Written by `bunkhouse secret` in the fixed form ("Who writes each file"). A person may
edit it by hand, keeping that form.

```yaml
schema: 1
secrets:
  aws-research:
    generation: 1
    machines:
      - "tag:gpu"
    reader_group: "group:ml-readers"
    home_link: ".aws/credentials"
  hf-token:
    generation: 1
    machines:
      - "tag:gpu"
    reader_group: "group:ml-research"
    env_var: "HF_TOKEN"
  models-deploy-key:
    generation: 1
    machines:
      - "tag:inference"
    services:
      - "model-server.service"
    restart: "auto"
  old-token:
    generation: 2
    machines:
      - "tag:gpu"
    status: "removed"
```

- An entry's keys are in this order: `generation`, `machines`, `reader_group`,
  `env_var`, `home_link`, `services`, `restart`, `status`. In the fixed form
  `services` is left out when it is empty, and `restart` when it is `manual`.
- The whole entry is signed. The file on the host is `/run/bunkhouse/secrets/<name>`.
- `machines` holds 1 or more `tag:` references.
- `reader_group` is one `group:` reference, or absent. Absent means root only. Who is in
  the group follows the unsigned files ([security-model.md](security-model.md#limits)).
- `env_var` and `home_link` need a `reader_group`. They apply to normal accounts only.
  `env_var` matches `^[A-Z_][A-Z0-9_]{0,63}$`, does not start with `LD_`, and is not
  `PATH`, `HOME`, `SHELL`, `USER`, `LOGNAME`, `IFS`, `ENV` or `BASH_ENV`. `home_link` is
  a path relative to each reader's home, of 1 to 4 segments, each matching
  `^[A-Za-z0-9._-]{1,64}$` and none equal to `.` or `..`.
- **`services` and `restart`.** Both are optional. `services` is a list of at most 16
  systemd unit names, each matching `^[A-Za-z0-9:_.@-]{1,200}\.service$`. `restart` is
  `manual` (the default) or `auto`. Both are signed with the rest of the entry, and a
  root-only secret may list services, as `models-deploy-key` does above. What a host
  does with them is in [C3](C3-host-behaviour.md#services).
- **`generation`.** A required integer, at least 1. It is the rotation counter:
  raising it changes the secret's scope, so every older file stops being deliverable.
  `bunkhouse check` keeps one rule against the base: `generation` never goes down.
  A removed secret's `generation` does not change at all.
- **The scope** of a secret is one SHA-256 over what admins signed about where it goes
  and who reads it: the organisation, the secret's name, its `generation`, its tags,
  and its reader group by name and GID, or that it is root only. `env_var`,
  `home_link`, `services` and `restart` are not part of it. C2 defines the members and
  the exact bytes ([C2](C2-signed-envelopes.md#secrets)).
- **The scope check.** The encrypted document carries the scope it was written for
  ("The SOPS profile"). A host delivers a secret, `bunkhouse secret get` shows one, and
  a recipient sync re-encrypts one, only if the document's `scope` equals the scope
  computed from the signed snapshot in hand. Otherwise it is refused and reported.
  - After any change to a member of the scope, the file must be written again with
    `bunkhouse secret set`, which takes the scope from the signed snapshot, so it runs
    after `bunkhouse sign`. `bunkhouse check` cannot look inside a file, so it cannot
    catch a file that was left as it was. A host refuses such a file, reports it, and
    withdraws the secret until the file is written again.
  - Example: a change gives the root-only `backup-key` a `reader_group`. Its scope is
    now another one, whatever `generation` says, so the old file can no longer be
    delivered to anyone.
  - What the scope does not give is in [security-model.md](security-model.md#limits): a
    value has no authenticated author, and an older value written for the same scope can
    be served again.
- **`status: "removed"`** marks a secret that has gone away. It is the one value of
  `status`, which is otherwise left out. The entry stays, so the
  name is never used for another secret. A removed secret is left out of the snapshot
  and has no file. An entry that was present at the base may not be deleted.
  Removal is permanent: `status: "removed"` is never taken off, and the removed
  entry's `generation` never changes. A secret that is needed again gets a new name.
- **A secret whose tags are of both kinds** is readable by root on its delegated
  machines, and root there follows the unsigned files. `bunkhouse check` reports it as
  a follow-up.

### The SOPS profile

Each `secrets/<name>.sops.yaml` is a SOPS file. It is not under this document's YAML
profile and it carries no `schema: 1`. It has one closed profile of its own. The
host's decryptor and the CLI both enforce it, and `bunkhouse check` applies as much of
it as can be checked without a key. C2 points here.

Decrypted, a secret is two strings:

```yaml
scope: "sha256:<64 hex>"    # the scope of the secret's signed entry
value: hf_AbCd...
```

On disk:

```yaml
scope: ENC[AES256_GCM,data:...,iv:...,tag:...,type:str]
value: ENC[AES256_GCM,data:...,iv:...,tag:...,type:str]
sops:
    age:
        - recipient: age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq
          enc: |
            -----BEGIN AGE ENCRYPTED FILE-----
            ...
            -----END AGE ENCRYPTED FILE-----
    lastmodified: "2026-12-17T09:30:00Z"
    mac: ENC[AES256_GCM,data:...,iv:...,tag:...,type:str]
    version: 3.13.3
```

- The file is exactly one YAML document with nothing after it, and at most 1 MiB.
- The top-level keys are exactly `scope`, `value` and `sops`.
- `scope` and `value` are each one encrypted string, in the form
  `ENC[AES256_GCM,data:...,iv:...,tag:...,type:str]`. A value in the clear, a null, an
  empty string, a number, a boolean, a list and a mapping are all errors. SOPS leaves
  an empty string in the clear, so `value` is at least one byte.
- Decrypted, `scope` is a scope as C2 writes it
  ([C2](C2-signed-envelopes.md#secrets)). The secret's name and its `generation` are
  not inside the document. The scope covers both.
- The `sops` mapping has exactly the members `age`, `lastmodified`, `mac` and
  `version`.
  - `age` is a list of 1 or more entries. Each has exactly `recipient`, a classic
    `age` recipient, and `enc`, an armored `age` file that wraps the data key.
  - `lastmodified` is a timestamp, `mac` is an encrypted string, and `version` is the
    SOPS format version the writer followed.
- Any other member is an error, wherever it is. In particular there is no other key
  service (`kms`, `gcp_kms`, `azure_kv`, `hc_vault`, `pgp`), there are no key groups,
  and none of the options that leave values in the clear or outside the authentication
  code is present: `unencrypted_suffix`, `encrypted_suffix`, `unencrypted_regex`,
  `encrypted_regex`, the two comment options and `mac_only_encrypted`.
- The YAML is block mappings, one block sequence, block literal scalars for `enc`, and
  plain or double-quoted scalars. No comments, anchors, aliases, tags or flow
  collections.

**The cryptography is that of SOPS 3.13.3.** Every reader and writer does exactly
this:

- The data key is 32 random bytes. Each `enc` is an armored `age` file for one X25519
  recipient, whose payload is the data key.
- Each encrypted string is AES-256-GCM under the data key, with a 32-byte IV and a
  16-byte tag. `data`, `iv` and `tag` are standard base64 with padding, each in its
  one canonical form, and `type` is `str`.
- The additional data of `scope` is the 6 bytes `scope:`, and of `value` the 6 bytes
  `value:`. The additional data of `mac` is the `lastmodified` string as written.
- `lastmodified` is a time in UTC to the second, written `2026-12-17T09:30:00Z`.
- The authentication code is the SHA-512 of the two decrypted values, joined in the
  order they appear in the file, written as 128 upper-case hex digits. `mac` is that
  text, encrypted. A file may hold `value` before `scope`; the code then covers them
  in that order. The tools write `scope` first.
- The tools write `version: 3.13.3`. A reader accepts any `3.x.y`, because the checks
  of this profile are what protect, not the number. A file of a later 3 version that
  still obeys the profile is read. Anything else it holds is refused, and so is
  another major version.

**Recipient labels are not authenticated.** The `recipient` text beside each wrapping
is a label. Nothing ties it to the wrapping under it, and the authentication code
covers the values, not the recipient list. `bunkhouse check` compares the labels with
the expected recipients. It cannot prove who can decrypt. A file whose labels look
right can carry a wrapping for somebody else.

**How `bunkhouse secret` writes.**

- Every write builds the file from nothing: a `set`, a rotation and a recipient sync
  alike. It makes a fresh data key and fresh wrappings for the expected recipients,
  which it computes itself from the verified snapshot and the laptop keys. It never
  keeps a data key or a wrapping from the file that was there, because someone with
  write access to the policy directory may have planted that file under a data key
  they know.
- It writes the `scope` that it computes from the secret's entry in the verified
  snapshot. The entry in `secrets/access.yaml` must equal that entry. If the entry was
  changed and not yet signed, the tool stops and says to sign first.
- Before it re-encrypts a value that already exists, as a recipient sync does, and
  before `get` shows one, it decrypts the file and makes the scope check
  ("`secrets/access.yaml`"). If the check fails, it refuses, and the value has to be
  given again with `set`.
- A recipient sync needs someone who can decrypt. A root-only secret has no laptop
  recipients, so nobody away from its hosts can.
- **Resealing on a host.** For a root-only secret, `bunkhouse secret sync` may use a
  host that delivers it. It logs in there over SSH as the person's admin account and
  runs `bunkhoused secret reseal NAME --snapshot HASH` with sudo, where `HASH` is the
  hash of the snapshot it writes for. The host decrypts, makes the scope check against
  its checkpoint and prints a new file written under these rules for the expected
  recipients of that snapshot ([C3](C3-host-behaviour.md#resealing-a-root-only-secret)).
  The CLI keeps the file only if it obeys the SOPS profile and its recipient labels
  are the expected recipients that the CLI computes itself. A host can do this only
  once it holds the snapshot the file is written for.
- Where no host can reseal the secret, follow-up 1 reports it, and the fix is `set`
  with the value from wherever the organisation keeps it.
- What a fresh data key and the scope check do not stop: a planted file whose `scope`
  is correct. An encrypted value has no authenticated author, so a recipient sync
  carries such a value forward like any other
  ([security-model.md](security-model.md#limits)).

**Expected recipients.** One calculation, used by the secrets CLI, by
`bunkhouse check`, and by `bunkhoused secret reseal`, which serves root-only secrets
and so needs only the first part:

1. the `age_recipient` of every host in the verified signed snapshot that has at least
   one of the secret's tags, plus
2. if the secret has a `reader_group`: every line of `people/keys/<username>.age` for
   each active member of that group.

A root-only secret has no laptop recipients. Host recipients are never taken from
`machines/enrolled.yaml` directly, only from the snapshot after its signatures have
been checked from a trusted anchor (C2). The secrets CLI also refuses to work from a
base that is behind the newest state it has verified ("Signing, co-signing and the
release check"), so a stale copy of the policy directory cannot bring back a host that
was removed. And it encrypts only when the copy's snapshot is the base's, or was
signed on top of it (its `prev` is the hash of the base's snapshot). On a proposed
change whose snapshot is neither, it refuses: bring the change up to the accepted
policy and sign again. A retired recipient is refused as well ("`retired-ids`").

### `approvals/`

- `approvals/<approval_id>.json`: one signed ticket per file (C2). The file's name is
  the ticket's `approval_id`, so no two files hold the same ID.
- `approvals/revoked`: one line per revoked ticket, holding its `approval_id`, sorted.
  The tool writes it:

```
apr-01jf3k9t7q2m8x4v6b0n5c1d2e
```

Changing `approvals/revoked` changes the signed snapshot, which carries every line.
Nothing about a revocation is read from the ticket's file, and no clock is involved.
The rules, all blocking in `bunkhouse check`, which compares with the base:

- **A revocation lasts as long as the admins record its ticket was signed under.** A
  ticket counts only under the admins record it names (C2), so once a new record is
  signed no earlier ticket verifies, revoked or not. A line that is present at the
  base is therefore still present in a change, unless the change's snapshot names a
  later admins record than the base's snapshot does. `bunkhouse sign` empties the
  file when it writes a new admins record.
- **An `approval_id` never repeats.** `bunkhouse approve` draws each ID at random. A
  ticket file that is new in a change may not have an ID that is on a line of
  `approvals/revoked` at the base. The check knows only the files and lines that
  exist: an ID whose file was deleted and that has no line is unknown to it.
- **A file in `approvals/` is never edited.** It may be deleted only when its ID is on
  a line of `approvals/revoked` at the base, when it names an admins record that is
  not the last one, or when it verifies under the record it names and its own
  `expires_at` has passed.
- **A ticket file that does not parse, or is not in the fixed form, is a blocking
  finding.** A ticket that has expired, or that no longer verifies because a new admins
  record was signed, is a follow-up: the builder leaves it out (C2).

Deleting a ticket's file is not a revocation. The ticket is still signed, and anyone
who kept a copy and holds a bundle key can present it until it expires (C2). To end a
ticket early, revoke it.

### `requests/`

`requests/<request_id>.yaml` is one person's request for temporary access with their
admin account: what an approval ticket would say, before any admin has signed one.
`bunkhouse request admin` writes it, from the person's own working copy.

```yaml
schema: 1
person: "ana"
tag: "inference"
start: "2026-12-18T14:00:00Z"
for: "4h"
reason: "debug OOM on inf-1"
asked_at: "2026-12-18T13:55:00Z"
```

| Key | Rule |
| :-- | :-- |
| `person` | Required. A username: the person whose admin account the request is for |
| `tag`, `host` | Exactly one. A tag name, or the name of a host in `machines/enrolled.yaml`: what the ticket would name |
| `start` | Optional timestamp: when the access would start. Without it, it starts when the ticket is signed |
| `for` | Required. A duration of at most `7d`, written in the largest unit that holds it whole |
| `reason` | Required. 1 to 200 printable ASCII characters |
| `asked_at` | Required timestamp: when the request was made |

- `<request_id>` matches `^req-[0-9a-hjkmnp-tv-z]{26}$` and is drawn at random.
- Tools own the file, in the fixed form for YAML, with the keys in the order of the
  table.
- **A request grants nothing.** It is not signed, it is in no bundle and no snapshot,
  and no host ever reads it. `bunkhouse build` ignores it. Only a ticket in
  `approvals/`, signed by admins, makes an admin account active (C2, "Approval
  ticket").
- `bunkhouse check` checks its form only (check 1): the file's name, its keys and their
  values, and the fixed form. Whether the person, the tag or the host exists, whether
  the tag is protected and whether the person has an admin account it does not check,
  since those may change while a request waits.
- An admin approves a request with `bunkhouse approve`, which writes the ticket and
  deletes the request file in one proposed change that changes nothing else. A request
  that is turned down is never accepted.

### `dotfiles/`

A tree of regular files installed relative to each normal account's home directory.

- No symlinks. A path has 1 to 8 segments, each matching `^[A-Za-z0-9._-]{1,64}$` and
  none equal to `.` or `..`. At most 1,000 files and 4 MiB in total. With the own
  dotfiles of every active account, at most 8 MiB.
- The files are arbitrary bytes. They need not be UTF-8 or end in a newline, and they
  travel base64-encoded exactly as they are.
- A file travels with mode 0755 if it is executable in the policy directory and 0644
  otherwise.
- A normal account's own files in `people/dotfiles/<username>/` win over these on the
  same path ("`people/dotfiles/`").
- Dotfiles are a convenience and never a security gate. They are not signed, and admin
  accounts never receive them. An admin account's own files are separate and signed
  ("`people/admin-dotfiles/`").

## Limits

One table for the counts and sizes. `bunkhouse check` enforces all of them as blocking
findings, so a tree that passes can be built into a bundle that hosts accept. The
second half repeats the limits C2 puts on a bundle.

| What | Limit |
| :-- | :-- |
| Admins in `admins.yaml` | 1 to 32 |
| Keys per admin | 1 to 4 |
| Bundle keys | 1 to 8 |
| Keys in `people/keys/<username>.pub` | at most 16 |
| Recipients in `people/keys/<username>.age` | at most 8 |
| Keys in `people/admin-keys/<username>.pub` | 1 to 8 |
| One SSH key, type and base64, in any key file or `admins.yaml` | at most 1,024 characters |
| Files in `people/dotfiles/<username>/` | at most 64, each at most 64 KiB |
| Files in `people/admin-dotfiles/<username>/` | at most 32, each at most 64 KiB |
| All admin dotfiles in a bundle, each distinct content counted once | at most 4 MiB |
| Tags per host | 1 to 16 |
| `allowed_local_groups` per tag | at most 16 |
| `shared_folders` per tag | at most 16, each `path` at most 128 characters |
| `nfs_exports` per tag | at most 8, each with at most 16 networks and a `path` of at most 128 characters |
| `nfs_mounts` per tag | at most 16, each `path` at most 128 characters |
| Tags per secret | at least 1 |
| `services` per secret | at most 16 |
| Tickets in `approvals/` that have not expired | at most 256 |
| Signatures on one signed file | at most 32, each at most 4 KiB as base64 |
| Dotfiles in `dotfiles/` | at most 1,000 files and 4 MiB |
| `dotfiles/` and every `people/dotfiles/<username>/` of an active account, together | at most 8 MiB |
| One secret file | at most 1 MiB |
| Records in `admins.chain.json` | at most 1,024 |
| One admins record, as signed bytes | at most 64 KiB |
| The snapshot, as signed bytes | at most 4 MiB |
| One ticket, as signed bytes | at most 4 KiB |
| The bundle | at most 64 MiB |
| Values in the bundle's payload | at most 4,194,304 (C2 says what counts) |

- `bunkhouse check` measures the snapshot it derives, and the bundle as the builder
  would write it.
- The chain limit has no way around it in v1.0: there is no chain migration. At one
  record every 90 days, 1,024 records last about 250 years; at one a week, about 19.
- Whether a ticket has expired depends on the clock of the machine that runs the
  check. The count can only go down as time passes.

## What needs an admin signature

| Source | Signed as |
| :-- | :-- |
| `admins.yaml`, whole | a new record in `admins.chain.json` |
| `machines/enrolled.yaml`, whole except `fetch_key` | `hosts` in the snapshot |
| `machines/<tag>.yaml`: `kind`, `admin_only`, `standing_admins`, `allowed_local_groups`, and `addons`, `shared_folders`, `nfs_exports` and `nfs_mounts` on a protected tag | `tags` in the snapshot |
| `people/admin-keys/*.pub` | `admin_accounts` in the snapshot |
| a reinstatement, which has no source file | `since` of an admin account in the snapshot |
| `people/admin-dotfiles/<username>/`, every file | `dotfiles` of that admin account in the snapshot: path, mode and hash |
| `secrets/access.yaml`, whole, `services` and `restart` included | `secrets` in the snapshot |
| `approvals/revoked` | `revoked_approvals` in the snapshot |

Everything else is unsigned: people, service accounts, groups and their members, normal
accounts' keys, `login` lists, the `sudo` rules and the `addons`, `shared_folders`,
`nfs_exports` and `nfs_mounts` of delegated tags, who is in each local group
(`local_groups` on either kind of tag), `user_limits` on either kind of tag, the team
baseline and own dotfiles, secret ciphertext, and requests, which grant nothing. A
change to a signed source needs `bunkhouse sign` in the same proposed change, or
`bunkhouse check` fails. C2 gives the exact derivation.

**A signature authorises, wherever the file is.** A signed snapshot or admins record in
a proposed change that was never accepted is as valid to a host as the accepted one,
as long as it is built on what the host holds, and anyone with a bundle key can
deliver it. Sign last, on the state that will be accepted. If a signed change is
abandoned, bump the accepted policy's snapshot once and get the bump published. A host
that takes the bump refuses the abandoned snapshot, because it is not built on the
bump. Once the bump is published, write access to the policy directory cannot get the
abandoned snapshot published, because its `prev` does not name the published snapshot
(check 9). A host that was given the abandoned snapshot before the bump is stranded:
it refuses the accepted policy's snapshots from then on, whatever their number, and no
bump brings it back. It is enrolled again from the newest anchor (C2, "Privileged
snapshot"). A stolen bundle key is answered by replacing it, which starts a new admins
record and ends every snapshot signed under the old one.

## Signing, co-signing and the release check

The signing tools run in three modes. C2 uses the same names.

| Mode | Who | What it does |
| :-- | :-- | :-- |
| Authoring | the first admin, with `bunkhouse sign` | Derives the signed objects from the files, shows what changed, signs. |
| Co-signing | each further admin | Adds a signature to bytes that already exist. Changes nothing else. |
| Release check | the builder and anyone, with `bunkhouse check` | Checks everything, quorums included. |

**Invariants.**

- A signed object counts when it reaches its quorum under the record it names.
- Tools never print an anchor for a record that has not reached its quorum.
- The release check verifies everything from the anchor. `bunkhouse check` runs every
  check below, and `bunkhouse build` runs it first. A change that needs two signatures
  and has one fails the release check until it is co-signed. That is expected: it is
  the state a proposed change is in while it waits for the second admin.

**What `bunkhouse sign` and `bunkhouse approve` do.**

- **They work from the base**, the accepted policy as the tool last obtained it, and
  sign only on top of the newest state the tool has verified there. Both refuse to
  run unless the base's admins chain head and snapshot are the newest the tool has
  verified at the base, or built on them. An old base is refused with "update your
  copy of the policy directory".
- **Tools remember the accepted policy only.** What a tool remembers is the newest
  snapshot and admins record it has verified at the base. Nothing from a proposed
  change is remembered. A base whose snapshot is not the remembered one or built on
  it is refused. A snapshot is built on another when following `prev` from it reaches
  the other (`prev` names the snapshot that a snapshot replaces; C2 defines it). The
  tool finds the snapshots in between in earlier accepted states of the policy
  directory, and checks each by its hash.
- **The memory can be replaced by hand** with an anchor that came from outside the
  policy directory: the builder's anchor, or another admin's. That is the way out
  when someone with write access gets a snapshot published that is not built on what
  the tools remember (C2, "Where trust starts").
- `bunkhouse sign` runs the blocking checks, except the ones its own output is about:
  that `admins.yaml` matches the last chain record (check 8), and that the snapshot
  equals the derivation and meets its quorum (check 9).
- **Before it asks for a touch, the tool shows** the difference in authority between
  the base's snapshot and what is about to be signed, never the difference from an
  earlier attempt on the same proposed change. A restored account, standing entry, key
  or admin is always in that list. With it come the three quorums, every allowed
  local group, what is still outstanding for removed people ("Suspended and
  revoked"), the live tickets that the change affects, and the content diff of every
  admin dotfile that changed.
- **`since`, and every other value that has no source file, is copied only from the
  base's snapshot.** `since` is the one part of an admin account's entry that has
  no source file: `sign` copies it for every account it does not reinstate, and gives
  a new account the new `policy_serial`.
- **The number is never chosen.** `prev` is the hash of the base's snapshot, and
  `policy_serial` is that snapshot's plus one, always. Signing again on a proposed
  change replaces its earlier attempt: the new snapshot has the same `prev` and the
  same number. A proposed change therefore never carries a chain of its own
  snapshots. The earlier attempt is an abandoned signed object, like any signed
  change that is never accepted. No command signs from an old base or with a chosen
  number.
- **What follows for two changes at once.** A signed change that is still proposed
  when the accepted policy's snapshot changes is signed again before it can be
  accepted, and with a quorum of 2 both admins touch again. Two signed changes that
  are proposed together cannot both be accepted as signed: the second is signed again
  on top of the first. Changes to unsigned files are not affected.
- A **bump** is authoring with unchanged content: the next `policy_serial`, a new
  `signed_at`, a new `prev`, nothing else. C2 says when one is needed.
- A **reinstatement** is authoring that sets `since` to the new `policy_serial` for
  the admin accounts the admin names. `sign` refuses to reinstate an account whose
  owner is not active in the files.

**The signing protocol is not contract text.** Who signs which object in which order
when the set of admins changes, partial signatures, and the co-signing of tickets are
not fixed here. Whatever the tools do must pass these four cases as tests:

1. Genesis with two admins: Tim creates the first record and Priya must co-sign it.
   The record's own quorum is enforced even when the anchor names that record.
2. Replacing a signing admin: the old set's quorum authorises the new record and the
   new set's quorum signs the snapshot, where no one admin may be able to sign both.
3. An abandoned change with a quorum of 2: Tim and Priya both verified a signed
   snapshot 19 on a proposed change that was abandoned, and the accepted policy is at
   18. Tim bumps the accepted policy's snapshot and Priya can co-sign the bump.
4. Competing anchors: a configured anchor and a remembered one disagree, or the
   configured one has a later head and a lower `policy_serial`. Neither constraint is
   dropped.

**Starting an organisation.** `bunkhouse init` is the only command that creates a
chain (C2).

- It runs only when no anchor is configured anywhere and the policy directory has no
  `admins.chain.json`.
- It asks for the first admins, each a name and signing keys, and for the public half
  of the first bundle key. It writes `admins.yaml` with a new random `org_id`,
  `epoch: 1`, the quorums and the TTLs.
- With one admin, every quorum is 1. `init` says what that means and asks for a second
  signing key ("A team of one"). With two or more admins the defaults are 2, 1, 1,
  and `init` offers 2, 2, 2.
- It signs version 1 of the chain, and the first snapshot: `policy_serial` 1, with
  every list empty. With a quorum of 2, a second admin co-signs before the release
  check passes.
- It prints the first anchor, once the first record has reached its quorum.
- No person exists in `people/people.yaml` at this point. That is why an admin's name
  is a label. Once the sync job has run, the follow-up about admin names goes quiet
  for every name that matches an active person.
- Once the first record has reached its quorum, and only in a Git repository, `init`
  offers a first kind of machine: the delegated tag `dev`, with `login` and `sudo`
  both `[group:team]`, and the group `team` in `groups.yaml`, holding the first admin
  as a person when `init` added one and empty otherwise. It writes them as
  `bunkhouse group add` and `bunkhouse tag add` would, signs snapshot 2 on top of the
  first, and commits that on its own. `--no-starter-tag` leaves them out. The first
  anchor stays the one `init` prints.

**A team of one.** One admin is a supported shape, not a special mode. Nothing in
either contract needs a second person.

- A quorum is never higher than the number of admins, so with one admin all three are
  1. The admin authors, and the release check passes with that one signature. Nothing
  ever waits for a co-signer.
- It works with or without an identity provider. A team without one adds its people by
  hand ("`people/people.yaml`").
- The same person is usually three things: the admin (`tim` in `admins.yaml`, with
  signing keys), a person (`tim`), and the owner of an admin account (`tim-admin`).
  They make themselves a standing admin on their protected tags, or approve their own
  tickets. One key may serve for signing, for the admin account and for the
  normal account.
- **Two signing keys.** An admin may list up to 4 keys. `init` asks a single admin for
  a second one and warns if there is only one. With one key, losing it ends the
  chain: nobody can sign a new admins record, so no bundle key can be replaced, and
  the only way on is a new organisation and enrolling every host again. With two,
  the remaining key signs a record that drops the lost one.
- **The admin signs at least every 90 days.** A bundle key lasts at most 90 days, and
  replacing it takes the admin's signature. `bunkhouse check` warns from 21 days
  before. If the last key expires first, hosts accept no new bundle: admin accounts
  stop working `ttl.privileged` later and normal logins `ttl.login` later. The fix is
  made on the laptop and needs no access to any host. Console and local root logins
  never depend on Bunkhouse.
- **If the identity provider removes the admin by mistake**, their admin account is held
  on every host that saw it. They sign the reinstatement themselves, because signing
  authority does not follow the identity provider.
- **What a team of one does not have** is a second pair of eyes. One key can change
  the admins, sign policy and approve root. Quorums of 2 are what protect against one
  stolen or misused key, and they start with a second admin.
- **Growing.** The one admin signs the record that adds a second admin, and can raise
  `quorum.admins` to 2 in the same record. When the number of admins goes from one
  to two and `quorum.admins` is 1, `bunkhouse sign` asks whether to raise it, yes by
  default.

## What the sync job may change

In a change that the sync job makes, `bunkhouse check` allows only these changes:

| File | Allowed |
| :-- | :-- |
| `people/people.yaml` | Add a person with the next UID and block and `status: "active"`. Change `name` or `email`. Change `status` from active to removed, adding `removed_at`. Change it back, dropping `removed_at`. |
| `people/idp-groups.yaml` | Add a group with the next GID. Change `members`, `idp_email` or `status`. |
| `retired-ids` | Append the lines for what was added. |

- Never allowed: changing a username, a group's name, `uid`, `subid_start`, `gid` or
  `idp_id`; deleting an entry; touching any other file.
- **Checked twice.** The sync job checks each change before it pushes it. The build of
  the accepted policy checks again, over every path in the repository, each commit
  after the one it last built that the sync job committed (committer
  `bunkhouse-sync@users.noreply.github.com`), and each commit that the sync job's own
  credential pushed, whatever it names as committer. Each is checked against its
  parent, and none may be a merge. A commit that fails stops the build.
- **How the job writes, on GitHub.** `bunkhouse init` picks one of two ways, by the
  rules of the default branch:
  - **No pull-request rule:** the job pushes with its own `GITHUB_TOKEN`, with
    `contents: write` and `actions: write`. Nothing is stored. GitHub starts no
    workflow for that push, so after each push the job dispatches the build, naming
    the commit the push followed.
  - **A ruleset that requires pull requests:** the job pushes with an installation
    token of a GitHub App of the team's own. The app has contents write, metadata
    read and nothing else. It is installed on the policy repository alone and is the
    only actor on that ruleset's bypass list. A second ruleset, with no bypass, forbids
    force-pushes to the default branch and deleting it. The job mints a token for each
    run, for the policy repository alone, and it lasts an hour. The app's private key
    is a secret of the sync job's environment, which holds no key of the build job.
  - Neither credential can change files under `.github/workflows/`. If the branch's
    rules change, the job's push is refused and the job says which `bunkhouse init`
    step sets up the other way.
- **Nothing the sync job may do needs a signature.** The snapshot derived from the tree
  before and after a change by the sync job is the same, and `bunkhouse check`
  verifies that. The sync job can therefore always publish a removal.
- Each of the two changes of a run ("`sync.yaml`") passes the check by itself.
- If a run would take access from more than `max_removals_per_run` people, removing
  them or taking them out of a group, it changes nothing, exits non-zero and names
  them, unless it was started with that exact set.
  This is a rule of the run. `bunkhouse check` does not count removals, because a
  change cannot show whether a person confirmed it.

## What `bunkhouse check` enforces

**The base** is the state a change is compared with.

- A proposed change is checked against the accepted policy.
- For `bunkhouse sign`, the base is the accepted policy as the tool last obtained it.
- A build is checked against the published state: the state that the `source_id` of
  the published bundle names, which the builder reads and verifies before it runs
  these comparisons (C2, "Publishing"). The first publish has no base, and the
  comparisons then have nothing to fail on.

**Blocking.** Any of these fails the check and stops `bunkhouse build`.

1. Every file parses under the rules above: the YAML profile for policy files, the SOPS
   profile for secret files. Tool-owned files are in their fixed form. Appendable
   mappings are last. The three required files exist. The named files and the six
   directories hold no symlink, no path that leaves the policy root, no unnamed
   file, and no path that Windows cannot hold ("The tree").
2. Every name matches its rule, is not reserved, and is unique across usernames, group
   names and admin account names. For every username, `<username>-admin` is not
   reserved, not a refused local group, and does not start with a reserved prefix.
3. Every ID is unique, in its range, and matches `retired-ids`. `retired-ids` at the
   base is a prefix of `retired-ids` now, and new ID lines only go up. No two people
   share an `idp_id`, and no two groups do. With `sync.yaml`, every person has an
   `idp_id`. Without it, no person has one and there are no mirrored groups.
4. Every binding at the base is unchanged. No person, service account, IdP group
   or secret entry that is present at the base is missing. A secret entry that is
   removed at the base is still removed.
5. Every reference resolves. No group cycles. No person, service account or managed
   group has a name ending in `-admin`, and no unsigned file gives an ID in
   25000-39999. The names of local groups, tags, hosts and secrets are not covered by
   the `-admin` rule.
6. Tags: keys match the kind, every host's tags exist and are of one kind, every
   `standing_admins` entry is a person with a file in `people/admin-keys/`, no
   `allowed_local_groups` entry is a refused local group, every group in a protected
   tag's `local_groups` is in that tag's `allowed_local_groups`, every `addons`
   entry is an add-on name, every `shared_folders` entry follows its rules, and so
   does every `nfs_exports` and `nfs_mounts` entry, alone, across the tags and on each
   machine, and every `user_limits` follows its rules. Against the base: no tag's
   `kind` has changed, and
   no host entry has moved to tags of the other kind.
7. When `sync.yaml` exists, `usernames.go` exists, parses, imports only the three
   allowed packages, uses from them only the 15 functions that "`usernames.go`" lists
   by name, declares `Username` with its signature, and uses nothing outside the
   subset that the interpreter runs.
8. `admins.chain.json` at the base is a prefix of the chain now, record for record
   and byte for byte. The chain contains the trusted anchor's record and verifies from
   it to the end (C2). `admins.yaml` matches the last record. Over the whole chain,
   from version 1: no bundle key, by name or by value, is listed again after a record
   left it out; a bundle key has one `not_after`; no signing key appears under two
   admin names. The last record's `created_at` is not more than 300 seconds ahead of
   the checking machine's clock.
9. `privileged.sig.json` names the last chain record in `admins_head`, verifies against
   that record with `quorum.privileged`, and equals the snapshot derived from the
   files. It is the anchor's snapshot or built on it (C2). Against the base: if the
   derived content differs, `policy_serial` is higher. If it does not differ, either
   the signed bytes equal the base's and only signatures were added, or it is a
   bump, where `policy_serial` is higher, `signed_at` and `prev` are new and nothing
   else differs.
   - **Lineage.** `prev` names the snapshot that a snapshot replaces; C2 defines it.
     On a proposed change, the snapshot's `prev` is the hash of the base's snapshot.
     If the snapshot equals the base's, or only signatures were added, there is
     nothing to follow. At a build, the builder has the published state and every
     accepted state after it, in order. From each state to the next, the snapshot is
     unchanged, has only gained signatures, or has as its `prev` the hash of the
     previous state's snapshot. Each snapshot reached its quorum under the admins
     record it names. How the builder obtains those states is up to whoever holds the
     policy directory. In both forms a snapshot's `policy_serial` is exactly one
     above that of the snapshot its `prev` names. The bundle's `lineage` is made from
     the same states (C2, "Outer bundle"). Hosts follow `prev` themselves, so at a
     build this check is what keeps the builder from publishing a snapshot that hosts
     holding the published one would refuse.
   - **`since`.** Each admin account's `since` is read from the signed file, since no
     other file has it, and compared with the base's snapshot. A new or reinstated
     account's `since` is the `policy_serial` of the snapshot that added or reinstated
     it. So an account that is also at the base has the same `since` as there, or,
     after a reinstatement (which counts as a change of content), one that is above
     the base's `policy_serial` and not above the snapshot's own. An account that
     is not at the base has a `since` above the base's `policy_serial` and not
     above the snapshot's own.
10. `approvals/revoked`: the rules under "`approvals/`". A line present at the base
    is still present, unless the snapshot names a later admins record than the base's
    snapshot does.
11. Every secret file has an entry in `secrets/access.yaml` that is not removed, and
    obeys the SOPS profile as far as that can be checked without a key. Against the
    base: no secret's `generation` went down, and a removed secret's `generation`
    did not change. In an entry, `services` has at most 16 unit names that match
    their pattern, and `restart` is `manual` or `auto`. The
    scope check ("`secrets/access.yaml`") is not made here, because `bunkhouse check`
    cannot decrypt.
12. `dotfiles/` holds only regular files within the limits, each of a known mode. So does each
    `people/dotfiles/<username>/`, which exists only for a person or service account,
    and each `people/admin-dotfiles/<username>/`, which exists only for a person with a
    file in `people/admin-keys/` and has no refused path.
13. In a change that the sync job makes: only the changes that the previous section
    allows. The removal cap is the sync job's own rule and is not checked here.
14. Every file in `approvals/` parses and is in its fixed form. A ticket file's name is
    its `approval_id`. A ticket file that is new in the change does not have an ID
    that is on a line of `approvals/revoked` at the base. A ticket file that is
    present at the base has the same bytes now, or it is gone and was allowed to go:
    its ID is on a line of `approvals/revoked` at the base, it names an admins record
    that is not the last one, or it verifies under the record it names and its
    `expires_at` has passed.
15. Everything in the table under "Limits".
16. `retired-ids`, for hosts and tags. Every `host_key` and every `age_recipient` in
    `machines/enrolled.yaml` has a line in `retired-ids` with the same host name, and
    every tag file has a line with the same kind. Against the base: a `host_key`
    or an `age_recipient` that has a line at the base, and that
    `machines/enrolled.yaml` at the base does not list, is not listed now.

**Follow-up.** These are reported, in the output and in a machine-readable report, and
never stop `bunkhouse build`.

1. A secret's recipient labels differ from the expected recipients. The report lists
   what to add and remove. This covers a leaver whose laptop key is still on a secret
   and a new host that is not yet a recipient. The check compares labels; it cannot
   prove who can decrypt ("The SOPS profile").
2. For each removed person, what is still outstanding: their admin account, each
   standing entry, each unexpired ticket, and their entry in `admins.yaml`
   ("Suspended and revoked"). The list is worked out from `status` in the unsigned
   files, so it goes quiet if those files show the person as active again.
3. A secret in `secrets/access.yaml` with no file yet.
4. A ticket in `approvals/` that has expired, or that no longer verifies under the last
   chain record.
5. A bundle key within 21 days of its `not_after`. If nobody signs a replacement in
   time, every host stops accepting bundles.
6. An admin name in `admins.yaml` that matches no active person.
7. A secret whose tags include both kinds. Root on its delegated machines can read it.
8. An add-on that Bunkhouse does not ship. A machine runs it only if it is installed
   there.

Example of the difference: Sarah is suspended while her laptop key is still a recipient
of `hf-token`. The sync job's change that removes her passes the blocking checks, the
bundle that locks her account is published, and follow-up 1 lists `hf-token` for
re-encryption and rotation. If she also had an admin account, follow-up 2 lists it, and
her admin account is suspended on every host from that same bundle.

## Fixtures

The golden fixtures include, for this document:

- **An empty organisation:** what `bunkhouse init` writes and nothing else. No people,
  groups, hosts, secrets or tickets, with every optional file missing. It must pass
  `bunkhouse check` and build.
- **The same organisation with the optional files present and empty**, using `{}` and
  `[]`.
- **A maximal organisation:** every file, every optional key, every kind of entry, a
  request, a removed person, a removed group, a removed secret, and names and values at the edges
  of their rules, such as a 26-character username and a display name with a `"` and a
  `\`. For each tool-owned file it has the expected rendering, byte for byte, and for
  the whole tree the expected snapshot payload.
- **A team of one:** one admin with two keys, the same person as the only person,
  added by hand with no `sync.yaml`, and as a standing admin, with signed admin
  dotfiles. It must pass `bunkhouse check` and build with no second signature
  anywhere.
- **Trees that must fail**, one rule each: a symlink, a file outside its place, a null
  value, a flow mapping other than `{}`, a duplicate key, a key on two lines of a `.pub`
  file, a username whose admin name is refused, a tag whose kind changed, a tag that
  comes back with the other kind, a host key that is listed again after its entry was
  removed, an `age` recipient under a second host name, an add-on name that breaks its pattern,
  a per-person memory limit under 256M, `user_limits` on an admin-only tag,
  a secret whose `generation` went down, a removed secret whose removal was taken off,
  a removed secret whose `generation` changed, a revocation line that changed, a revocation
  line removed with no new admins record, a ticket file that was edited, an admin
  account whose `since` changed to a number that is not above the base's
  `policy_serial`, an admin account whose `since` is above the snapshot's own
  `policy_serial`, a snapshot with a higher number whose `prev` is not the hash of the
  base's snapshot, an admin dotfile for someone with no admin account, an admin dotfile
  that changed with no new snapshot, own dotfiles for a username that is no account,
  65 own dotfiles for one account, a comment in `secrets/access.yaml`, an entry there
  with its keys out of order, a request for more than `7d`, a request with both `tag`
  and `host`.

The vectors and adversarial fixtures for the signed objects are listed in C2.
