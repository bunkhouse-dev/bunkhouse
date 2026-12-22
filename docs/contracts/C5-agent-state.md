# C5: the agent's configuration and records

**Status:** draft, not frozen.

## What this covers

What the host agent keeps on disk, and in what form:

- its **configuration**, `/etc/bunkhouse/agent.json`, which says whom the host trusts
  and where it fetches the bundle from;
- the host's **identity file**, `/etc/bunkhouse/identity.json`, which holds its keys;
- its **records**, the directory that holds `state.json` and the checkpoint's bundle:
  the durable memory of [C3, "What the host remembers"](C3-host-behaviour.md#what-the-host-remembers);
- **enrollment's record of the sudo switch**, `/etc/bunkhouse/classic-sudo.json`;
- on the RHEL family, **enrollment's record of authselect**,
  `/etc/bunkhouse/authselect.json`.

It also says what survives a restart, what unenrolling removes, how an operator
clears a binding, and how the form may change.

Not here: what the records mean for a reconcile, which is [C3](C3-host-behaviour.md);
the table and the keys files, which are [C4](C4-login-path-files.md); the bundle,
which is [C2](C2-signed-envelopes.md).

**Terms** are used as [C2 defines them](C2-signed-envelopes.md#terms). A **record**
is one of the things C3 says the host remembers.

## Paths

| Path | Owner, mode | What |
| :-- | :-- | :-- |
| `/etc/bunkhouse/` | root, 0755 | The configuration directory. |
| `/etc/bunkhouse/agent.json` | root, 0600 | The configuration ("The configuration"). |
| `/etc/bunkhouse/identity.json` | root, 0600 | The identity file ("The identity file"). |
| `/etc/bunkhouse/classic-sudo.json` | root, 0644 | The record of the sudo switch ("The sudo switch"). Absent unless enrollment switched sudo, or tried to. |
| `/etc/bunkhouse/authselect.json` | root, 0644 | The record of authselect ("authselect"). Only on the RHEL family. |
| `/etc/authselect/custom/bunkhouse/` | root, 0755 | Enrollment's authselect profile ("authselect"). Only on the RHEL family. |
| `/var/lib/bunkhouse/agent/` | root, 0700 | The records ("The records"). Another directory when `state_dir` names one. |
| `/var/lib/bunkhouse/nss/table`, `/var/lib/bunkhouse/keys/` | | The table and the keys files ([C4](C4-login-path-files.md)). |
| `/var/lib/bunkhouse/dotfiles/` | root | The dotfiles the agent installs from the bundle. |
| `/var/lib/bunkhouse/admin-dotfiles/` | root | The admin dotfiles the agent installs from the bundle. |
| `/var/lib/bunkhouse/admin-dotfiles-replaced/` | root | Copies of admin accounts' own edits that an admin dotfile replaced. |
| `/var/lib/bunkhouse/admin-homes/` | root | The homes of admin accounts. |
| `/var/lib/bunkhouse/staging/` | root, 0700 | A file's content while a system file is installed from outside the agent's sandbox. Each file is removed once installed, and unenrolling removes the directory when it is empty. |
| `/run/bunkhouse/secrets/` | root | The secrets the host delivers ([C3, "Secrets on a host"](C3-host-behaviour.md#secrets-on-a-host)). |
| `/run/bunkhouse/accounts/` | root | Each account's view, `<account>.json` and `<account>.env`, readable by its own group. |
| `/run/bunkhouse/homes-down` | root, 0644 | On a host with shared homes, while the homes are held back: the mount path, the server and since when ([C3, "Shared homes"](C3-host-behaviour.md#shared-homes)). |
| `/run/bunkhouse/outside/` | root, 0700 | The output of a program run outside the agent's sandbox, while the agent reads it. Each file is removed once read. |
| `/etc/nsswitch.conf.bunkhouse-orig` | root, 0644 | `nsswitch.conf` as it was before enrollment added the lookup module. Debian and Ubuntu only. |

## The configuration

`/etc/bunkhouse/agent.json` is one JSON object, no larger than 64 KiB. Enrollment
writes it. The agent refuses to start unless it is a regular file, opened without
following a symbolic link, owned by root and writable by nobody else.

```json
{
  "anchor": "bha1:org-7f3k2m9xq4:3:<64 hex>:18:<64 hex>",
  "host_key": "ed25519:<base64>",
  "source": {"type": "https", "url": "https://bundles.example.com/bundle.json"},
  "state_dir": "/var/lib/bunkhouse/agent",
  "tick": "5m",
  "jitter": "1m",
  "ttl": {"login": 0, "privileged": 0}
}
```

| Member | Required | Meaning |
| :-- | :-- | :-- |
| `anchor` | yes | The trust anchor ([C2, "Where trust starts"](C2-signed-envelopes.md#where-trust-starts)). |
| `host_key` | yes | `ed25519:` and the base64 of the host key: the public half of the identity key. |
| `source` | yes | Where the bundle is fetched from: `{"type": "file", "path": ABSOLUTE PATH}`, `{"type": "https", "url": URL}`, or `{"type": "github-ssh", "repo": "OWNER/REPO[/PATH][@BRANCH]", "key_file": PATH}`. A member another type has is refused. |
| `state_dir` | no | The records' directory, an absolute path. Default `/var/lib/bunkhouse/agent`. |
| `tick` | no | How often the agent fetches, as a Go duration. Default `5m`. |
| `jitter` | no | The most by which a tick is moved at random. Default `1m`. |
| `ttl.login`, `ttl.privileged` | no | Seconds. 0 sets nothing. A value shorter than the head's is used in its place ([C3, "Deadlines"](C3-host-behaviour.md#deadlines)). Never negative. |
| `github_host_keys` | no | With a `github-ssh` source only: host keys GitHub's server may present as well as the ones the release pins, for when GitHub has rotated a key. Each is a key type and the key in base64 with one space between, as GitHub publishes them: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, or `ssh-rsa` of at least 2048 bits. At most 16. |

A member not in this table is refused, and so is more than one JSON value.

Enrolling again with the same anchor and source keeps the file's own settings,
`tick`, `jitter`, `ttl` and `github_host_keys` among them, and rewrites only `anchor`, `host_key`,
`source` and `state_dir`. Enrolling with another anchor or source is refused until the
host is unenrolled.

## The identity file

`/etc/bunkhouse/identity.json` holds the keys a host makes at its first enrollment
and keeps until it is unenrolled. Only root may read it.

```json
{
  "host_key_seed": "<base64 of the 32-byte Ed25519 seed>",
  "age_identity": "AGE-SECRET-KEY-1...",
  "created_at": "2026-12-17T09:30:00Z",
  "fetch_key_seed": "<base64 of the 32-byte Ed25519 seed>"
}
```

| Member | Meaning |
| :-- | :-- |
| `host_key_seed` | The identity key. Its public half is `host_key`. It signs nothing and authenticates nothing but the host's place in the snapshot. |
| `age_identity` | The X25519 key that secrets are encrypted to. |
| `created_at` | When the file was made: the host's `enrolled_at` in `machines/enrolled.yaml`. |
| `fetch_key_seed` | Optional. The SSH key with which the host reads the bundle from a repository over SSH. Enrollment adds one when the source needs it. |

## The records

### The directory

The records are one directory, owned by root, mode 0700. Every directory above it is
owned by root and writable by nobody else, save a sticky directory. The agent checks
both when it opens the records and refuses to run otherwise.

| Name | Mode | What |
| :-- | :-- | :-- |
| `state.json` | 0600 | Every record but the checkpoint's bundle ("state.json"). |
| `bundle-<64 hex>.json` | 0600 | The checkpoint's `bundle.json`, whole, named by the SHA-256 of its bytes. |

`state.json` names the bundle file that is the checkpoint's. Any other bundle file is
left over from a commit that was interrupted or replaced, and is removed. A bundle
file whose bytes do not hash to its name is refused.

A checkpoint whose bundle file is missing or refused does not stop the host taking
the next bundle. Until then the agent applies nothing new, and reports why. A bundle
whose payload hash is the checkpoint's is the same bundle, and restores the file. A
newer one is committed, and since what the lost one granted cannot be known, every
account the table serves as active is torn down once (R14): its sessions end, and an
account the new bundle keeps active keeps its login.

**One writer.** The agent holds an exclusive lock on the directory while it has the
records open. A second writer, in the same process or another, is refused until the
first lets go. Two writers that each wrote the state they read would roll back each
other's commits.

**A file is replaced whole.** The agent writes the new content to a file in the
directory whose name starts with a dot, flushes it to disk, renames it over the old
file and flushes the directory. A crash leaves the old file or the new one.

**The commit is one rename.** A commit writes the bundle file first and then
`state.json`, which names it. The rename of `state.json` is the atomic, durable step
of [C3, "At the commit"](C3-host-behaviour.md#what-the-host-remembers).

**Lost records are not empty records.** The agent refuses to run when `state.json` is
missing, does not parse, or is of another format. It does not take their loss for a
host with nothing to remember, which would accept any bundle from the anchor and
forget the time floor, the bindings and the retired keys. Enrollment makes the
directory and an empty `state.json`.

### state.json

One JSON object:

```json
{
  "format": 1,
  "checkpoint": {
    "bundle": "bundle-<hex>.json",
    "org_id": "org-7f3k2m9xq4", "head_version": 3, "head_hash": "sha256:...",
    "epoch": 1, "serial": 4812, "issued_at": 1797500100,
    "payload_hash": "sha256:...",
    "policy_serial": 18, "snapshot_hash": "sha256:...", "signed_at": 1797499800,
    "ttl": {"login": 604800, "privileged": 86400},
    "snapshot": {},
    "tickets": []
  },
  "time_floor": 1797500100,
  "bindings": {
    "accounts": [{"name": "sarah", "id": 10042}],
    "groups": [{"name": "ml-research", "id": 20017}],
    "subids": [{"uid": 10042, "start": 1881800704}]
  },
  "retired_bundle_keys": {"ids": ["build-2026-09"], "ed25519": ["<base64>"]},
  "holds": {"sarah-admin": 18},
  "revoked_approvals": ["apr-..."],
  "kind": "delegated",
  "enrolled_kind": "delegated",
  "owed_teardowns": [{"name": "sarah", "uid": 10042, "reason": "...", "since": 1797500100, "event": 1}],
  "in_place": {},
  "last_completed_reconcile": 1797500200,
  "last_completed_reconcile_payload": "sha256:...",
  "last_tick": {"started_ns": 1797500190123456789, "error": "..."},
  "refused": [{"what": "account sarah (10042)", "why": "not served: a local account has the name", "fix": "..."}]
}
```

Times are seconds since 1970 unless the member says otherwise. Hashes are written as a
payload writes them, `sha256:` and 64 hex digits.

| Member | C3 record | Meaning |
| :-- | :-- | :-- |
| `format` | | 1. |
| `checkpoint` | Checkpoint | Absent before the first commit. `bundle` names the bundle file. `org_id`, `head_version` and `head_hash` are the pinned head. `epoch`, `serial`, `issued_at`, `payload_hash`, `policy_serial`, `snapshot_hash` and `signed_at` are the bundle's. `ttl` is the head's, in seconds. `snapshot` is what the host took from the verified snapshot, and `tickets` what it took from the tickets that passed step 9 of C2; both are read from the bundle file and replaced with it. |
| `time_floor` | Time floor | The highest `issued_at` accepted. |
| `bindings` | Bindings | `accounts` and `groups` bind a name to a UID or a GID, sorted by name. `subids` binds a UID to the first ID of its sub-ID block, sorted by UID. |
| `retired_bundle_keys` | Retired bundle keys | By `ids` and by `ed25519` key in base64. |
| `holds` | Holds | By admin account name, the number of each hold. Absent when there are none. |
| `revoked_approvals` | Revoked tickets | Every `approval_id` whose revocation the host accepted, sorted. Absent when there are none. |
| `kind` | The kind | `delegated` or `protected`: the kind the host was first managed under. Absent before that. |
| `enrolled_kind` | The kind | The kind given at enrollment, recorded before the first snapshot is committed. Absent for a host enrolled without one. |
| `owed_teardowns` | Owed teardowns | One per UID: `name`, `uid`, `reason`, `since` (the `now` at which it was found), and `event`, the number of the R14 event that made it, 1 to 6, or absent when it is not known. |
| `in_place` | In place, Services | What the host has put in place ("in_place"). |
| `last_completed_reconcile` | | The `now` of the last reconcile that completed (C3, "Order within a reconcile", step 6). |
| `last_completed_reconcile_payload` | | The checkpoint's `payload_hash` when that reconcile completed. |
| `last_tick` | | How the agent's last tick ended: `started_ns`, when it started, in nanoseconds since 1970 by the wall clock, and `error`, why the fetch, the commit or the reconcile failed, absent when none did. Not a C3 record; `bunkhoused tick` and `bunkhouse status` read it. |
| `refused` | | What the last reconcile refused or held back, for `bunkhouse status`: why the host serves nothing, each identity skipped under R9, each failed host safety condition and other report, each admin dotfile not written, and each copy kept under `admin-dotfiles-replaced/` that is still there. Each is `what` (the account, group or file; absent when `why` names it), `why`, and `fix`, what an operator does about it (absent when nothing is to be done). Every reconcile replaces the list. Absent when it is empty. Not a C3 record. |

### in_place

Each item of the in-place record carries a `status`: `entered`, `done` or
`withdrawing`. A grant enters the item, writes the thing and marks it done. A
withdrawal sets it to `withdrawing`, removes the thing and clears the item. After a
crash an `entered` item counts as the agent's own for the clash rule (R9) and as not
in place for take-away mode; a `withdrawing` item may still be there.

| Member | Keyed by | Each item |
| :-- | :-- | :-- |
| `table` | | The table last written and marked done: `accounts` (`name`, `uid`, `gid`, `gecos`, `home`, `shell`, `login`, and `locked` for a locked entry) and `groups` (`name`, `gid`, `members`). |
| `table_entered` | | A table entered and not yet marked done. Absent otherwise. |
| `keys` | account name | A keys file: `uid`, `deadline`, `keys`, `status`. |
| `sudo` | account name | A sudo rule: `uid`, `deadline` (the W whose second before is its NOTAFTER), `status`. |
| `homes` | account name | The UID of a home the agent created. A home is created once and never removed, so it has no status. |
| `local_groups` | local group name | `gid`, the group's GID when the memberships were written, and `members`, the status of each membership the agent wrote, by account name. |
| `admin_sources` | admin account name | `uid`, and `end`: the latest `expires_at` of the tickets that are its sources, or 0 when a standing entry is among them. No status. |
| `secrets` | secret name | `scope` and `file` (hashes), `gid` (0: root only), `readers`, `status`. |
| `admin_dotfiles` | admin account name, then path in its home | `hash`, `mode`, `status`. |
| `services` | secret name | `value`, a keyed hash of the value last written, never the value; `value_at`, the moment after it was first written in its boot; `units`, by unit name: `status`, `handed`, `restarted_for`, `owed`, `tried`, `restart_failed`. A moment is `{"boot": <boot ID>, "usec": <monotonic microseconds>}`. A secret's item outlives the secret while a restart is owed. |
| `subids` | account name | `uid`, `start` (the block is always 65,536 IDs), `status`. Only the lines of `/etc/subuid` and `/etc/subgid` these items name are the agent's. |
| `nfs` | | One object, absent when the agent keeps nothing for NFS: `exports`, the exports its file holds (`name`, `path`, `network`), and `exports_status`; `server`, true when the agent installed the server package or enabled or started `nfs-server.service`; `firewalld_zone`, the zone where it opened `nfs`; `mounts`, by path: `unit` (the units' name without suffix), `what` (`server:/path`), `status`; `homes_sebool`, true when the agent turned the SELinux boolean `use_nfs_home_dirs` on for a homes mount ([C3, "Shared homes"](C3-host-behaviour.md#shared-homes)); and `problems`, what the last reconcile found wrong, for `bunkhouse status`. Only a server, a firewall opening or a boolean recorded here is the agent's to stop, close or turn off ([C3, "NFS exports and mounts"](C3-host-behaviour.md#nfs-exports-and-mounts)). |

Shared folders have no item: the agent never withdraws one ([C3, "Shared folders"](C3-host-behaviour.md#shared-folders)).

## The sudo switch

Where the command `sudo` is not classic sudo and the alternatives group `sudo` can
choose it, enrollment switches the group to `/usr/bin/sudo.ws` ([C3, "What ends each thing"](C3-host-behaviour.md#what-ends-each-thing)).
It writes `/etc/bunkhouse/classic-sudo.json` before it changes anything, so that
unenrolling after a crash puts back whatever was done.

```json
{"mode": "manual", "value": "/usr/bin/sudo-rs", "installed": true, "package_before": "rc"}
```

| Member | Meaning |
| :-- | :-- |
| `mode` | `auto` or `manual`: the group's mode before the first enrollment. |
| `value` | For `manual`, the alternative the group pointed at. Absent for `auto`. |
| `installed` | Present and true when enrollment installed the package `sudo`. |
| `package_before` | dpkg's status of that package before, such as `rc` or empty. |

Enrolling again keeps the record of the first enrollment. When enrollment does not
switch after all, it puts back what it changed and the record as it was.

Unenrolling switches the group back to what the record says, unless it has been
switched to something else since, which it then leaves. It removes the package only
when enrollment installed it and the command `sudo` is no longer classic sudo, and
purges it unless it was `rc` before. Then it removes the record.

## authselect

On the RHEL family authselect writes `nsswitch.conf` and the PAM stacks `system-auth`
and `password-auth` from a profile. Enrollment makes the profile `custom/bunkhouse`
from the host's own, lists the lookup module in it as [C4](C4-login-path-files.md)
says, adds the session hook and its homes check to both stacks, and selects it. It writes
`/etc/bunkhouse/authselect.json` before it changes anything, so that unenrolling after
a crash puts back whatever was done.

A host that had a profile selected:

```json
{"profile": "sssd", "features": ["with-mkhomedir"], "base": "sssd"}
```

A host that had none, whose files were its own:

```json
{"backup": "bunkhouse-20261218-093000", "base": "minimal", "made": ["/etc/dconf", "/etc/dconf/db"]}
```

| Member | Meaning |
| :-- | :-- |
| `profile` | The profile selected before enrollment. Absent when there was none. |
| `features` | That profile's features, in the order `authselect current` gave them. |
| `backup` | The name of authselect's backup of the files, taken as `custom/bunkhouse` was selected, when no profile was selected before. Absent otherwise. |
| `base` | The profile `custom/bunkhouse` was made from: `profile`, or else `local`, or `minimal` where authselect has no `local`. |
| `made` | The directories under `/etc/dconf` that selecting a profile made, absent before. |

Exactly one of `profile` and `backup` is present. Enrolling again keeps the record
of the first enrollment.

Unenrolling, while `custom/bunkhouse` is selected, selects `profile` with `features`
again, or restores `backup` and leaves authselect with no profile selected, as before.
When another profile has been selected since, it leaves that one. Either way it
removes the backup, `custom/bunkhouse`, the directories of `made` that are empty, and
then the record. What authselect generated into `/etc/authselect` stays there, unused.

## What survives

| Event | What is kept | What is lost |
| :-- | :-- | :-- |
| The agent restarts, or the host reboots | The configuration, the identity file, the records, and everything under `/var/lib/bunkhouse/`. | Everything under `/run/bunkhouse/`. The next reconcile delivers again each secret whose file is missing, writes the account views again, and writes `homes-down` again while the homes' server does not answer. |
| A crash at any point | The old `state.json` or the new one, never a mixture. A commit is either whole or absent. | Work after the last rename of `state.json`. Items left `entered` or `withdrawing` are finished by the next reconcile. |
| Enrolling again, with the same anchor and source | Everything. | Nothing. |
| Unenrolling, then enrolling | The homes, and the copies under `admin-dotfiles-replaced/`. | Every record: C3's "when the host is enrolled again". |

## What unenrolling removes

`bunkhoused unenroll` stops the service, has the agent withdraw everything it put in
place, and then removes what enrollment added:

- any keys file, sudo rule or drop-in for a service that is left after the withdrawal;
- any file it wrote for NFS that is left after the withdrawal: the exports file, the
  drop-in for nfs-utils, and each mount's units, stopped first;
- the sudo switch, as "The sudo switch" says;
- the session hook, the lookup module's line in `nsswitch.conf` (and the copy of
  `nsswitch.conf`, when the file is back to it), the table, the sshd drop-in, the key
  lookup's account, and the agent's unit when enrollment installed it and not a package;
- on the RHEL family, the authselect profile, as "authselect" says, in place of the
  line in `nsswitch.conf` and the session hook's PAM lines;
- `/etc/bunkhouse/`, the records, `/var/lib/bunkhouse/nss/`, `/var/lib/bunkhouse/keys/`,
  `/var/lib/bunkhouse/dotfiles/` and `/var/lib/bunkhouse/admin-dotfiles/`;
- `/var/lib/bunkhouse/staging/`, when it is empty;
- `/var/lib/bunkhouse/` itself, when nothing else is in it.

The withdrawal also turns `use_nfs_home_dirs` off when the agent turned it on.

It leaves the accounts' homes, the admin homes, `admin-dotfiles-replaced/`, every
shared folder with its files, every exported directory and mount point with its files,
the homes a server made in a homes export, `/var/lib/bunkhouse-containers/` with what
Podman keeps there, and the NFS packages.

When the withdrawal fails, logins are still closed, but `/etc/bunkhouse/` and the
records are kept, owed teardowns included, so that running `bunkhoused unenroll`
again finishes it.

## Clearing a binding

A binding is never dropped by a bundle (C3). An operator clears one with the service
stopped:

```
systemctl stop bunkhoused.service
bunkhoused clear-binding account NAME | group NAME | subid UID
systemctl start bunkhoused.service
```

It removes the bindings of that account name, that group name, or that UID's sub-ID
block, and nothing else. While the service holds the records it is refused. The next
bundle the agent commits binds the name or the UID again.

## Changing the form

- A newer agent may add members to `state.json`, `agent.json` and `identity.json`.
  Every member added after a form was first written is optional: a file written
  before it reads as if the record were empty, and `format` stays 1.
- In the checkpoint's `snapshot`, the members of each secret after its name are
  optional too. A checkpoint stored with names only is read again from its bundle
  file.
- An agent refuses a member it does not know. An older agent therefore refuses the
  records of a newer one: going back to an older agent means unenrolling and
  enrolling again.
- A change that is not an optional member raises `format`. An agent refuses a
  `format` other than its own.
