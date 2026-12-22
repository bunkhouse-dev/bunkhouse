# C3: host behaviour

**Status:** draft, not frozen. This document states intent: its state rules are checked
by executable models and tests, which win where they disagree with the prose.

## What this covers

What the host agent (`bunkhoused`) does once it has accepted a bundle: everything from
step 12 of "How a host verifies a bundle" in
[C2](C2-signed-envelopes.md#how-a-host-verifies-a-bundle) onwards. Also how it fetches
a bundle from a bundle repository over SSH ("Fetching"), and how it reseals a root-only
secret for a recipient sync ("Resealing a root-only secret").

Not here: file formats and the steps by which a signed object is accepted or rejected
([C1](C1-policy-repo.md), [C2](C2-signed-envelopes.md)); what each attacker can and
cannot do, and every stated limit ([security-model.md](security-model.md#limits), which
this document links to and does not restate); the files the login-path programs read
([C4](C4-login-path-files.md)) and how the agent's state is stored ([C5](C5-agent-state.md)).

**Terms.** Snapshot, outer payload, normal account, admin account, locked entry, owner,
protected host, delegated host, admin-only host, head and ticket are used as
[C2 defines them](C2-signed-envelopes.md#terms). The **checkpoint** is the newest bundle
a host has accepted, with what the host keeps from it. A **reconcile** is what the
agent does on every start, on every tick and after it accepts a bundle, to bring the
host in line with its checkpoint. Every other term is defined in the section that owns
it.

## Active or locked

On a delegated host there are no admin accounts at all. On a protected host every admin
account in the snapshot has an entry, and each entry is **active** or **locked**.

An admin account is active on a protected host when all of these hold:

1. It is in `admin_accounts`.
2. **Its owner is active**, as [C2, "Ownership"](C2-signed-envelopes.md#ownership)
   reads it from the bundle.
3. It is not held on this host (below).
4. It has a **source** on this host: it is in `standing_admins` of one of the host's
   tags, or a ticket for it is being honoured on this host
   ([C2, "Approval ticket"](C2-signed-envelopes.md#approval-ticket)).
5. The host meets condition 8 of "Host safety conditions": Tailscale's own SSH server
   is off.

Otherwise it is locked: same name and UID, `nologin` shell, no keys, no sudo rule. When
an active account becomes locked, its sessions and processes are ended (R14).

On a host that has just become admin-only, one more thing must be true first: the
teardown of the normal accounts it used to serve has finished (R6).

**The hold.** A host records a hold on an admin account when it commits a bundle that
shows the account's owner as not active. The hold is numbered with that snapshot's
`policy_serial`, and a hold the host already has is raised to that number. The account
is **held** while the hold's number is at least its `since`: it is locked whatever the
outer payload says, and no ticket for it is honoured. A hold ends in one way only: the
host commits a snapshot in which the account's `since` is higher than the hold's
number. If that same bundle still shows the owner as not active, a new hold is recorded
at once. A hold has no time limit. A skip under R9 locks an account while it lasts and
records no hold. Its detail is in [C2](C2-signed-envelopes.md#suspended-held-revoked),
and what a hold ensures is in
[security-model.md](security-model.md#suspended-held-revoked).

## The window

While an account is active, its keys are accepted and its sudo rule works until one
deadline, **W**:

- For a standing entry: `issued_at + ttl.privileged`, taken from the checkpoint. A
  newer bundle replaces it with its own. That is normally later. It is earlier if the
  newer bundle has an older `issued_at`, or if a new head shortened the TTL.
- For a ticket: the earlier of the ticket's `expires_at` and the bundle's
  `issued_at + ttl.privileged`. The ticket's own `issued_at` plays no part in W.
- With several sources: the latest of these.

The keys file carries W for the account
([C4](C4-login-path-files.md#the-keys-files)), and the sudo rule is
`<name> ALL=(ALL:ALL) NOTAFTER=<W minus one second> NOPASSWD: ALL`. Both stop at W
without the agent.

Example. `ttl.privileged` is 24 hours. Sarah's ticket runs from 09:30:00Z to 13:30:00Z
on 2026-12-17 and names `tag:inference`. The bundle issued at 09:35:00Z reaches `inf-1`.

- `sarah-admin` becomes active on `inf-1`. W is 13:30:00Z, the earlier of 13:30:00Z and
  09:35:00Z the next day. Her sudo rule says `NOTAFTER=20261217132959Z`.
- At 13:30:00Z the key lookup stops returning her admin keys and sudo refuses her. Her
  only source has ended, which is a loss by policy: the agent locks the entry and ends
  the account's sessions and processes.
- If the agent is stopped at 13:30:00Z, her keys and her sudo rule still stop working.
  Her open session stays until the agent runs again, but it cannot start a new sudo
  command. When the agent runs again it tears the account down before it honours any
  newer ticket for her (R14).

Example of a lapse. `tim-admin` is a standing admin on `gpu-3`. No bundle arrives for
24 hours. His keys and sudo rule pass their deadline and stop working. The account is
still active by the four conditions, so nothing is torn down and his open session
stays. When a bundle arrives, the deadline is set from it.

## Fetching

A host fetches the bundle from its bundle location and hands the bytes to C2's
verification. Nothing fetched is trusted before that. Each fetch carries the version
the host read last, and a location that still holds that version answers "not
modified".

**A bundle repository read over SSH** (the bundle location `github:OWNER/REPO`, with an
optional `/PATH` to the bundle file, `bundle.json` by default, and `@BRANCH`, the
default branch when absent):

1. The host signs in with its fetch key, the `fetch_key` of its entry
   ([C1](C1-policy-repo.md#machinesenrolledyaml)). The private half never leaves the
   host. A server that refuses the key is a failed fetch.
2. The server must present one of the host keys built into the agent. Nothing is
   trusted on first use and no `known_hosts` file is read. A new server host key needs
   a new agent.
3. The host tries the service's SSH address on port 22 first, and a second address of
   the same service on port 443 when the connection or the SSH handshake with the first
   fails. A refusal of the key is not retried there. Both addresses must present the
   same built-in host keys.
4. The version is the commit the branch names. When it is the commit read last, the
   fetch is "not modified" and nothing more is read.
5. Else the host fetches that one commit with no history and reads the bundle file
   from its tree.
6. **Bounds.** At most the bundle limit plus 8 MiB is read from the server. A pack
   holds at most 10,000 objects; no object, whole or as a delta, is larger than the
   bundle limit; all objects together take at most the bundle limit plus 16 MiB once
   inflated; a chain of deltas is at most 500 long. By default a host waits 20 seconds
   to connect to one address, 30 seconds for its SSH handshake, and 5 minutes for the
   whole fetch. A fetch past a bound fails. The bundle limit is the one on
   `bundle.json` in [C2, "Limits"](C2-signed-envelopes.md#limits).

A failed fetch changes nothing: the host keeps its checkpoint and tries again at the
next tick.

## Reconcile

**Withdrawals are owed, grants are recomputed.** A host never stores a plan of grants
and never carries one out later. On every reconcile it works out afresh what should be
granted, and it carries out what it owes first.

A reconcile runs on every start, on every tick and after every commit. A fetch that
says "not modified", and a download that stops at step 2 of C2, never skip one. A
failure never rolls the checkpoint back.

### What the host remembers

All of these are durable. [C5](C5-agent-state.md) defines how they are stored.

| What | Why | When it is dropped |
| :-- | :-- | :-- |
| **Checkpoint:** the newest bundle accepted, whole, and what the host took from it: the pinned head, `epoch`, `serial`, `issued_at`, the payload's hash, `policy_serial`, the snapshot's hash and `signed_at` | Every reconcile resolves from it. The snapshot's hash is where the lineage check of the next bundle starts: a new snapshot must be this one or built on it ([C2](C2-signed-envelopes.md#how-a-host-verifies-a-bundle), step 8) | Replaced at a commit, and only there. It never goes back. |
| **Time floor:** the highest `issued_at` accepted | `now` | Never lowered. A wrong floor is cured by enrolling again. |
| **Bindings:** account name and UID, group name and GID, UID and sub-ID block, for everything the host has committed to serve | R9 | Never by a bundle, an epoch change or a removal. An operator clears one ([C5, "Clearing a binding"](C5-agent-state.md#clearing-a-binding)). All of them when the host is enrolled again. |
| **Holds:** an account and a number | "Active or locked" | When the host commits a snapshot whose `since` for the account is higher than the number. All of them when the host is enrolled again. |
| **Revoked tickets:** every `approval_id` whose revocation the host accepted | A later snapshot that leaves a revocation out cannot bring the ticket back (R12) | When the host commits a bundle with a later admins record, under which the ticket no longer verifies. |
| **Retired bundle keys,** by `id` and by `ed25519` | A record that lists one fails ([C2, "Admins chain"](C2-signed-envelopes.md#admins-chain)) | Never. |
| **The kind** the host was enrolled with | R5 | When the host is enrolled again. It is then given a kind again. |
| **Owed teardowns:** the teardown events (R14) that are not finished | A teardown survives restarts and newer bundles | When the teardown has finished, or when the host is enrolled again. |
| **In place:** which accounts the host serves, which keys are in its keys file, which group memberships it wrote, managed and local, which sub-ID blocks it wrote, which secrets it has delivered and to which readers, which admin dotfiles it installed, with the mode and hash it wrote, which NFS exports and mounts it keeps and whether it installed or started the NFS server or opened the firewall, and when each active admin account's sources end | The clash rule (R9), take-away mode, R14 item 3 | An item is cleared when its thing has been withdrawn. |
| **Services:** for each secret handed to services, the value last written and when, and each unit's drop-in, when it took effect, and the restarts owed or tried ("Services") | Stale units, restarts once and only once | A drop-in's item when the drop-in is removed and no restart is owed; an owed restart when it is done. |

**At the commit** (step 12 of C2), in one atomic, durable step:

1. The candidate becomes the checkpoint, and the floor is raised to its `issued_at` if
   that is higher.
2. The bindings, revocations, holds and retired keys it brings are added.
3. The teardown events (R14) that the bundle creates, compared with the checkpoint it
   replaces, are added to the owed teardowns.
4. For each admin account the host has recorded as active: if the recorded end of its
   sources is at or before `now`, a teardown is added to the owed teardowns. Then the
   record is rewritten from the new checkpoint. `now` is read here after item 1 has
   raised the floor.

Example of item 4. `sarah-admin` is active on `inf-1` through a ticket that ends at
13:30, and the agent is stopped at 13:00. At 14:00 it starts and commits a bundle that
makes her a standing admin, before any reconcile has run. Her recorded sources ended
at 13:30, so the commit records a teardown, and the session she left open is ended
before the standing entry is honoured.

### Order within a reconcile

1. Read the time floor, from disk after a restart, and compute `now`.
2. Resolve again from the checkpoint, `now` and the host's own facts. Nothing is taken
   from an earlier resolution.
3. Record as owed every teardown event that time or the host's facts have created
   since the last completed reconcile: a ticket that expired, an admin account whose
   recorded sources have ended (R14), a clash that appeared.
4. Carry out every withdrawal of the new resolution, and then every owed teardown.
   Withdrawals that do not depend on each other continue when one fails. The one that
   failed stays owed and is reported.
5. Carry out the grants of the new resolution, as far as take-away mode allows. A
   grant that depends on a withdrawal waits until that withdrawal has finished: no
   admin account becomes active on a newly admin-only host before the normal accounts
   are gone (R6), and no newer source is honoured before an owed teardown of the
   account is done (R14).
6. Record that the reconcile completed.

Each action touches its record in a fixed order. A grant: the item is entered in the
in-place record, the thing is written, the item is marked done. A withdrawal: the item
stops saying "in place", the thing is removed, the item is cleared. A teardown: the
account's sessions and processes are ended, and then the owed entry is cleared. Two
orders are fixed:

- **Withdraw before ending sessions.** If sessions were ended first, a session that
  starts before the withdrawal keeps the capability.
- **A record stops saying "in place" before the thing is removed.** Otherwise a crash
  between the two leaves a record of something that is gone, and a stale checkpoint
  puts it back.

After a crash, an item that is entered and not marked done counts as the agent's own
for the clash rule (R9), and as not in place for take-away mode. Example: the agent
enters "`sarah` in `docker`", writes `/etc/group` and crashes before it marks the item
done. On restart the membership it finds is its own, and no clash.

A newer bundle that arrives while work is unfinished replaces the checkpoint. The
teardowns owed from earlier checkpoints stay owed, whatever arrives later.

### Take-away mode

A checkpoint's grants are honoured only inside their windows. A grant with the
privileged window is not made once `now` has reached `issued_at + ttl.privileged`.

In **take-away mode** the agent goes further: it withdraws what has ended or is no
longer granted by its checkpoint, and it grants nothing. A reconcile adds nothing that
the host does not already have in place:

- no account that it did not serve;
- no group membership, managed or local, that it had not written;
- no key that was not in its keys file;
- no secret that it had not delivered, and no wider set of readers for one it had. If
  the reader group of a delivered secret changed, the old group loses it and the new
  one does not get it, so it is delivered root-only;
- no shared folder made or changed;
- no per-person limit written, changed or removed.

It still carries out every withdrawal and every owed teardown, and it removes whatever
has passed its deadline by `now`. What is already in place stays as "What ends each
thing" says. A secret the host had delivered stays delivered, with the value in the
checkpoint, and is delivered again after a reboot.

Two things put the agent in take-away mode, and nothing else does:

1. **A stale checkpoint:** `now` has reached `issued_at + ttl.login`. It ends when a
   fresh bundle is committed.
2. **A clock fault** ("Clock fault"), which withdraws more.

Example: `ttl.login` is 7 days. A bundle with a higher `serial` reaches `gpu-3` ten
days after its `issued_at`. It removes `priya`, gives `ml-research` a new secret and
adds `tim` to `ml-research`. The host commits it, because a bundle is never rejected
for being old. `priya` is locked and torn down. The secret is not delivered and `tim`
is not added on this host. Both happen when a fresh bundle arrives.

## Time

### `now` and the time floor

- The **time floor** is the highest `issued_at` of any bundle the host has accepted.
  It is stored durably, it is raised only at a commit, and it never goes down. After a
  restart it is read back before anything is granted. No clock moves it: not the
  monotonic clock, and never the wall clock.
- **`now` is the later of the wall clock and the time floor.** Every time check the
  agent makes uses `now`, except two in C2 that say so. A candidate's `issued_at`
  (step 7) and a head's `created_at` (step 3) are compared with the wall clock, so
  that a run of future-dated bundles cannot walk the floor forward.
- **`now` can move back. The floor cannot.** If the wall clock was ahead and is then
  corrected, `now` falls back to the corrected time, or to the floor if that is later.
  A deadline that looked passed can become current again, and that is correct when the
  earlier reading was wrong. What the agent did while the clock was ahead is not
  undone: sessions it ended stay ended.
- **Nothing is forgotten on a clock's word.** A revoked ticket is remembered until
  the host commits a later admins record, and holds are never dropped by time.
- sudo and the key lookup do not know the floor. They compare with the wall clock.
- **A host whose wall clock is more than 300 seconds slow accepts no fresh bundle:**
  step 7 refuses each one as dated ahead. No removal reaches the host until its clock
  is corrected. What it holds still ends, late by the clock's error. The agent
  reports every bundle it refuses for its date.
- **There is no reset command.** A host whose floor is wrong is enrolled again
  ([C2, "Where trust starts"](C2-signed-envelopes.md#where-trust-starts)). Enrollment
  starts from an anchor and a fresh bundle. A host that enrolls again remembers nothing:
  it has the revocations that the current snapshot carries, which are all of them as
  long as the rules of C1 were kept when it was signed. It has no holds, no bindings
  and no owed teardowns, and it is given its kind again
  ([L1](security-model.md#limits)).

**A wrong clock**, in three lines. A wall clock that is ahead fails closed: every
deadline passes early, and `now` moves back when the clock is corrected. A wall clock
that is behind the floor leaves the agent's own checks on the floor, while sudo and the
key lookup run late by the difference; past 600 seconds it is a clock fault. A wall
clock that is behind while the floor is no later cannot be seen from the host. What
each of these costs is stated once, in [security-model.md](security-model.md#limits).

### Clock fault

A **clock fault** is a wall clock that is more than 600 seconds behind the floor.
While it lasts the agent is in take-away mode, and it also withdraws everything it
wrote that ends at a deadline:

- every sudo rule;
- every key in its keys file, of normal and of admin accounts;
- every membership of a local group.

It reports the fault. The reason is that the host knows its clock is wrong and not by
how much. sudo and the key lookup read that clock and would let a deadline run on,
and by `now`, which is the floor, nothing has passed its deadline.

A clock fault is a lapse: no session is ended, and delivered secrets stay. It ends by
itself when the wall clock is no longer more than 600 seconds behind the floor,
because no clock moves the floor. The next reconcile then writes again what the
checkpoint still grants.

Example: `gpu-3` restarts with its clock at the year 2000. Its floor is last week's
bundle. Nobody can open a new SSH session as a managed account and no sudo rule
exists, until the clock is corrected. Sessions that were open go on.

### Deadlines

Every deadline is an instant that is itself not included: something is valid while
`now` is earlier than its deadline. sudo's `NOTAFTER` includes the second it names, so
a sudo rule is written with the deadline minus one second. Example: a deadline of
1797514200 (13:30:00Z) is written `NOTAFTER=20261217132959Z`.

| Deadline | Value | Reaching it is |
| :-- | :-- | :-- |
| Logins of normal accounts; allowed local groups on protected hosts | `issued_at + ttl.login` | a lapse |
| Admin accounts' keys and sudo; sudo and local groups on delegated hosts | `issued_at + ttl.privileged`; for an admin account, W ("The window") | a lapse when the freshness window is what ended. When W was a ticket's `expires_at`, see the ticket row. |
| Adding anything from a checkpoint | `issued_at + ttl.login` ("Take-away mode") | a lapse |
| A ticket | its `expires_at`; it starts at its `issued_at` | a loss by policy, if it was the account's last source |
| A bundle key | its `not_after` | the end of new bundles under that key; the checkpoint is unaffected |

`issued_at` is that of the checkpoint. A TTL is the head's value, or the host's local
value if that is shorter. A bundle accepted just before its key expires is honoured for
its full windows.

### Lapse and loss

A grant ends in one of two ways, and they are handled differently.

- **Loss by policy.** An accepted bundle no longer grants it, or a time that admins
  signed has passed (a ticket's `expires_at`). The agent withdraws it, and where R14
  says so it ends the account's sessions and processes.
- **Lapse.** The freshness window of the checkpoint has passed for it, or there is a
  clock fault. The agent withdraws the rule, the membership or the key, so that no new
  session gets it. It ends no session and no process.

A lapse followed by a fresh bundle that still grants the thing ends nothing: the rule
or membership is written again. A lapse followed by a bundle that no longer grants it
becomes a loss by policy, and R14 applies then.

What an open session keeps through a lapse is in
[security-model.md](security-model.md#limits).

### What ends each thing

| Capability | Ends | With the agent stopped |
| :-- | :-- | :-- |
| A new SSH login to a normal account | At its deadline: the key lookup compares the deadline in the keys file with the wall clock. Sooner when an accepted bundle removes the key, the login or the account, and during a clock fault. | The deadline still holds. A removal needs the agent. |
| A new SSH login to an admin account | At W, the same way. Sooner when the account is locked, and during a clock fault. | W still holds. |
| A new sudo command | At the rule's `NOTAFTER`, enforced by classic sudo. Sooner when the agent removes the rule. | `NOTAFTER` still holds. |
| An open session of an admin account | When the account stops being active on the host, or one of its keys is removed: the agent ends its sessions and processes (R14). Not on a lapse. | Not ended. It can start no new sudo after W. |
| A root process started with sudo | Never by a deadline. Teardown ends the ones still inside the account's sessions. One that left the session survives. | Not ended. |
| An open session of a normal account | On a loss by policy: the account is removed, loses the login on this host, or loses a sensitive capability there (R14). Not when a key is removed, and not on a lapse. | Not ended. |
| A group held by a running process | The kernel keeps it until the process exits. R14 ends the processes when a sensitive group is lost by policy, and the rule under "Delivery to a reader group" ends them before a reader group gets a secret. For any other group nothing does. | Not ended. |
| Membership of a local group | On a loss by policy: the agent removes it and ends the account's sessions (R14). On a lapse (`issued_at + ttl.privileged` on a delegated host, `issued_at + ttl.login` on a protected one): the agent removes it from the group file, and processes that hold the group keep it. | Not ended. It has no deadline of its own. |
| A delivered secret | When an accepted bundle withdraws it, when it fails a delivery rule, or when the host leaves the signed host list. It has no clock deadline. After a reboot the agent delivers it again from the checkpoint. While bundles are withheld it stays, with no limit. | Stays until a reboot. |
| A service's copy of a secret | When the service stops. On a withdrawal of the secret, or of the unit from its `services`, the agent restarts a running unit ("Services"). A new value reaches it only by a restart: the agent's with `restart: auto`, otherwise a person's. | Kept while the unit runs. |
| Sub-ID mappings of running containers | When those processes exit. Teardown ends the ones in the account's sessions. | Not ended. |
| cron, `at`, timers and linger of a locked account | Teardown (R14). | Not ended. |

Sudo rules are written only while the host's active `sudo` is classic sudo. On any
other implementation the agent writes none and removes the ones it wrote. Where
`update-alternatives` makes `sudo` another implementation, as sudo-rs on Ubuntu 26.04,
enrollment switches it to classic sudo, installed from the host's package sources if it
is missing. It switches only after classic sudo's `visudo -c` has passed the host's
sudo rules, and only if classic sudo grants something to every local account that the
other grants something to; otherwise it changes nothing and says why. Unenrolling puts
back what enrollment changed.

## Rules a host applies

- **R1. The outer layer only takes away from the signed layer, with two things to
  know.** Leaving out or removing an account, a key, a ticket or a secret in the outer
  payload removes it on hosts. Nothing in the outer payload adds a host, a tag, an
  admin account, a key for one, a source for one, or a reader group for a root-only
  secret. The two things to know: showing an owner as active again ends a suspension
  on every host that has no hold for the account, and putting back a ticket that was
  left out, and never revoked, makes it count again. Neither adds anything admins did
  not sign. Both undo a removal that only the unsigned layer had made.
- **R2. One source per account.** A name ending in `-admin` and an ID in 25000-39999
  come only from the snapshot. Every other account, and every group with a GID in
  40100-59999, comes only from the outer payload. A bundle that breaks this is rejected
  (step 10 of C2). Private groups and `bunkhouse-people` come from neither layer: the
  host derives them from the accounts it serves.
- **R3. On a protected host, root only through an active admin account.** The agent
  never writes a sudo rule for a normal account there. No managed account, normal or
  admin, on any host has a UID or a primary GID below 10000. A local group has a GID
  below 10000, and on a protected host a normal account gets one only as a
  supplementary group and only through the allowed list: a tag of the host lists the
  account for that group in the outer payload, and the same tag lists the group in its
  signed `allowed_local_groups`. This is decided by the host's signed tags and nothing
  else. The group must also pass the host's own checks before anyone is added to it:
  1. it exists in the host's local files;
  2. its GID is not 0;
  3. no other local group name has the same GID, and the GID is not that of a refused
     local group;
  4. no sudo rule on the host names it.

  If one check fails, nobody is added to that group on this host and it is reported.
  A local group that does not exist on a host is never created. An admin account
  never gets a local group. How the checks are made is under "Host safety conditions".
- **R4. An owned account needs an active owner and no hold**, as under "Active or
  locked". In v1.0 the owned accounts are the admin accounts.
- **R5. Tags and kinds come only from the snapshot, and a machine keeps its kind.** A
  host looks for the entry in `hosts` whose `host_key` is its own. A host that is not
  in `hosts` manages nothing. If it managed something before, it withdraws all of it:
  every sudo rule, key and secret is removed and every account becomes a locked entry
  and is torn down. Doing nothing is not allowed. The host's kind is the one it was
  enrolled with, recorded before its first snapshot
  ([C2, "Where trust starts"](C2-signed-envelopes.md#where-trust-starts), Enrollment,
  step 4). A snapshot that lists the host under the other kind, its first snapshot
  included, makes it withdraw everything in the same way and report it. It never
  operates under the other kind.
- **R6. An admin-only host serves no normal account**, active or locked. Nothing from
  the outer payload's `accounts`, `groups` or `tags` reaches its account tables. It
  reads `accounts` only to see whether each admin account's owner is active. When a
  host that served normal accounts becomes admin-only, that is a teardown event for
  every one of them (R14): their sessions, processes, scheduled work, keys, group
  memberships, sub-ID assignments and secret links are removed. No admin account
  becomes active there until that teardown has finished. If it cannot finish, the host
  stays without admin accounts and reports it. No re-enrollment is needed.
- **R7. A delegated host follows the outer payload** for sudo and local groups, has no
  admin accounts, and honours no ticket.
- **R8. Secrets follow the snapshot and must carry its scope**, and a reader group
  gets one only after the delivery rule, all as under "Secrets on a host".
- **R9. IDs and bindings.**
  - Any managed UID, GID or sub-ID block outside its range rejects the bundle.
  - The host keeps a table of every binding it has committed to serve: account name and
    UID, group name and GID, UID and sub-ID block. Entries are added at step 12 for
    everything the host will serve and are never removed by a bundle, an epoch change
    or a removal. An entry contradicts the table when a recorded name has another ID, a
    recorded ID has another name, a recorded UID has another block, or a recorded block
    has another UID. A contradicting entry is skipped and reported in
    `bunkhouse status`; the rest of the bundle applies.
  - **A clash is one more reason to skip.** A managed account or group clashes when a
    local account or group, from the host's files or any other NSS source, has its
    name or its ID. It also clashes when a local group already lists the managed
    account's name as a member, other than a membership the agent wrote. Example:
    `/etc/group` has `docker:x:999:alice`, left over from a deleted local user. A
    managed `alice` would inherit `docker` with nothing written by Bunkhouse, so
    `alice` is skipped on that host. This covers admin account names as well. How
    names and group files are compared is under "Host safety conditions".
  - **What a skip means.** The decision is made once, in the core. A skipped entry is
    treated as absent from the bundle on this host:
    1. Nothing is installed for it: no keys, sudo rule, group membership, sub-IDs,
       home or secret links, and no teardown by name, which could hit a local account.
    2. Whatever the host had installed earlier for that name, and for that ID, is
       withdrawn as for an account that left the bundle. The identity the host has a
       binding for keeps its locked entry and is torn down (R14). The exception is an
       identity whose name or ID a local account has taken: see "A local account that
       collides".
    3. A skipped group gives no membership, and a secret whose reader group was
       skipped is delivered root-only ("Readers").
    4. A skipped owner is not active on this host ("Active or locked").
  - Example of an identity that was being served: `sarah` (10042) has sudo on `dev-1`.
    A bundle lists `sarah` with UID 10050. That contradicts the binding, so the entry
    is skipped. `dev-1` removes her keys and her sudo rule, locks the entry `sarah`
    (10042) and ends her sessions. It does not leave the old grants in place.
  - On an admin-only host no normal account is served, so no binding is recorded for
    one, and this rule applies to admin accounts only.
  - A new host starts with an empty table. It cannot tell whether the first bindings it
    sees match files that were already on its disks. What planted bindings cost is in
    [security-model.md](security-model.md#limits).
- **R10. Counters only go up.** `serial` within an epoch; `epoch` and the admins
  `version` always. The same number with different bytes is rejected. A new snapshot
  is the held one or built on it (C2, step 8), so `policy_serial` goes up by exactly
  one for each link. A snapshot that is neither is rejected, and reported as a policy
  fork, or as being behind the lineage when the bundle does not reach back far
  enough. A host that holds a never-accepted snapshot therefore refuses the accepted
  line, whatever its number, until it is enrolled again.
- **R11. Deadlines, lapse and loss**, as under "Time", and take-away mode.
- **R12. Tickets**, as under
  [C2, "Approval ticket"](C2-signed-envelopes.md#approval-ticket). A host remembers a
  revoked ID until it commits a bundle with a later admins record.
- **R13. Policy keys only, and logins fail closed.** An account's accepted keys are
  exactly: for a normal account, its `keys`; for an admin account, its `keys` in the
  snapshot. A key in the account's own `authorized_keys` file is never accepted. A
  locked entry has no accepted keys, so it gets no session, no forwarding and no SFTP.
  A managed account authenticates over SSH only with policy keys, and by no other
  method: no certificate, no password, no keyboard-interactive and no host-based
  login. sshd decides which logins this covers by the login name alone, so a lookup
  that fails cannot switch it off (condition 7 of "Host safety conditions"). The key
  lookup returns no key unless it can confirm that the account resolves and is a
  member of `bunkhouse-people`. So when a lookup fails, the login fails. It never
  falls back to the account's own `authorized_keys`. What the key lookup checks is in
  [C4](C4-login-path-files.md#the-key-lookup).
- **R14. Teardown events.** The agent ends every session and process of an account on a
  host when one of these happens. Each is a loss by policy. Each is recorded as owed
  when it is found, and stays owed until it is done. A teardown is repeated until
  nothing is left.
  1. A normal account becomes removed, is no longer in the bundle, is skipped (R9), or
     loses its login on the host.
  2. A normal account loses, by policy, a **sensitive capability** on the host: sudo, a
     local group, or membership of the reader group of a secret delivered there. It
     may log in again afterwards.
  3. An admin account stops being active on the host: it is suspended, it is held, its
     last source ends (a ticket expires or is revoked, a standing entry is removed),
     it leaves the snapshot, or the host stops being a protected host. If its sources
     ended at any moment since the last completed reconcile, the account is torn down
     before any newer source is honoured, even if a new source has started since.
     Example: one ticket ends at 13:30 and another starts at 14:30 while the agent is
     stopped until 15:00. A session from the first ticket must not live on into the
     second. If the teardown cannot finish, the newer source waits. The commit records
     what this needs ("What the host remembers").
  4. A key is removed from an active admin account's keys.
  5. The host leaves the signed host list, or is listed under the other kind (every
     account).
  6. The host becomes admin-only (every normal account).

  Not teardown events: a lapse, whether the freshness window passed or there is a
  clock fault; a key removed from a normal account; a key added to an admin account.
  No process is ended by a UID that a local account also has ("A local account that
  collides").
- **R15. One way to resolve a host.**
  - For each of the host's signed tags, the host takes the outer `tags` entry of the
    same name. If there is none it uses an empty one: no logins, no sudo, no local
    groups.
  - What the snapshot says about a tag is unaffected by a missing outer entry: its
    kind, `admin_only`, `standing_admins` and `allowed_local_groups` all stand.
    Example: a bundle leaves out the entry for `tag:inference`. `tim-admin` is still a
    standing admin on `inf-1`.
  - What the tags grant adds up. Restrictions combine the strict way: the host is
    admin-only if any tag is.
  - **No login, nothing else.** A normal account gets keys, sudo, local groups,
    sub-IDs, a home, the session hook and secret links on a host only if it is in
    `login` of one of the host's tags. An account that is listed under `sudo` or in a
    local group and in no `login` list gets nothing there. In full, for an active
    normal account in no `login` list of the host's tags:

    | | Bound on the host | Not bound |
    | :-- | :-- | :-- |
    | Account table | a locked entry, as for a skip (R9) | no entry |
    | Managed groups | none | none |
    | Local groups, sudo, keys, sub-IDs, home, session hook | none | none |
    | Secrets | reads none: it is no reader, and gets no links | reads none |
- **R16. An admin account's home gets only signed files**, verified as a set before
  any is written, as under "Admin dotfiles on a host". Installing them never decides
  access.

## Secrets on a host

The encrypted document and its `scope` are defined in
[C2, "Secrets"](C2-signed-envelopes.md#secrets). The host's part:

- **Before each delivery the agent checks the scope.** It computes the secret's scope
  from the snapshot in its checkpoint and compares it with the `scope` inside the
  decrypted document. "Each delivery" includes a new value, a changed reader group and
  a delivery again after a reboot.
- A secret that fails this, or any other delivery rule of C2, is not delivered. Any
  copy delivered earlier is removed, and the failure is reported with its reason.
- Which secrets a stolen bundle key cannot reach is stated in
  [security-model.md](security-model.md#the-attackers).

### Delivery to a reader group

Only current readers may read a group secret. A **reader** of a secret on a host is an
active account that the checkpoint lists in the secret's reader group and that may log
in on the host (R15). A process keeps its groups after its user has left a group, and
holding the group's GID is enough to read a file the group owns. So the rule is about
processes:

- **Before every delivery to a reader group, the agent ends every process on the host
  that holds the group's GID in any of its credentials and does not belong to a
  reader.** The credentials are the real, effective, saved and filesystem group IDs
  and the supplementary groups. "Every delivery" means the first delivery of a secret
  to that group, an update of its value, and a change of its reader group. Processes
  of root are left alone; root reads the file anyway.
- Example: `priya` leaves `engineering` while no secret is readable by it. On `gpu-3`
  the group gave her nothing sensitive, so nothing is torn down there and her open
  session keeps the GID. (On `dev-1` the group gave her sudo, so her sessions there
  are ended under R14.) A week later a new secret gets `engineering` as its reader
  group. Before the agent writes that file on `gpu-3`, it ends the processes of hers
  that still hold the GID.
- **If such a process is still there, nothing new is delivered to the group.** The
  delivery waits, is reported and is tried again at the next reconcile.
- What this rule cannot stop, a prepared set-group-ID file among other things, is in
  [security-model.md](security-model.md#limits).

### Readers

- `readers: root`: the file is readable by root only, on every host that gets it.
- `readers: group`: the file is readable by the named group. The group's GID must match
  a group of that name in the outer payload; if it does not, the secret is delivered
  root-only and the mismatch is reported. Who is in the group follows the outer payload.
- A secret goes to a reader group only if that group resolved on the host. If the group
  was skipped under R9, the secret is delivered root-only and that is reported, as for
  a GID mismatch.
- On an admin-only host there are no normal accounts, so every secret is in effect
  root-only there.
- `env_var` and `home_link` are set up for normal accounts only, and only for accounts
  that may log in on the host (R15).
- A secret whose tags are of both kinds reaches delegated machines, where root follows
  the unsigned layer whatever its `readers` says.
- A third value of `readers`, `signed`, is reserved for signed reader lists after v1.0.
  Until it is defined, a snapshot that uses it is rejected.

### Services

A secret's entry may list `services` and `restart` (C1). Both are signed, and neither
is part of the scope. A root-only secret may list services. The default `restart` is
`manual`.

**The hand-off.** For each unit that a delivered secret lists, the agent writes a
runtime drop-in, owned by root with mode 0644:

    /run/systemd/system/<unit>.d/bunkhouse-secret-<name>.conf

    [Service]
    LoadCredential=<name>:/run/bunkhouse/secrets/<name>
    ExecStartPre=/usr/bin/test -f %d/<name>

systemd copies the file into the unit's credentials when the unit starts, and the
service reads it at `$CREDENTIALS_DIRECTORY/<name>`. This works for a unit that runs as
root, one with `User=` and one with `DynamicUser=yes`. The `ExecStartPre` line makes a
start fail where systemd skips a credential without an error.

- The drop-in is written after the secret's file and removed before it.
- In each of steps 4 and 5 that removed or wrote a drop-in, the agent runs
  `systemctl daemon-reload` once, after the last drop-in of that step.
- A template is listed by its full instance name, such as `worker@gpu0.service`. For
  a bare template name, such as `worker@.service`, the agent writes no drop-in, because
  one would reach every instance, and reports it.
- Only a host where `/run/systemd/system` is a directory gets drop-ins. The agent never
  creates that directory. Elsewhere the secret is delivered, and its units are
  reported as not handed.
- The drop-ins are on `/run`, so a reboot removes them with the secrets' files. The
  agent writes them again when it delivers the secrets again.
- In take-away mode no unit gets a secret it did not have.

**Stale copies.** A unit keeps the copy it took when it started. For each unit the
agent records the moment its copy became current: the later of the moment after the
secret's value was written and the moment after the reload that put the unit's drop-in
in place. A value is new when it differs from the one written before in the same
boot; the same value written again, for other recipients or another reader group, is
not new. A moment is
the boot's ID and the monotonic clock. A unit is **stale** when it is running and it
left the inactive state before that moment (systemd's
`InactiveExitTimestampMonotonic`). It runs on an older value, or on none.

`bunkhouse status`, run as root on the host, lists each secret's units, each as one
of: handed, stale, restart owed, restart failed, failed, lost the secret (restarted
without it), not handed with the reason.
For a stale unit it shows the command that restarts it, `systemctl restart <unit>`.

**Restarts.** The agent never starts a unit. It restarts one only with
`systemctl try-restart <unit>`, which leaves a unit that is not running alone.

- **`restart: manual`.** A new value restarts nothing. The stale units are reported.
- **`restart: auto`.** After the new value is in place and handed, the agent restarts
  each listed unit that is stale, once for that value. A restart that fails, or after
  which the unit is still stale, is reported and not tried again for that value.
- **When a service loses a secret**, the agent restarts it, whatever `restart` says,
  so that it loses its copy. A unit loses a secret when the secret is withdrawn on the
  host for any reason, the host leaving the signed host list and unenrollment
  included, and when the unit leaves the secret's `services`. The agent removes the
  drop-in, and then the secret's file when the secret is withdrawn, reloads, and
  restarts each such unit that is running and left the inactive state before the
  reload. A unit that is not running is not started. A unit that fails to start
  without the credential stays failed, and `bunkhouse status` shows it until it is no
  longer failed. The restart is tried once; one that fails is reported.

These restarts are withdrawals: step 4 of "Order within a reconcile", before any grant.
A secret that fails a delivery rule when it is decrypted in step 5 is taken from its
units there, before any unit is handed a secret. The hand-off, its reload and the
restarts of `restart: auto` are grants in step 5, after the secrets' files.

**Records.** The in-place record holds, for each secret handed to services, an
identifier of the value last written, keyed so that it reveals nothing of the value,
and the moment it was written. For each unit it holds the drop-in's state (entered,
done or withdrawing), the moment the drop-in took effect, and for `restart: auto` the
moment the last restart was for and why it failed. A withdrawal records the unit as
withdrawing before the drop-in is removed, and records the restart as owed, with the
moment after the reload, before any unit is restarted. The owed restart is cleared
once the unit is not running, or left the inactive state after that moment, or in a
later boot. So a crash:

- between the removal and the reload: the next reconcile removes and reloads again,
  and then restarts;
- between the reload and the restart: the restart is still owed, and is done;
- after the restart and before the record is cleared: the unit started after the
  moment, so it is not restarted again.

An owed restart outlives the secret's own record and newer bundles, until it is done.
A restart of `restart: auto` is recorded after it is made; a crash in between makes no
second restart, because the restarted unit is no longer stale.

Example: `models-deploy-key` lists `model-server.service` with `restart: auto` on
`inf-1`. An admin sets a new value. The next bundle reaches `inf-1`: the agent writes
the file, sees that `model-server.service` has run since before that moment, restarts
it once, and the service reads the new value. Later the entry drops the unit. The
agent removes the drop-in, reloads, and restarts `model-server.service`, which starts
without the credential. If the service needs it, it fails, and `bunkhouse status`
shows it as failed.

### Resealing a root-only secret

`bunkhoused secret reseal NAME --snapshot HASH` writes a new file for a root-only
secret that the host delivers, for a recipient sync
([C1](C1-policy-repo.md#the-sops-profile)).

- **Only root runs it.** It refuses any other user.
- **What it checks.** It refuses unless all of these hold:
  1. `HASH` is the hash of the snapshot in the checkpoint.
  2. That snapshot has a secret `NAME` whose `readers` is `root`, and at least one of
     its tags is a tag of this host.
  3. The checkpoint's outer payload has a file for `NAME` that passes delivery rules
     2 to 4 of [C2](C2-signed-envelopes.md#a-secret-names-its-signed-scope): it obeys
     the SOPS profile, it decrypts with the host's key and its message authentication
     code verifies, and its `scope` equals the scope computed for `NAME` from that
     snapshot.
- **What it writes.** One SOPS file on standard output, built from nothing under C1's
  rules ("How `bunkhouse secret` writes"): a fresh data key, the decrypted `scope` and
  `value`, and fresh wrappings for the expected recipients. It computes them from the
  checkpoint's snapshot alone: the `age_recipient` of every host there that has at
  least one of the secret's tags. `lastmodified` is `now`. It takes no recipient,
  scope or value from its caller.
- It writes nothing on the host and changes no record. The value appears nowhere but
  inside the new file: not on standard error, in a log or in `bunkhouse status`.
- A refusal prints no file, exits with a failure and names the rule that failed.

Example: `models-deploy-key` is root-only on `tag:inference`, delivered on `inf-1`.
`inf-2` is enrolled, and the snapshot that adds it is published and reaches `inf-1`.
`bunkhouse secret sync models-deploy-key` runs the reseal on `inf-1` as `tim-admin`
with the hash of that snapshot. It gets a file for `inf-1` and `inf-2`, and nobody
types the value again.

## Dotfiles of a normal account

A normal account's dotfiles are unsigned and travel in the outer payload: the team
baseline in `dotfiles.files`, and the account's own files in its entry of
`dotfiles.accounts` ([C2, "Outer bundle"](C2-signed-envelopes.md#outer-bundle)).

- They are installed relative to the account's home, and only for a normal account
  that may log in on the host (R15). An admin account and a locked entry get none.
- **Own files after the team baseline.** The account's own files are installed after
  the team baseline. Where both list a path, the account's own file is the one
  installed there.
- **One set of rules for both.** An own file is written, kept and removed under the
  same rules as a team file at the same path. When an own file leaves the list and
  the team baseline lists its path, the path is handled as a team file whose content
  changed. Otherwise it is handled as a team file that left the list.
- **Dotfiles never decide access.** A failure to install them does not keep the
  account from logging in, and a change to them is not a teardown event.

Example: the team baseline has `.bashrc` and `.vimrc`, and `sarah`'s own files have
`.vimrc`. On `gpu-3` she gets the team's `.bashrc` and her own `.vimrc`. When her
`.vimrc` leaves `people/dotfiles/sarah/`, the team's `.vimrc` is due at that path, as
when the team changes a file.

## Admin dotfiles on a host

An admin account's entry in the snapshot may list files for its home, each with a
path, a mode and a hash; the content travels in the outer payload. The format is in
[C2, "Privileged snapshot"](C2-signed-envelopes.md#privileged-snapshot) and
["Outer bundle"](C2-signed-envelopes.md#outer-bundle). A host uses a file only when its
bytes hash to a value that admins signed for that account.

- **Verified as a set.** On a host where the account is active, the agent verifies
  that it has content for every file the entry lists, each with the right hash, before
  it writes any of them. If one is missing it writes none, and reports it.
- **Installed best effort.** The files are written into the account's home with the
  signed modes, owned by the account. Installing is not atomic: a crash or a full disk
  can leave some files written and others not. An install that did not finish is
  retried at each reconcile until it has.
- **Only changed entries are written.** While the account is active, the agent writes
  a listed file only when it has not yet installed that path with the entry's mode
  and hash. A file it has installed that way is left as it is, with any change the
  account made to it. So when the list changes, only the files whose entry changed
  are written.
- Files the agent installed earlier and that the entry no longer lists are removed.
  The agent touches no other file in the home.
- **Replaced edits are kept.** Before the agent replaces or removes a file whose
  content differs from what it last wrote at that path, or that it never wrote, it
  keeps a copy at
  `/var/lib/bunkhouse/admin-dotfiles-replaced/<account>/<serial>/<path>`. `<serial>`
  is the `policy_serial` of the checkpoint's snapshot. The copy is owned by root with
  mode 0600, in directories owned by root with mode 0700, on the machine's own disk.
  A copy already kept at that place is not replaced. The agent reports each kept copy
  in `bunkhouse status`, and the account's next login shows a notice that names it.
  Kept copies stay until root removes them.
- **Dotfiles never decide access.** A failure to verify or install them does not keep
  the account from becoming active, and a change to them is not a teardown event.
- Nothing is fetched and nothing is run to install them. The agent writes bytes. What
  runs later is the account's own shell reading its own files.
- An entry with no files means a bare home. That is the default.

Example: `tim-admin` lists `.bashrc` with hash H. A bundle that carries other bytes
under H is rejected (C2). A bundle that carries no content for H is accepted: the agent
writes none of `tim-admin`'s files from it and reports that, and the account is active
all the same.

Example of kept edits: under snapshot 20, `inf-1` installed `tim-admin`'s `.bashrc`
and `.inputrc`, and Tim then edited his `.bashrc` there. Snapshot 21 changes the hash
of `.inputrc` only. The agent writes `.inputrc` and leaves the edited `.bashrc` as it
is. Snapshot 22 changes `.bashrc`. The agent keeps the edited file as
`/var/lib/bunkhouse/admin-dotfiles-replaced/tim-admin/22/.bashrc`, writes the signed
one and reports the copy.

## Working in a home

- **A home is made only where nothing is.** A directory at the path that the
  account's UID owns is taken as its home, as it is. Anything else there, such as a
  home left by an account that had the name under another UID, a file or a link, is
  not used, moved or changed: the account gets no home on that host, and it is
  reported, until root gives it to the account or moves it away. An admin account's
  home in `/var/lib/bunkhouse/admin-homes` is the exception: anything else at its path
  is moved aside, kept for root to look at, and the home is made new.
- **A normal account's home is worked on as the account.** Its team and own dotfiles,
  their backups, its secret links and their removal, and its personal repository run
  all run with the account's UID, GID and groups, never as root.
- **Root writes only in an admin account's home, and stays inside it.** It walks each
  directory from an open handle, follows no link and does not cross onto another file
  system. It writes a new file and renames it over the path, which replaces a link or
  a hard link and never writes through one. It sets owner and mode on the open file. A
  removal removes the name only.
- A write that would leave the home fails and changes nothing, and it is reported.

## Sub-IDs on a host

A normal account that may log in on the host (R15) and has a sub-ID block
([C1](C1-policy-repo.md#names-and-ids)) gets one line for it in `/etc/subuid` and the
same line in `/etc/subgid`: `<name>:<start>:65536`. An admin account and a locked entry
get none.

- **Only the agent's lines change.** The agent's lines are exactly those its in-place
  record names. Every other line is the host's own and stays byte for byte, in its
  place. The agent's lines follow the host's own.
- The agent edits each file under the lock that the shadow tools take on it, writes a
  new file with the old one's owner and mode, and renames it over the old one.
- A block that a local range overlaps is not written, and is reported (condition 1).
  The account is served without it. A block that contradicts a binding skips the
  account (R9).
- A block has no deadline. Take-away mode adds none, and a lapse or a clock fault
  removes none. It is removed when the account loses its login on the host, by policy
  or by a skip, and when the host withdraws everything. Unenrolling removes every line
  the agent wrote.
- What a running container keeps of its mappings is under "What ends each thing".

Example: `/etc/subuid` holds `lou:100000:65536`. `sarah` (10042, block 1881800704) may
log in on `gpu-3`, so the file becomes `lou:100000:65536` followed by
`sarah:1881800704:65536`. When she leaves, the second line goes and the first is as it
was.

## Shared folders

A tag's `shared_folders` (C1) names folders on each of its hosts that a managed group
owns and works in. They come from the snapshot on a protected tag and from the outer
payload on a delegated one, like the rest of the tag.

The host keeps a folder like this:

- **Owner root, group the managed group, mode 2770.** The setgid bit makes what is
  made inside belong to the group.
- **A default POSIX ACL** of `user::rwx`, `group::rwx` and `other::---`, so that files
  and directories made inside are writable by the group whatever the umask of the
  person who made them. With `read_only_for`, both the folder's ACL and its default ACL
  add `r-x` for that group, with a mask of `rwx`, so that group reads and does not
  write. Anyone else cannot enter.
- **Only the folder itself.** The agent sets the owner, mode and ACLs of the folder
  when they differ, and never anything inside it. It never deletes anything.
- **Made only where it is meant to be.** The agent opens each directory of the path
  one name at a time and follows no symbolic link: a link anywhere on the path leaves
  the folder alone. It makes the folder's own last name when it is missing, and never
  a missing directory above it. With `needs_mount`, nothing is made or changed until
  that path is a mount point. A folder left alone is reported at every reconcile; it is
  not a failure.
- **Writable to the agent under the five roots.** The agent's service may write under
  `/data`, `/srv`, `/scratch`, `/shared` and `/mnt`, the roots C1 allows, and may set
  the setgid bit. A root made after the service started stays read-only to it until
  the service starts again: until then a folder under it is not made or changed, and
  the reconcile fails.
- **Kept only when its group is served here.** The group must be served on the host
  with the GID the outer payload gives it, and on a protected tag that GID must be the
  one the snapshot signed. Otherwise the folder is left alone and reported. A
  `read_only_for` group that is not served so is left out of the ACLs.
- **Two tags of one host.** Two tags that name one path with different entries, or a
  path inside another's, keep neither, and the host reports it.
- **Take-away mode and admin-only hosts** keep no folder: nothing is made or changed,
  and the host reports it.
- **Removing a folder from the policy** stops its management. The folder and its files
  are left as they are, and so is everything when the host unenrolls.

What the agent does is the same on every host of the tag, so a folder on storage that
several hosts mount is set the same way by each. On an export of Bunkhouse's own, a
folder is kept by the host that exports it, at the path there ("NFS exports and
mounts").

Example: `tag:gpu` shares `/data/ml-research` with `group:ml-research`, `needs_mount:
/data`. On `gpu-3`, where `/data` is a mounted disk, the agent makes
`/data/ml-research` owned by `root:ml-research`, mode 2770, with the default ACL.
`priya` makes `results.csv` there with umask 022, and it is `-rw-rw----`, so `sarah`
can change it. On `gpu-4`, whose disk did not mount, `/data` is a directory on the root
disk, so the agent makes nothing there and reports it.

## NFS exports and mounts

A tag's `nfs_exports` and `nfs_mounts` (C1) make one host a file server for others.
They come from the snapshot on a protected tag and from the outer payload on a
delegated one, like the rest of the tag.

What the agent may change for NFS, and nothing else:

| | |
| :-- | :-- |
| Install | The server package, on the host that exports: `nfs-kernel-server` on Debian and Ubuntu, `nfs-utils` on the RHEL family. The client package, on a host that mounts: `nfs-common`, or `nfs-utils`. From the host's own package sources. Never removed. |
| Write | `/etc/exports.d/bunkhouse.exports`, `/etc/nfs.conf.d/bunkhouse.conf`, and for each mount `<name>.mount` and `<name>.automount` in `/etc/systemd/system`, where `<name>` is the mount's path as `systemd-escape --path` writes it. Each file starts with `# Written by bunkhoused`. |
| Enable and start | `nfs-server.service`, and each mount's `.automount`. |
| Open | firewalld's `nfs` service in the default zone, at run time and permanently. |
| Run | `exportfs -ra` and `systemctl daemon-reload`. |
| Ask | `tailscale status --json`, for the tailnet addresses below. It changes nothing. |

**Who an export is open to.** An export with `network` is open to those networks. An
export without is open to the tailnet addresses of the hosts that mount it, each as a
network of its own (`/32` or `/128`), never the whole tailnet. "The hosts that mount
it" are those that carry a tag of the export's kind whose `nfs_mounts` name it. The
host that exports finds each one at every reconcile among the peers `tailscale status
--json` lists: the peer whose MagicDNS name starts with the name the host was
enrolled under, or whose own host name is that name, case aside; of two or more, the
one online, or else the one whose MagicDNS name starts with it, and none if that
leaves more than one. So a
host that joins or leaves the tailnet is let in or shut out at the next reconcile. A
host it does not find is left out and reported; an export left with no network is not
exported and is reported, and so is every export without `network` on a host that is
not on a tailnet. While `tailscale status` fails with tailscaled running, an export
that is in place stays open to what it was, and that is reported.

**The host that exports** is the one host of the tag. It:

- installs the server package when it is missing, recording first that the server is
  its own, which Debian's and Ubuntu's package enables and starts;
- writes the exports file, a line per export with each network as
  `<network>(rw,sync,root_squash,no_subtree_check,sec=sys)`, and leaves `/etc/exports`
  and the other files of `/etc/exports.d` alone;
- writes the drop-in: `manage-gids=y` under `[mountd]`, so that the server looks up a
  person's groups itself and every group counts, not the first 16 a client sends; and
  `vers3=n` under `[nfsd]`, so that only NFSv4 is served, unless the host exports
  something of its own, which keeps NFSv3 on and is reported;
- enables and starts `nfs-server.service` when it is not, and records that it did;
  restarts it when the drop-in changes; and runs `exportfs -ra` when the exports file
  changes;
- opens the `nfs` service in firewalld's default zone where firewalld runs and the
  service is not open, and records the zone. Where firewalld does not run, it opens
  nothing and reports that TCP port 2049 must be let in from the export's networks.

A server that was installed, enabled and running before is never the agent's. An
export whose directory is not there is not exported, and is reported. The agent
never makes, changes or deletes the directory or anything in it; a shared folder at the
same path sets its owner and mode ("Shared folders").

**A host that mounts** installs the client package when it is missing, and mounts each
export from the one host of the `from` tag, at:

1. the export's `address`, when it has one;
2. else, when both hosts are on one tailnet and the export either has no `network` or
   has one that holds the mounting host's tailnet address, the server's tailnet
   address: its MagicDNS name when the tailnet has MagicDNS and the host resolves
   the name, or else its first IPv4 tailnet address, or else its first one. The
   server is found among the peers as above;
3. else the name the server was enrolled under. An export without `network` is not
   mounted at all off the tailnet, and that is reported.

While `tailscale status` fails with tailscaled running, a mount that is in place stays
as it is, and that is reported. A mount whose server address changes is withdrawn and
written again. The `.mount` unit has `Type=nfs4` with no minor version,
so the two ends agree on the highest they share, 4.2 first;
`Options=_netdev,nosuid,nodev,hard,sec=sys,retry=0`; and `TimeoutSec=30`. The
`.automount` unit has `TimeoutIdleSec=600` and is wanted by `remote-fs.target`: the
export is mounted when something first opens the path, unmounted after ten minutes
unused, and a server that is down holds up nothing at boot. Opening the path while the
server is down waits up to 30 seconds and fails.

A path that is a mount point already, or that is not an empty directory, is not
mounted over, and is reported. A server that does not answer on port 2049 is reported.

**What is not kept**, each reported at every reconcile:

- **Across kinds.** A host mounts only an export of a tag of its own kind. With
  `sec=sys` the server believes the client's word for every UID but root's.
- **One server.** An export whose tag has no host or more than one is served by none
  and mounted from none.
- **Its own export.** A host never mounts an export that it serves.
- **Two tags of one host.** Two tags that name one path with different entries, or a
  path inside another's, keep neither.
- **Admin-only hosts** export and mount nothing.
- **Take-away mode** adds and changes nothing: what is in place and still in the policy
  stays as it is, with the tailnet addresses it has.

**Removing.** In step 4 of a reconcile the agent withdraws what the policy no longer
has. A mount: its automount and mount are stopped, the automount is disabled, its two
units are removed, and systemd is reloaded. A mount that something on the host uses
stays mounted and is withdrawn at a later reconcile. An export, or a network of one:
the exports file is written without it, or removed, and `exportfs -ra` runs. With the
last export the agent stops and disables the server if it installed or started it,
closes the firewall where it opened it, and removes the drop-in. When it removes the exports file
or the drop-in, `/etc/exports.d` or `/etc/nfs.conf.d` goes too if nothing else is in
it and no package owns it, as when the agent made it for its file. Nothing on a share
and no other directory is ever deleted.

**Unenrolling** withdraws everything as above, and then removes any of these files that
is still there and starts with `# Written by bunkhoused`, stopping a mount's units
first.

Example: `tag:files` has the one host `files-01`, which exports `projects`, path
`/data/projects`, to `10.0.0.0/24`, with no `address`. `tag:gpu` mounts it at
`/shared/projects`. No host is on a tailnet. On
`files-01` the agent installs `nfs-utils`, writes the exports line, starts the server
and opens `nfs` in firewalld's `public` zone. On `gpu-07` it installs `nfs-common` and
writes `shared-projects.mount`, `What=files-01:/data/projects`, and
`shared-projects.automount`. `priya` runs `ls /shared/projects`; the export mounts,
and the files she writes there belong to her UID on `files-01`. When the policy drops
the mount, `gpu-07` stops and removes both units; `/shared/projects` stays, empty.

Example, on a tailnet: the export has no `network`. `files-01` and `gpu-07` run
Tailscale on the tailnet `example.ts.net`, with MagicDNS, and `gpu-07`'s tailnet
addresses are `100.64.0.7` and `fd7a:115c:a1e0::7`. The exports line is
`/data/projects 100.64.0.7/32(...) fd7a:115c:a1e0::7/128(...)`, and `gpu-07` mounts
`files-01.example.ts.net:/data/projects`. When `gpu-08` joins `tag:gpu` and the
tailnet, the next reconcile on `files-01` adds its two addresses.

## Shared homes

An export with `homes` (C1) holds the homes of the normal accounts of the hosts that
mount it. "The hosts that mount it" are those of the tags of the export's kind whose
`nfs_mounts` name it; a host with one homes mount is a **host with shared homes**.

| | |
| :-- | :-- |
| Make | On the server, `<export path>/<username>`, a home. On a host with shared homes, `/var/lib/bunkhouse-containers`, owned by root with mode 0755, and in it `<username>`, owned by the account with mode 0700. |
| Set | The SELinux boolean `use_nfs_home_dirs`, on a host with shared homes, persistently. |
| Write | Through the session hook, as the account: `.config/containers/storage.conf` in its home. On a host with shared homes, as root, by the agent or the session hook's homes check: `/run/bunkhouse/homes-down` while the homes are held back. |

**On the server.** At each reconcile in which it serves the export, the agent makes a
home at `<export path>/<username>` for each normal account that may log in on a host
that mounts it, active and of the host's kind, as it makes a home on its own disk
("Reconcile"): from `/etc/skel`, owned by the account and its private group, mode
0750, which lets in the owner alone, as the private group holds no one else. Service
accounts are among them: a host cannot tell one from a person (C1). It makes a home
only when nothing is at the path, and only when the export's directory is owned by
root and writable by root alone; otherwise it makes none and reports it. It never
removes, moves or changes a home there, whoever leaves the policy.

**On a host with shared homes:**

- Every normal account's home is `<mount path>/<username>`, in the table and so in
  `passwd`. Admin accounts' homes stay in `/var/lib/bunkhouse/admin-homes` (R16), and
  root's and every local account's stay where they are. Nothing is mounted over
  `/home` (C1 keeps every NFS path under `/data`, `/srv`, `/scratch`, `/shared` or
  `/mnt`), and a mount point that is not an empty directory is not used ("NFS exports
  and mounts").
- The host never makes a home in the mount, nor at the mount path while nothing is
  mounted there. A home the server has not made yet is missing, and a login there
  starts in `/`.
- Dotfiles are installed by the session hook as on any host ("Dotfiles of a normal
  account"), as the account, so root squashing does not stop them. The hook's record
  of what it wrote is in the home, so every host that shares it sees one record.
- The hook writes `.config/containers/storage.conf`, a managed file under the rules
  of a team dotfile, that names `/var/lib/bunkhouse-containers/<username>/storage`
  as Podman's `graphroot`; the agent makes that directory on each such host. Podman
  keeps images and containers on the host's own disk, a store for each host.
- Where SELinux runs and `use_nfs_home_dirs` is off, the agent turns it on with
  `setsebool -P` once the homes mount is in place, and records that it did. A boolean
  that was on already is left alone and never turned off.
- The homes mount is `soft`: `Options=_netdev,nosuid,nodev,soft,timeo=30,retrans=2,sec=sys,retry=0`
  and `TimeoutSec=10`. Its `.mount` unit also has
  `ConditionPathExists=!/run/bunkhouse/homes-down`, `StartLimitIntervalSec=300` and
  `StartLimitBurst=2`. A new request on a mounted home whose server does not answer
  fails after about 18 seconds (timeouts of 3, 6 and 9 seconds). A request already
  waiting when the server stopped answering can take up to about two minutes to fail.

**While the server does not answer.** logind makes each login's session require the
mount that holds its home, so a mount that fails fails the session too, and the login
then runs with no session and outside its user slice ("Per-person limits"). A mount
that is skipped does not fail it. So the homes mount is **held back**: the agent, or
the session hook's homes check, writes `/run/bunkhouse/homes-down`, owned by root with
mode 0644, and then stops the homes automount, which also detaches the mount if it is
up. The file is one JSON object: `path`, the mount path; `server`, the address it
mounts from; `since`, when the homes were first held back, in RFC 3339. A file that
names the same path and server keeps its `since`.

- **At each reconcile**, with no file in place, the agent holds the homes back when
  the homes automount has failed, which systemd does once the mount's start limit is
  hit, or when the server's TCP port 2049 gives no answer within 3 seconds.
- **At each login** of a normal account whose home is in the mount, the session hook's
  homes check runs as root before `pam_systemd`, and does nothing while the file is
  there or the homes are mounted. Otherwise it holds the homes back for the same two
  reasons, dialling for 1 second, and is done within 2 seconds. When it held them back
  because the server did not answer, it wakes the agent, as `bunkhoused tick` does, so
  that a reconcile checks again at once. The check never fails a login. On Debian and
  Ubuntu its lines are the pam-auth-update profile `bunkhouse-homes`, priority 1 and
  interactive only, as `pam_systemd`'s is; on the RHEL family they are in
  `system-auth` and `password-auth`, before `pam_systemd`. The rest of the session
  hook stays after `pam_systemd`.
- While the file is there the mount does not start. Opening a home fails at once; a
  login gets its session, starts in `/`, and an interactive login prints one line
  that names the home and the server and says since when. `bunkhouse status` lists
  "shared homes at `<path>`: unavailable" among what the agent held back, with the
  reason.
- At the first reconcile at which the file is there and the server answers on port
  2049, the agent removes the file, resets the mount's start limit, and starts the
  automount: the homes are back within one tick, with nothing to do on the host.
- Before the homes are held back, opening a home that is not mounted tries to mount
  it, and each try fails after at most 10 seconds. The start limit allows two tries
  in five minutes, and a try past it fails at once. A login in that time may wait for
  the tries of sshd, which can read the home before the session starts, and then gets
  its session from the homes check.
- A program that is reading or writing a home when the server stops answering waits
  until its request fails, up to about two minutes, whether or not the homes are held
  back.

**Removing.** When the host no longer has a homes mount, the homes are back at
`/home/<username>`, made there if they are missing, `/run/bunkhouse/homes-down` goes,
and the agent turns `use_nfs_home_dirs` off if it turned it on. Nothing in the export,
in an old home or in `/var/lib/bunkhouse-containers` is deleted. Unenrolling does the
same.

**What check keeps out** (C1): two homes mounts on a tag or a host, and a secret with
`home_link` that goes to some of the tags that mount a homes export and not others,
whose link would come and go in one home as its owner logged in on one host and
another. Dotfiles cannot differ between hosts: the team baseline and each account's
own files are the same in every payload.

Example: `tag:files` (`files-01`) exports `home` at `/data/home` with `homes`, and
`tag:dev` and `tag:gpu` mount it at `/shared/home`. `files-01` makes
`/data/home/sarah`, owned by `sarah`, mode 0750. On `dev-2` and `gpu-07`, `sarah`'s
home is `/shared/home/sarah`; she logs in to `dev-2`, the hook installs the team's
`.bashrc` there and her `storage.conf`, and when she logs in to `gpu-07` both are
already in place. `tim-admin`'s home on both stays in
`/var/lib/bunkhouse/admin-homes/tim-admin`. When `files-01` stops answering, `sarah`'s
next login to `dev-2` has its homes check write `/run/bunkhouse/homes-down` and stop
`shared-home.automount`; she gets her session in `/`, and is told that
`/shared/home/sarah` is unavailable from `files-01`. Later logins take no longer than
usual. Once `files-01` answers, the next reconcile mounts the homes again.

## Per-person limits

A tag's `user_limits` (C1) caps what each person's own account may use on the tag's
hosts, so that one person's jobs cannot take a whole machine. The host enforces them
with systemd's resource control on the account's user slice.

- **Whose.** Every active normal account that may log in on the host (R15) and that the
  outer payload does not mark `service`: people's own accounts. Never a service
  account, an admin account, a locked entry, a local account or root.
- **How much.** Each limit is the lowest that any tag of the host sets ("A host with
  several tags", C1). A tag that sets none adds none. With no limit left, the account
  gets nothing.
- **The drop-in.** For each such account the agent keeps
  `/etc/systemd/system/user-<uid>.slice.d/50-bunkhouse.conf`, owned by root, mode
  0644, written as a new file renamed over the old one:

  ```
  # Written by the Bunkhouse agent: the per-person limits of this host's tags.
  [Slice]
  MemoryMax=68719476736
  CPUQuota=1600%
  TasksMax=4096
  ```

  with a line for each limit that is set: `MemoryMax=` the bytes of `memory_max`,
  `CPUQuota=` `cpu_quota` and a `%`, `TasksMax=` `tasks_max`. Its name sorts after the
  `10-defaults.conf` that systemd ships for every user slice, so these values win. After
  writing or removing any of them the agent runs `systemctl daemon-reload` once.
- **Running sessions.** Up to systemd 255, the reload sets the limits of a slice that is
  running, so a person who is logged in is held by a new limit at once, and freed by a
  removed one, with no new login. This holds on 249 (Ubuntu 22.04), 252 (Debian 12,
  Rocky 9) and 255 (Ubuntu 24.04). From systemd 256, the reload does not change a slice
  that is running: a new or removed limit holds from when the slice starts again, at the
  account's first login after all its sessions and its user manager have ended. This
  holds on 256 (Fedora 41) and 257 (Debian 13, Fedora 42).
- **What the limits hold.** Everything systemd runs in the user slice, together: every
  login session of the account and its user manager, with what it starts such as
  rootless containers. A command run with `sudo` from a session stays in that session
  and counts. What leaves the slice does not count: a service started as root, as
  with `sudo systemctl start` or `sudo systemd-run`; a container that a system daemon
  such as `dockerd` runs; a job that `cron` or `at` runs without a login session.
  GPU memory, disk space, disk and network I/O, and swap are not limited.
- **The disk is the record.** The agent's drop-ins are the files named
  `50-bunkhouse.conf` in a directory `user-<uid>.slice.d` of `/etc/systemd/system` with
  a UID in 10000-24999. It writes one that is missing or differs, removes one for an
  account that should have none, with the directory when nothing else is in it, and
  touches no other file. There is nothing for the in-place record to hold: a limit
  grants nothing.
- **When the host serves.** The limits are kept only while the host serves its
  checkpoint and is not in take-away mode. In take-away mode, while it withdraws
  everything, and while it refuses its snapshot, they stay as they are. A host where
  systemd does not run writes none and reports it.
- **Unenrolling** removes every drop-in of the agent's and reloads systemd.

Example: `tag:gpu` sets `memory: 64G` and `cpus: 16`, and `tag:shared` sets `cpus: 8`
and `tasks: 4096`. On `gpu-3`, which carries both, `sarah` (10042) gets
`MemoryMax=68719476736`, `CPUQuota=800%` and `TasksMax=4096`. `batch-runner`, a
service account, and `sarah-admin` get no drop-in. A training job that `sarah` starts
in her session and that grows past 64 GiB is ended by the kernel's out-of-memory
handling inside her slice, and the other people on `gpu-3` keep working.

## Add-ons

An add-on is a small program that carries what Bunkhouse knows on a host into another
system. A tag's `addons` (C1) switches add-ons on for the hosts that carry it, by name.
The names `postgres-roles` and `mysql-roles`, which also covers MariaDB, are reserved
for add-ons that a later version of Bunkhouse brings. A later version also runs a
team's own add-ons from a local directory that only root can write, each under a name
of the same pattern. This version runs no add-on.

- A host skips an add-on it does not have, and reports it. The rest of the bundle
  applies.
- Add-ons run after a completed reconcile.
- An add-on never decides a login, a key, sudo or a group.
- A failure is reported and never holds up a withdrawal.
- The database add-ons create logins and group roles with no privileges, never adopt a
  role they did not create, and switch a removed person's login off without dropping
  it.

## A local account that collides

This is the case where a local account or group, from the host's files or any other
NSS source, appears with the name or the ID of an identity the host already serves.
The agent:

- stops serving the managed entry, so no second entry with that name or ID resolves;
- withdraws its grants;
- does not end processes by a contested UID;
- reports a fault that stays until an operator clears it.

Example: `sarah` (10042) is served on `gpu-3`. Another NSS source later brings a local
`svc` with UID 10042. The agent takes `sarah` out of its tables and removes her keys
and memberships. It ends no process of UID 10042, because it cannot tell hers from
those of `svc`. The fault shows in `bunkhouse status` until it is cleared.

A bundle entry that contradicts a binding is a different case, with no local account
involved: there R9 keeps the bound identity's locked entry and tears it down.

## Host safety conditions

The ID ranges only keep managed accounts apart from local ones if these hold on each
host. Enrollment checks them, and the agent checks them again on every run.

1. No local sub-ID range in `/etc/subuid` or `/etc/subgid` covers any ID in 10000-59999
   or any part of the sub-ID pool.
2. No account or group from the local files, or from any other NSS source on the host,
   has a name or an ID that a managed account or group uses.
3. No sudo rule on the host, from any source, grants anything to a managed account,
   other than the rules the agent wrote. This is not checked by looking for names. The
   agent runs `sudo -l -U <name>` as root for every managed account, with every sudo
   program installed on the host, and compares the answer with what it wrote. On a
   protected host a normal account must come back as not allowed. The agent may reuse
   the last answers while nothing that sudo reads has changed: the sudoers files and
   what they include, the sudo programs, the managed accounts, and the files sudo
   consults to resolve names, groups and hosts. It asks again at least once an hour,
   and on every run when sudo rules come from a source other than files. It also
   reads which groups the host's own sudo rules name, as for the fourth check of R3.
4. The host's tags are all of one kind (also checked before signing), and that kind is
   the one the host was enrolled with.
5. No local group lists as a member a name that a managed account uses, normal or
   admin, other than the memberships the agent wrote. A managed name found there is a
   clash, and the identity is skipped on that host (R9). This holds on hosts of both
   kinds.
6. On a protected host, before anyone is added to an allowed local group, the group
   passes the four checks of R3. By the fourth, a group that the host's own sudoers
   names is refused as an allowed local group on that host. If a check fails, nobody
   is added to that group on this host and it is reported. Example: on one machine
   `render` was given the same GID as `docker`. Admins allowed `render` on the tag.
   Nobody is added to it on that machine.
7. **Logins fail closed** (R13). The agent writes one sshd `Match User` block. Its
   pattern lists the host's local accounts as exceptions and then matches every other
   name, so sshd compares the login name and looks nothing up. Inside the block:
   `AuthorizedKeysFile none`, the key lookup as `AuthorizedKeysCommand` with its
   `AuthorizedKeysCommandUser`, `TrustedUserCAKeys none` and
   `AuthenticationMethods publickey`.
   - A `Match Group` block is not used. sshd skips such a block when the group lookup
     fails, and then reads the account's own `authorized_keys`.
   - The exceptions are the accounts in the host's local files, and the agent rewrites
     the list when those files change. A local account that is missing from the list
     is treated as managed and refused.
   - A host that takes accounts from a directory is not enrolled, because each of
     them would be held to the key lookup and could no longer log in. That is a host
     whose `passwd` line in `/etc/nsswitch.conf` lists a source other than `files`,
     `compat`, `altfiles`, `systemd`, `mymachines` and the module, such as `ldap`,
     `winbind` or `oslogin`. `sss` counts only when sssd's configuration names an
     `id_provider` other than `files`, since RHEL lists it where sssd serves nothing.
   - No `Match` block that sshd reads earlier, and that applies to a managed name,
     sets any of these keywords. The agent names its file so that it is read first.
   - The check is the effective configuration for a managed name and a real client
     address (`sshd -T -C user=<name>,addr=<address>`). That the configuration parses
     (`sshd -t`) shows nothing: it passes with the key lookup missing.
   - The agent checks again whenever a file that sshd reads changes, its own drop-in
     or any other, and at least once an hour.

   Example, on a host whose local accounts are `root` and `lou`:

   ```
   Match User !root,!lou,*
       AuthorizedKeysFile none
       AuthorizedKeysCommand /usr/libexec/bunkhouse/authorized-keys %u %U
       AuthorizedKeysCommandUser _bunkhouse-keys
       TrustedUserCAKeys none
       AuthenticationMethods publickey
   ```

   With the group lookup failing, `sarah` logs in with her policy key only if the key
   lookup can still confirm her; a key in her own `authorized_keys`, a certificate
   from a CA the site trusts and a password are all refused. `root` and `lou` log in
   as they did before.

8. **Tailscale's own SSH server is off on a protected host.** Tailscale itself may
   run. Its SSH server answers port 22 on the host's tailnet address itself, never
   hands the connection to sshd, and logs in to any account the tailnet's own rules
   allow, with no key. The agent reads the setting from `tailscaled` (its `RunSSH`
   preference, which `tailscale set --ssh` changes). A host without Tailscale, or
   whose `tailscaled` is not running, meets the condition. A host where `tailscaled`
   runs and does not answer does not. A delegated host is not checked.

How the checks are made:

- Comparing names is not enough on classic sudo, which is why condition 3 asks sudo
  itself. Wherever a name is still compared, case is ignored.
- Conditions 5 and 6 read `/etc/gshadow` as well as `/etc/group`: group
  administrators, group passwords, and members listed only there.
- A local entry is told from a served one by comparing `getent -s files` with plain
  `getent`. Go's own lookups in a static binary do not see every NSS source.

**When condition 1, 3, 7 or 8 fails.** At enrollment the host is not enrolled: nothing
is changed, and enrollment says what to fix. After enrollment the agent never grants
what the failure makes unsafe, and takes away nothing that the failure does not touch.

- **Condition 1.** A managed account whose UID, or whose private group's GID, a local
  range covers is skipped (R9). So is a managed group whose GID a local range covers,
  and its secrets are delivered root-only ("Readers"). A range that covers GID 40000
  stops the host serving any managed account. A block of the sub-ID pool that a local
  range overlaps is not served.
- **Condition 3.** An account to which sudo grants something the agent did not
  write is skipped (R9). It stays skipped until the host's sudo rules change or the agent
  restarts, because a skipped account loses the groups that a rule may name. An
  account that sudo cannot answer for is skipped until it can. A
  managed group that the host's sudo rules name, by name or by GID, is skipped, and
  so is an account whose private group they name. A rule that names
  `bunkhouse-people` stops the host serving any managed account. sudo is asked about
  an account in the same reconcile that first serves it.
- **Condition 7.** The host publishes no keys, for any account, until `sshd -T` shows
  that managed names are held to the key lookup again. Nothing else is withdrawn, and
  nothing is torn down.
- **Condition 8.** No admin account is active on the host: each is a locked entry, its
  keys and sudo rule are withdrawn, and it is torn down (R14), as for a skip. It is
  active again at the first reconcile that finds the condition met. Normal accounts
  are unaffected. Enrollment names the command that turns it off:
  `tailscale set --ssh=false`.

Each failure is reported in `bunkhouse status` and in the agent's journal, with what
to fix. Local root and console logins are never blocked.

**What the conditions assume, and do not cover, in v1.0.**

- No other privilege mechanism on the host names a managed identity: polkit rules,
  doas, PAM group files. Bunkhouse does not manage these.
- Local accounts are left as they are, `root` included. One that can log in and use
  sudo reaches root on a protected host outside every rule here. At enrollment, and on
  every run, the agent reports the local accounts that have a password, an
  `authorized_keys` file or a sudo rule.
- Logins that do not go through sshd are not covered by condition 7: a console, a
  display manager, another SSH server. A managed account has no password, so these
  have nothing to accept unless the site adds its own way in.
- Files that are already owned by managed IDs, ACLs that name them, and ID mappings
  that were configured outside Bunkhouse are not inventoried.
