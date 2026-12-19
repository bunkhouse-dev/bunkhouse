# Security model

**Status:** draft, not frozen.

This page describes how Bunkhouse is designed to behave, and is not a warranty:
Bunkhouse is provided as is under the [Apache 2.0 license](../../LICENSE).

It states who is trusted for what, what Bunkhouse protects against and its limits, each
stated once. The mechanisms are in [C1](C1-policy-repo.md) (the policy directory),
[C2](C2-signed-envelopes.md) (the signed objects and how they are accepted) and
[C3](C3-host-behaviour.md) (what a host does), and this page links to them. The words
are C2's ([Terms](C2-signed-envelopes.md#terms)). Each limit has a number, L1 to L43,
and the other files cite it by that number.

## Who is trusted for what

| Layer | Signed by | Decides |
| :-- | :-- | :-- |
| Admins chain | `quorum.admins` of the previous admins | who the admins are, their keys, bundle keys and their expiry, quorums, TTLs, epoch |
| Snapshot | `quorum.privileged` admins | hosts and their tags, each tag's kind and whether it is admin-only, the local groups normal accounts may join on each protected tag and that tag's add-ons, admin accounts, their keys, their dotfiles by hash and when each was last switched on, standing admins, where each secret goes, whether a group reads it, its generation and the services that use it, revoked tickets |
| Approval ticket | `quorum.approval` admins | makes one admin account active on one protected tag or host for a limited time |
| Outer bundle | a bundle key held by the builder | normal accounts and their keys, groups, logins, which accounts are active, sudo and add-ons on delegated tags, who is in each local group, dotfiles, secret ciphertext, freshness |

- The outer layer can always take access away. On a protected host it can never add
  sudo, and it can add a normal account only to a local group that admins signed as
  allowed for the tag (L16). On a delegated host it can add anything root-equivalent,
  because admins signed that tag as delegated: the organisation accepts that the bundle
  key and the identity provider are trusted for root on those machines
  ([C1](C1-policy-repo.md#machine-tags)).
- **Ownership.** An owned account is disabled while its owner is not an active person:
  it is a locked entry on every host that serves it, with no keys and no sudo rule, and
  its sessions and processes are ended there. Whether the owner is active is the one
  thing the outer layer decides about an owned account. In v1.0 the owned accounts are
  the admin accounts. Example: when the sync job marks `sarah` removed, `sarah-admin`
  stops working on each host with the next bundle that host accepts, with no signature
  from anyone. It stops when the agent reconciles that bundle, which it does on every
  start as well; until then its keys and sudo rules still end at their deadlines (L38).
  ([C1](C1-policy-repo.md#ownership),
  [C2](C2-signed-envelopes.md#ownership), [C3](C3-host-behaviour.md#active-or-locked))
- A secret that a stolen bundle key must not reach is a root-only secret on protected
  tags only. How far that holds on a tag that has normal accounts is L22.
  ([C2](C2-signed-envelopes.md#secrets))
- **What a reader does not know, it refuses.** No reader skips a signed member or a
  format it does not know. A new format is published beside the old one until every
  host reads it ([C2](C2-signed-envelopes.md#new-formats)).

## The attackers

Each holds what its row says and nothing more: no admin's signing key, and no root on a
host beyond what the row gives. Row (d) is (a) and (b) in one hand.

| Someone who holds | Can | Cannot |
| :-- | :-- | :-- |
| (a) A bundle key that has not expired, and a way to deliver bundles | Log in as any normal account on hosts that have normal accounts, and control those accounts' homes there (L26). Be root on delegated hosts. Put any normal account in a local group that admins allowed on a protected tag (L16). Read secrets that have a reader group, where normal accounts log in. Replace a secret's value, or serve an older value written for the same scope (L18, L19). Suspend any admin account. Show a suspended owner as active again, which brings the admin account back on every host that has no hold for it, for whoever has that account's own key (L1). Show every owner as removed, which holds every admin account on the hosts that take the bundle (L3). Present a ticket it kept a copy of, until the ticket expires, is revoked or a new admins record is signed (L15). Deliver a signed snapshot or admins record that was never accepted, to a host that holds what it was built on (L7). Use up names and IDs on a host with planted bindings (L27). Lock everyone out. Leave out an admin account's dotfiles (L17). Withhold bundles, as in row (c). | Create an admin account, give one a key, put a file in one's home that admins did not sign by hash, or make one active that no signed entry or ticket makes active. End a suspension on a host that has a hold on the account, except by delivering a reinstatement that admins signed at some time (L2). Log in to an admin-only host. Change a host's tags or a tag's kind. Have a host deliver a secret file under a scope it was not written for: another name, generation, set of tags or reader group. Read a root-only secret whose tags are all protected. |
| (b) Write access to the policy directory, and no admin key | The same as (a), through the honest builder, for as long as they keep that access: no bundle key's expiry limits it. Two things are not included: withholding bundles, and getting signed files published that were never accepted, beyond what L8 allows. Two things more. Add a member to a reader group, or a laptop key for a member, in the unsigned files: the next recipient sync encrypts that group's secrets to them, and they can then decrypt those away from the hosts (L20). Change `usernames.go`, which runs with the sync job's rights (L28). | The same as (a), except for the secrets of a reader group, as in the column before. A root-only secret has no laptop recipients. Get a signed snapshot published that was never accepted, once the published snapshot has changed since it was signed, as long as the accepted history keeps that change (L8). |
| (c) The publishing location only | Withhold bundles, or replay an old one. On a host that gets nothing newer, new logins and new sudo stop when the freshness windows pass, and delivered secrets and open sessions stay (L29). Put an older published object back (L30). Offer a genuine old bundle to a host that is enrolling (L31). | Change anything. Make a host accept a bundle older than the one it holds. |
| (d) A bundle key and write access to the policy directory, in one hand: a hosted service, or a builder that runs beside the policy directory | Everything (a) and (b) can. Hand a host a never-accepted snapshot built on what it holds, which strands the host: it refuses the accepted line until it is enrolled again (L7). Get a never-accepted snapshot published while the published snapshot has not changed, and so hold back an accepted change that is not built yet, which gains a delay only (L8). Get a snapshot published that is not built on what the admins' tools remember, so that every tool refuses the base until a person replaces its memory by hand ([C2](C2-signed-envelopes.md#where-trust-starts)). | The same as (a) and (b). Bring back an admin account, a standing entry or a key on a host that accepted its removal, except through a snapshot built on that removal in which admins put it back. Move a host onto a snapshot that is not the one it holds or built on it. |

## What an admin signature covers

These come only from an admin signature. Nothing in the outer bundle can supply them.

- **Admin accounts.** The outer payload cannot create an admin account, give one a key,
  or give one a source. It cannot put a file in an admin account's home: it can only
  supply, or leave out, bytes that admins signed by hash. It can suspend one. It can end
  a suspension only on a host that has no hold on the account.
  ([C2](C2-signed-envelopes.md#admin-accounts))
- **No promotion.** A normal account never becomes an admin account and never gains its
  rights. So on a protected host nothing planted in a normal account's home, and nothing
  running under its UID, is ever inside a root session (L16, L24, L41).
- **Hosts, tags and kinds.** Which hosts there are, which tags each has, and each tag's
  kind come only from the snapshot. A machine is given its kind when it enrolls, before
  any snapshot names it, and it does not change kind (R5). A machine that
  was delegated had people with root on it, and calling it protected does not make it
  clean. It is reinstalled and enrolled again with new keys
  ([C1](C1-policy-repo.md#machine-tags)).
- **A signature counts only under the admins record it names.** One made under an
  earlier record never counts later. Lowering a quorum does not make a ticket with too
  few signatures pass, and putting a removed admin's key back does not bring their old
  tickets back. ([C2](C2-signed-envelopes.md#admins-chain))
- **A revocation holds for as long as its ticket could count.** A host that accepted
  the revocation of a ticket refuses that ticket until it has accepted a later admins
  record, and under that record the ticket no longer verifies. This also holds when a
  later snapshot leaves the revocation out. No clock is involved.
  ([C2](C2-signed-envelopes.md#approval-ticket))
- **Removed stays removed.** An admin account, a standing entry or an admin key whose
  removal a host accepted works there again only through a snapshot, built on that
  removal, in which admins put it back. A host takes only the snapshot it holds or one
  built on it. This holds against every row of "The attackers", (d) included. A host
  that is enrolled again keeps it only for the removals that its new anchor's snapshot
  is built on.
  ([C2](C2-signed-envelopes.md#how-a-host-verifies-a-bundle))
- **One admin's signing key.** Someone who holds it can sign snapshots and tickets for
  as long as the key is in `admins.yaml`, whatever the identity provider says about that
  person (L5). With the default quorums that grants root for any admin account, alone,
  given a way to get a bundle published (L6). It cannot change `admins.yaml` alone when
  `quorum.admins` is 2 or more.

## Suspended, held, revoked

- **Suspended.** When the unsigned layer shows an owner as not active, the admin account
  is locked on each host with the next bundle that host accepts, with no signature from
  anyone. A suspension is not the end of that person's privileged access: the signed
  account, its keys and its standing entries are still in the snapshot.
- **Held.** On a host that saw the suspension, showing the owner as active again does
  not bring the account back, whoever shows it: the identity provider, a bundle key, or
  write access to the policy directory. A signing made for any other reason never lifts
  a hold, and a hold has no time limit. What lifts it is a snapshot in which admins
  added or reinstated the account, with a number above the hold's
  ([C2](C2-signed-envelopes.md#suspended-held-revoked)). A host that is enrolled again
  has no holds (L1).
- **What the hold does not stop (L2).** A reinstatement that was signed earlier than
  the suspension, and that this host had not yet seen, does lift it. So does one signed
  in a proposed change that was never accepted.
- **Example, with no attacker.** `sarah-admin` has `since` 12 and the accepted policy is
  at snapshot 18. `priya` signs a reinstatement of `sarah-admin` in a proposed change:
  snapshot 19, with `since` 19. Before the change is accepted the identity provider
  removes `sarah`, and `inf-1` commits the bundle that shows it and records a hold
  numbered 18. The identity provider then restores her, and the change is accepted and
  published. When `inf-1` commits snapshot 19 the hold ends, because 19 is above 18,
  though no admin acted after the removal. Someone with a bundle key gets the same
  result by keeping a signed reinstatement back and delivering it after the suspension.
- **Revoked.** Only revocation is permanent. The remedy when someone must not come back
  is revocation: sign the admin account out of the snapshot. Signing authority is
  separate (L5): if the person is a signing admin, a new admins record takes them off
  `admins.yaml` as well. Do it while the removal is fresh (L4).
  ([C1](C1-policy-repo.md#suspended-and-revoked))

## Why two accounts

Root on a protected machine is reached through a person's second account,
`<username>-admin`, and never through sudo on their own account. The reason:

- Linux protects one account from another and not an account from itself. With sudo on a
  person's own account, whatever can write its home is inside its root sessions.
- A home that is the same on every machine can be written by root of the least protected
  machine that mounts it.
- So root on a protected machine is reached only from an account whose home never leaves
  that machine.

**Root does not work in a home the account controls.** Everything done in a normal
account's home runs as that account. Root writes only in admin accounts' homes, which
only root and the account can write, and a write there that would leave the home fails
and changes nothing ([C3](C3-host-behaviour.md#working-in-a-home)).

"The same home on every machine" is a supported feature: no rule requires a normal
account's home to be on a machine's own disk. What follows from it is L24. An admin
account has a derived name and UID, a home on the machine's own disk, signed keys,
signed dotfiles, the window and the hold ([C2](C2-signed-envelopes.md#admin-accounts),
[C3](C3-host-behaviour.md#the-window)).

## Limits

- **L1. A host that never saw a suspension has no hold.** On a host that bundles were
  withheld from, or that is enrolled for the first time or again and shown a forged
  bundle first, a bundle that shows the owner as active again brings the admin account
  back for whoever has its key, until the host accepts a revocation; for someone with
  write access to the policy directory no bundle key's expiry bounds this. Example:
  `inf-2` saw no bundle since before `sarah` was removed, so a forged bundle that lists
  her as active makes `sarah-admin` active there. Enrolling a host again forgets its
  holds, its bindings, its kind and the teardowns it owed. Before an admin enrolls a
  host again, they revoke every admin account whose owner is suspended and must not
  come back, and get that snapshot published, so that the host's new anchor carries
  the revocation. They give the kind the machine had. `bunkhoused unenroll` finishes
  every owed teardown before it removes the records; on a host whose records were lost,
  a teardown it owed is done by hand: end the account's processes and remove what it
  was given.
- **L2. A reinstatement signed earlier lifts a later hold.** The numbers order
  snapshots, not events. It is stated with its example under "Suspended, held, revoked".
- **L3. The hold can lock admins out.** A genuine return, such as a rehire or a
  suspension made by mistake at the identity provider, needs an admin to sign a
  reinstatement. Someone with a bundle key can show every owner as removed, and every
  host that takes that bundle keeps the admin accounts locked until admins sign one.
- **L4. The list of what is outstanding can go quiet.** What is still outstanding for a
  removed person is worked out from the unsigned files, so someone with write access to
  the policy directory who shows the person as active again also takes them off the
  list. No tool can see which hosts have a hold.
- **L5. Signing authority does not follow the identity provider.** Who may sign is
  decided by `admins.yaml` alone: a person who is removed at the identity provider and
  still listed there can still sign snapshots and tickets, until `quorum.admins` admins
  take them off.
- **L6. With the default quorums one admin key grants root.** With `privileged: 1` and
  `approval: 1`, one admin can add an admin account, sign it onto a tag, or approve a
  ticket for it, alone. A team of one has no second pair of eyes at all: one key changes
  the admins, signs policy and approves root.
- **L7. A signature authorises wherever the file is.** A host cannot see the policy
  directory, so a signed snapshot or admins record that was never accepted verifies
  exactly like the accepted one on a host that holds what it was built on, and anyone
  who holds a bundle key can deliver it. A host that takes such a snapshot is
  stranded: it refuses the accepted line from then on, whatever its number. It is
  stranded under the kind it was enrolled with: a snapshot that lists it under the
  other kind gets nothing from it (R5). A stranded host also honours a ticket signed
  under its admins record whose `min_policy_serial` it meets, for an account its own
  snapshot lists and with that snapshot's keys for it, when someone with a bundle key
  delivers the ticket there. That lasts until the next admins record, under which the
  ticket no longer verifies. The remedies: sign last, on the state that will be
  accepted; bump the accepted policy once when a signed change is abandoned and get the
  bump published, after which hosts that took it refuse the abandoned snapshot; enroll
  a stranded host again from the newest anchor; replace a stolen bundle key, which
  starts a new admins record and ends every snapshot and ticket signed under the old
  one. No bump brings a stranded host back.
  ([C2](C2-signed-envelopes.md#privileged-snapshot))
- **L8. Write access to the policy directory can get a never-accepted snapshot
  published.** Someone with write access to the policy directory and no admin key can
  get an admin-signed snapshot published that was never accepted, but only while the
  published snapshot has not changed since that one was signed; an admins record that
  was never accepted can likewise become the accepted one while it still extends the
  accepted policy's chain. So write access can also hold back an accepted change that
  is not built yet, by putting a never-accepted snapshot in its place. Hosts never take
  the displaced change, the builder never publishes it, and admins sign it again: a
  delay only. The remedy: sign last, and when a signed change is abandoned bump the
  accepted policy and get the bump published, where one bump is enough. This assumes
  the accepted history still holds the bump. Someone who can both put the publishing
  location back (L30) and rewrite the accepted history so the bump is gone can get the
  abandoned snapshot built again; only hosts that never took the bump accept it.
- **L9. A fork of the admins chain is not prevented.** Two different records can both
  follow one record, each signed by a quorum, and a host follows the first it accepts
  and rejects the other. As with a snapshot, a host that followed the wrong one is
  enrolled again from a current anchor.
- **L10. An old anchor trusts old admins.** An anchor trusts everything that the admins
  of its record, and of the records after it, could sign, including a fork of the chain
  signed by admins who were removed later. A host enrolled from an old anchor trusts the
  same, and so does a tool that remembers nothing newer. Someone with a bundle key can
  hand a host enrolled from an old anchor a never-accepted snapshot built on that
  anchor, and the host is then stranded (L7).
- **L11. A lost quorum ends the chain.** If fewer than `quorum.admins` admins can still
  sign, the only recovery is a new organisation chain and enrolling every host again
  from a new anchor. For a single admin with one signing key, losing that key does it.
- **L12. A host pinned after a bundle key was retired cannot know of the retirement.**
  It never saw the key listed, so a later record that lists it again shows it a new key.
- **L13. A signature does not show where the key is kept.** Security keys are
  optional. A key kept in a file or an agent signs for anything that can use it, with
  no touch: malware running as the admin on their laptop can sign without them
  knowing. With `require_security_keys`, admin keys must be of an `sk-` type and the
  touch flag must be set, but that proves the format and the flag, not that a
  hardware key made it. v1.0 has no attestation, and it does not require a PIN.
- **L14. A ticket follows the account and the tag.** It covers a key that a later
  snapshot adds to the account, a host that gets the tag after the ticket was signed,
  and an account that is deleted and created again under the same name. Its
  `min_policy_serial` is a lower bound, not a snapshot: it names no line of snapshots,
  so on a stranded host it counts with the keys of the snapshot that host holds (L7). No check makes
  an admin revoke a ticket when the account's key file is deleted.
- **L15. Leaving a ticket out is not revoking it.** The ticket is still signed, and
  anyone who kept a copy and holds a bundle key can present it again until it expires,
  is revoked, or a new admins record is signed.
- **L16. Signing an allowed local group accepts everything that group can do,** on every
  machine with the tag, now and later. Bunkhouse cannot judge that, the list of refused
  groups is only a floor, and the unsigned layer decides who is in the group. Example:
  `dialout` may reach another machine's serial console, and a group that can write a
  file a root service reads is root. ([C1](C1-policy-repo.md#names))
- **L17. Signed admin dotfiles are code that runs in a session that can become root.**
  With the default quorums an admin can sign their own. A host verifies the whole set
  before it writes any file, but installing is not atomic, so after a failure a session
  can meet a mixed set, and a bundle that leaves the content out leaves the account
  without its files. Their content travels in every bundle, so everyone who can fetch a
  bundle can read it, and that includes every delegated host: nothing private belongs in
  them. ([C3](C3-host-behaviour.md#admin-dotfiles-on-a-host))
- **L18. An encrypted value has no authenticated author.** Anyone who can place a file
  and knows the recipients can supply a value of their own under a correct scope,
  because `age` encrypts to public keys that are in the policy directory. A root service
  that reads a secret as configuration trusts the unsigned layer for it.
- **L19. An older value written for the same scope can be served again.**
- **L20. Who is in a reader group is unsigned, and so are laptop recipients.** Someone
  with write access to the policy directory can add a member, or a laptop key for a
  member, and the next recipient sync encrypts that group's secrets to them. A root-only
  secret has none.
- **L21. A secret with a delegated tag is readable by whoever controls the unsigned
  layer,** whatever its `readers` says, and that includes a secret whose tags are of
  both kinds: root on a delegated machine follows that layer, reads every file and holds
  the machine's decryption key. A machine that goes from protected to delegated needs
  every secret it could decrypt rotated, because its old key opens every earlier version
  of those files that anyone has kept.
- **L22. Root-only is as strong as the host is against its own normal accounts.** On a
  protected tag that is not admin-only, someone with a bundle key can log in as a normal
  account, and a local privilege escalation from there reads every root-only secret on
  the host. Only an admin-only tag has no normal accounts.
- **L23. What was read cannot be taken back.** A person who was a reader keeps every
  value they read, so removing a reader calls for rotating the secret. A former member
  who prepared a set-group-ID file, on a filesystem that honours it, can also take the
  group back after their processes were ended.
  ([C3](C3-host-behaviour.md#delivery-to-a-reader-group))
- **L24. A shared home reaches into a protected machine.** On a protected machine, a
  normal account whose home is shared with other machines can be run by root of any
  machine that shares it. What that account can read on the protected machine, which
  includes any secret delivered to a reader group it is in, is exposed to that root.
- **L25. `bunkhouse check` sees files, not facts.** It cannot look inside an encrypted
  file, so it cannot tell that a file was not written again after its scope changed; it
  compares recipient labels that are not authenticated, so it cannot prove who can
  decrypt; and it knows only the tickets and revocation lines that exist. It is also the
  only place where an owner is checked to be a person, because a host cannot tell a
  person from a service account in the outer payload.
  ([C1](C1-policy-repo.md#the-sops-profile))
- **L26. A bundle key controls normal accounts and their homes on every host it reaches,
  past and future.** That includes a home it prepared under the right name and UID
  before the real person arrives: a later honest bundle matches the binding and shows
  nothing wrong.
- **L27. Planted bindings are cleared by hand, host by host.** Someone with a bundle key
  can make a host record made-up bindings and so use up names and IDs there. A new host
  starts with an empty table and cannot tell whether the first bindings it sees match
  files already on its disks. (R9, [C3](C3-host-behaviour.md#rules-a-host-applies))
- **L28. The username function is code in the policy directory that runs with the sync
  job's rights.** Whoever can get a change to `usernames.go` accepted can do what the
  sync job can, so the sync job holds a read-only credential for the identity provider
  and the right to change the policy directory, and never the bundle key. The
  interpreter's limits on time and memory protect the job from a slow or greedy function
  and are not a security boundary. ([C1](C1-policy-repo.md))
- **L29. Withholding bundles keeps what is in place.** On a host that gets nothing
  newer, new logins and new sudo stop when the freshness windows pass. Delivered secrets
  and open sessions stay with no time limit, also past the expiry of every bundle key.
  ([C3](C3-host-behaviour.md#what-ends-each-thing))
- **L30. A publishing location that goes backwards can make the builder issue a serial
  twice.** The builder builds on any published object that verifies, and nothing here
  requires a record of its own that would catch this. Example: the publishing location
  restores serial 100 after 101 was published and the builder signs another 101; hosts
  that hold the first 101 reject the second, hosts that had not seen the first take it,
  and no host goes back. ([C2](C2-signed-envelopes.md#publishing))
- **L31. Enrollment trusts one bundle and the host's clock.** Someone in the delivery
  path can offer a host that is enrolling any genuine bundle that is still within
  `ttl.privileged`. The freshness test compares the bundle's date with the host's own
  clock, and both can be wrong: an old bundle and a clock that is behind by the same
  amount pass together. ([C2](C2-signed-envelopes.md#where-trust-starts))
- **L32. If the last bundle key expires before admins sign a replacement, hosts accept
  no new bundle.** Admin accounts stop working `ttl.privileged` later and normal logins
  `ttl.login` later, until a record with a new key is published.
- **L33. A clock that is behind stretches every window.** A host whose clock is behind
  true time by X honours every window X longer. If X is more than 300 seconds the host
  also refuses every fresh bundle as dated ahead, so no removal reaches it until its
  clock is corrected. The host can tell only when its clock is more than 600 seconds
  behind a bundle it has accepted: that is a clock fault, and it then withdraws every
  sudo rule, key and local group it wrote. ([C3](C3-host-behaviour.md#clock-fault))
- **L34. A host whose clock is held back stops counting time.** The time floor moves
  only when a bundle is accepted. A clock that is frozen, or set back again as fast as
  time passes, and that stays within 600 seconds of the floor, is not a clock fault:
  nothing on that host expires, and no fresh bundle is accepted. Doing this takes what
  L35 names. ([C3](C3-host-behaviour.md#now-and-the-time-floor))
- **L35. Whoever can set a host's clock is root there or controls its time source.**
  Hosts must run time synchronisation.
- **L36. sudo and the key lookup know only the wall clock.** While the wall clock is
  behind the time floor by up to 600 seconds, which is not yet a clock fault, they
  honour a deadline that much longer.
- **L37. A clock or a bundle that is ahead.** A wall clock that is ahead by X ends every
  window X early and starts a ticket X early, and a bundle dated up to 300 seconds ahead
  is accepted, so a ticket can start that much early. A host that accepted a bundle
  dated far ahead, while its own clock was ahead too, is in a clock fault once its clock
  is corrected. The fault ends when true time is within 600 seconds of that bundle's
  date, and the host then counts that bundle's windows from its date. Until true time is
  within `ttl.login` of that date the host adds nothing from an honest bundle, and while
  the fault lasts no managed account can open a new SSH session or use sudo there. The
  remedy is to enroll the host again. This takes a bundle key and a wrong clock on the
  host. ([C3](C3-host-behaviour.md#clock-fault))
- **L38. Only accepted SSH keys and sudo rules expire without the agent.** Sessions,
  groups held by running processes, local group memberships, delivered secrets and
  scheduled work end only when the agent runs.
  ([C3](C3-host-behaviour.md#what-ends-each-thing))
- **L39. A lapse ends no session.** When a freshness window runs out because no bundle
  arrives, new sessions lose the rule, the membership or the key, and open sessions keep
  what they hold. On a delegated host an open session that holds `docker` keeps root for
  as long as it lives, and on a protected host an allowed local group outlives
  `ttl.login` in open sessions. ([C3](C3-host-behaviour.md#lapse-and-loss))
- **L40. Locking an account does not make a machine clean.** A root process that was
  started with sudo and has left its session survives the teardown. A machine on which
  someone held root must be treated as changed by them.
- **L41. What a host is assumed not to have.** No other privilege mechanism on the host
  names a managed identity: polkit rules, doas, PAM group files. Files already owned by
  managed IDs, ACLs that name them and ID mappings configured outside Bunkhouse are not
  inventoried. ([C3](C3-host-behaviour.md#host-safety-conditions))
- **L42. Ways in that Bunkhouse did not make.** Bunkhouse leaves a machine's local
  accounts alone, `root` included, and it has no say over whoever runs the machine
  underneath. A local account that has a key and sudo, such as the default account of
  a cloud image, reaches root on a protected machine with no admin account, no ticket
  and no bundle. So does anyone who can use the provider's console, replace the
  machine's disk or read a snapshot of it. Enrollment reports the local accounts that
  can log in or use sudo. ([C3](C3-host-behaviour.md#host-safety-conditions))
- **L43. An NFS export believes its clients.** An export uses `sec=sys`: the server
  takes the client's word for who is asking. `root_squash` turns root on a client into
  `nobody`, and stops nothing else: root on any machine that can reach the export from
  one of its networks, enrolled or not, can act as any other UID on the share, and so
  as any person who has files there. An export's networks are its boundary: without
  `network`, the tailnet address of each machine that mounts it, which only that
  machine can send from on the tailnet; with `network`, every machine in those
  networks, so name the smallest that hold its clients. A mount never crosses kinds.
  ([C3](C3-host-behaviour.md#nfs-exports-and-mounts))
