# C2: Signed envelopes

**Status:** draft, not frozen.

**What this holds:** the format of every signed object, and the steps by which a tool
or a host accepts or rejects one.

- File layouts in the policy directory come from [C1](C1-policy-repo.md).
- What a host does after it has accepted a bundle is in [C3](C3-host-behaviour.md).
  The rules R1 to R16 are there, under
  [Rules a host applies](C3-host-behaviour.md#rules-a-host-applies).
- What each layer is trusted for, what each attacker can and cannot do, and every
  stated limit are in [security-model.md](security-model.md). Where this document names
  a limit it gives its number, such as L7, in the list under
  [Limits](security-model.md#limits).

## Terms

- **Admin:** an entry in `admins.yaml`: a name and one or more signing keys. Admins
  sign policy. The name is a label. It is normally the person's username, and it need
  not be a person in the identity provider (C1).
- **Policy directory, accepted policy, proposed change, accepted, base, published
  state, write access to the policy directory:** the tree of policy files and the
  words for its states, defined in [C1](C1-policy-repo.md#conventions).
- **Builder:** whatever runs `bunkhouse build` for an organisation. **Outer bundle:**
  what the builder builds from the policy directory and signs with a **bundle key**.
  Its content is called **unsigned** here, meaning no admin signed it.
- **Snapshot:** the privileged snapshot, the part of the policy that admins sign.
- **Normal account:** a person or service account. **Admin account:** a person's second
  account, for root on protected machines. **Locked entry:** an account that resolves
  but cannot be entered. All three are defined in
  [C1](C1-policy-repo.md#accounts).
- **Owner, owned account:** an account may have an owner, who is a person. An owned
  account is disabled while its owner is not an active person. Defined in
  [C1](C1-policy-repo.md#ownership); the host's side is under "Ownership" below.
- **Suspended, revoked, held:** an admin account is suspended while the unsigned layer
  shows its owner as not active. It is revoked when admins sign a snapshot without it.
  A hold is a host's own record that it saw a suspension, and it stands until admins
  reinstate the account. See "Suspended, held, revoked".
- **Scope:** the digest that ties an encrypted secret to its signed entry. See "A
  secret names its signed scope".
- **Protected, delegated:** the two kinds of tag (C1). A **protected host** has only
  protected tags, a **delegated host** only delegated ones. An **admin-only host** is a
  protected host with at least one tag marked `admin_only`.
- **Host key:** the public half of the identity key a host makes at enrollment. It is
  not the SSH host key. A host finds its own entry in the signed host list by this key;
  the host's name is only a label.
- **Head:** the newest record in the admins chain.
- **Anchor:** a string that says which admins record and which snapshot to start
  trusting from.
- **Checkpoint:** the newest bundle a host has accepted, with what the host keeps from
  it. **Reconcile:** what the agent does on every start, on every tick and after it
  accepts a bundle, to bring the host in line with its checkpoint. Both are C3's
  ([Reconcile](C3-host-behaviour.md#reconcile)).
- **Loss by policy, lapse:** two ways a grant ends. A loss by policy is a decision: an
  accepted bundle no longer grants the thing, or a time that admins signed has passed.
  A lapse is the freshness window running out, or a clock fault. See C3,
  [Lapse and loss](C3-host-behaviour.md#lapse-and-loss).
- **Built on:** snapshot B is built on snapshot A when following `prev` from B, one
  snapshot at a time, reaches A. See "Privileged snapshot".
- **Policy fork:** two snapshots of which neither is the other or built on the other,
  such as two different snapshots with the same `policy_serial`.
- **Time floor:** the highest `issued_at` of any bundle the host has accepted.
  **`now`:** the later of the host's wall clock and its time floor. Both are C3's
  ([`now` and the time floor](C3-host-behaviour.md#now-and-the-time-floor)).
- **R1 to R16:** the rules a host applies, in C3
  ([Rules a host applies](C3-host-behaviour.md#rules-a-host-applies)). A step number
  means a step under "How a host verifies a bundle".

## Ownership

C1 defines ownership: an account may have an owner, who is a person, and an owned
account is disabled while its owner is not an active person. This section says how a
host reads from a bundle whether an owner is active. What the host then does is in C3
([Active or locked](C3-host-behaviour.md#active-or-locked)), and what the rule
promises is in [security-model.md](security-model.md#who-is-trusted-for-what). It is
written for any owned account. In v1.0 the only owned accounts are admin accounts.

- An owned account identifies its owner by username and UID.
- **The owner is active** when the outer payload's `accounts` has an entry with that
  `username`, that `uid` and `status: active`. A removed entry, an entry with the same
  name and another UID, and no entry at all each mean the owner is not active.
- The owner's status is always read from the outer payload, whichever layer the owned
  account comes from. It is the one thing the outer layer decides about an owned
  account.
- The builder always writes the owner's entry, because entries are never deleted from
  the policy directory (C1). A host does not rely on that. A bundle with no entry for
  the owner is hostile or broken input, and the host reads it as "not active".
- The owner need not be served on the host. An admin-only host serves no normal account
  and still applies this rule, reading the entry straight from the payload.
- On a host that serves normal accounts, an owner whose entry is skipped under R9 is
  not active on that host for as long as the skip lasts.
- For admin accounts the owner's name and UID are fixed by the admin signature on the
  snapshot. That an owner is a person is checked by `bunkhouse check` (C1) and not by
  hosts ([L25](security-model.md#limits)).

## Admin accounts

Root on protected machines lives on a separate account that the unsigned layer never
touches. The reason is in [security-model.md](security-model.md#why-two-accounts).

### Identity

An admin account is one entry in the snapshot's `admin_accounts`: a name, a UID and
keys. Everything else about it is fixed:

| Property | Value |
| :-- | :-- |
| Name | the owner's username followed by `-admin`. A name whose owner's username C1 refuses, under its reserved names and prefixes, is refused in the snapshot too ([C1](C1-policy-repo.md#names)). `bunkhouse sign` and `bunkhouse check` apply the whole rule. A host rejects a snapshot with an admin account name that starts with `bunkhouse-` or `systemd-`, such as `systemd-admin`. |
| UID | the owner's UID plus 15000, so always in 25000-39999 |
| Primary group | a private group with the same name and number |
| Other groups | `bunkhouse-people` only |
| Home | `/var/lib/bunkhouse/admin-homes/<name>`, on the machine's own disk, mode 0700, created empty by the agent the first time the account is active on that host |
| Shell | `/bin/bash` |
| Display name | `admin account of <owner>` |
| SSH keys | the entry's `keys`, nothing else |
| Dotfiles | only the files its entry lists by hash ("Signed dotfiles") |
| From the unsigned layer | nothing on that layer's word: no team, own or personal dotfiles, no session hook work, no secret links or variables, no groups, no sub-IDs |

The home is outside `/home` on purpose. `/home` may be shared between machines, and a
shared home would let a less protected machine plant files for a more protected one.

An admin account is an owned account. Its owner is the person whose username is the
name without `-admin`, and the owner's UID is the admin account's UID minus 15000. No
field names the owner; both follow from the entry.

When an admin account is active on a host and when it is locked is in C3
([Active or locked](C3-host-behaviour.md#active-or-locked)). Until when its keys and
its sudo rule work is in C3 too ([The window](C3-host-behaviour.md#the-window)).

### Suspended, held, revoked

Three words, used the same way in both contracts. This section holds the format and
the numbering of a hold. What the three promise, and what they do not, is in
[security-model.md](security-model.md#suspended-held-revoked).

- **Suspended.** The unsigned layer shows the owner as not active. The admin account is
  locked on every host with the next bundle, at once, with no signature from anyone.
  This is what happens when the sync job marks a person removed.
- **Revoked.** Admins sign a snapshot that no longer has the account: its key file is
  deleted and its standing entries are removed (C1). Separately, if the person was a
  signing admin, an admins record removes them from `admins.yaml`. Only revocation is
  permanent.
- **Held.** A host's own record that it saw a suspension.

**The hold.**

- Each entry in `admin_accounts` carries `since`: the `policy_serial` of the snapshot
  that added the account, or that last reinstated it. It says when admins last decided
  that this account should work.
- When a host commits a bundle in which an admin account of the snapshot has an owner
  who is not active, it records a hold on that account. The hold's number is that
  snapshot's `policy_serial`. If the host already has a hold on the account, the
  number is raised to it. Holds are durable and are kept across checkpoints (C3,
  [What the host remembers](C3-host-behaviour.md#what-the-host-remembers)).
- An account is **held** on a host while the host has a hold on it whose number is at
  least the account's `since`. A held account is locked there whatever the outer
  payload says, and no ticket for it is honoured there.
- A hold ends in one way only: the host commits a snapshot in which the account's
  `since` is higher than the hold's number. Admins bring that about with a
  **reinstatement**: `bunkhouse sign` sets the account's `since` to the
  `policy_serial` of the snapshot it writes. It takes `quorum.privileged` signatures,
  one by default, and one signing can reinstate several accounts.
- Both steps can fall in one commit. If the snapshot that reinstates an account
  arrives in a bundle that still shows the owner as not active, the old hold ends and
  a new one is recorded with the new number. The account stays held and needs another
  reinstatement. So `sign` refuses to reinstate an account whose owner the files show
  as not active.
- Every other signing copies `since` as it was, so it ends no hold. A hold has no time
  limit either.
- An account that was deleted and is added again gets the number of the snapshot that
  adds it, like any new account. Adding it is a signed decision about that account,
  and it ends older holds.
- A hold is recorded from what the bundle says about the owner. A skip under R9 comes
  from the host's own facts. It locks the account while it lasts and records no hold.
  The hold is decided from the outer payload before any skip, so a skip never
  prevents one.

Example. `sarah-admin` is a standing admin on `tag:inference`, with `since` 12. The
sync job marks `sarah` removed at 09:00, and `inf-1` commits the bundle that shows it,
with snapshot 18. `inf-1` locks `sarah-admin`, ends its sessions and records a hold
numbered 18. The next day someone with a bundle key publishes a bundle that lists
`sarah` as active with UID 10042 and still carries snapshot 18. On `inf-1` the hold
stands, because 18 is not below 12, and `sarah-admin` stays locked. A week later admins
sign snapshot 19 to enroll a new host. `sarah-admin` is still in it with `since` 12, so
the hold stands under snapshot 19 as well, whatever the bundle around it says about
`sarah`. If the removal was a mistake, an admin reinstates the account: snapshot 20
carries `sarah-admin` with `since` 20, and `inf-1` drops its hold when it commits that
snapshot.

### Signed dotfiles

An admin account's entry in the snapshot may list files for its home: for each one a
path, a mode and the SHA-256 of its bytes. The content travels in the outer payload's
`admin_dotfiles`, where a bundle key could change it. So the content counts for nothing
by itself: a host uses a file only when its bytes hash to a value that admins signed
for that account.

- How a host installs the files is in C3
  ([Admin dotfiles on a host](C3-host-behaviour.md#admin-dotfiles-on-a-host)): it
  verifies that it has every listed file with the right hash before it writes any of
  them, installing is not atomic and is retried, and a failure never decides access.
- An entry with no files means a bare home. That is the default.
- The paths `.ssh/authorized_keys` and `.ssh/authorized_keys2` are refused, as in C1:
  the account accepts policy keys only. A host rejects a snapshot that lists either
  (step 8).
- Admins sign these files by signing the snapshot, with `quorum.privileged`. With the
  default quorums an admin can sign their own. `bunkhouse sign` shows the content diff
  before it asks for a touch (C1).
- Example: `tim-admin` lists `.bashrc` with hash H. A bundle carries a `.bashrc` with
  other bytes under H. The content does not hash to H, so the bundle is rejected. A
  bundle that carries no content for H is accepted, and none of `tim-admin`'s files is
  written from it.

## Common rules

### Envelope

Every signed object has this shape:

```json
{
  "payload": "<base64 of the exact bytes that were signed>",
  "signatures": [ ... ]
}
```

The outer bundle is the one exception. Its envelope has a third member, `admins_chain`,
beside these two (see "Outer bundle").

An envelope is a JSON object with exactly these members. An unknown member, a missing
member and a member that appears twice are errors. The same holds for every signature
entry.

`bundle.json` holds one envelope and nothing else: its first byte is `{` and its last
byte is `}`. Whitespace between its values is allowed. The envelopes that are files in
the policy directory have a fixed form (C1).

### Value rules

These hold for every payload in this document.

- A payload is one JSON object in UTF-8. Its first byte is `{` and its last byte is
  `}`: there is no byte order mark, and nothing before or after the object.
- Values are objects, arrays, strings, booleans and integers. An integer is 0 to
  2^53 - 1, written in plain decimal with no sign, fraction, exponent or leading zero.
  No floats. No nulls, with one exception: `prev` in the first snapshot ("Privileged
  snapshot"). The scope object of a root-only secret also holds nulls; it is hashed
  and never stored or sent ("A secret names its signed scope").
- An object has exactly the members its table lists. An unknown member, a missing
  required member and a member that appears twice are all errors. This covers every
  object a host parses: payloads, the objects inside them, envelopes and signature
  entries.
- An optional member is left out when unused. It is never present with an empty string.
- Every array has the order its table gives.
- **An array that is "sorted by X" is strictly increasing in X.** Each entry's X is
  greater than the X of the entry before it, comparing strings by their byte values. So
  no two entries of such an array share X. An array of strings that is just "sorted" is
  strictly increasing in the strings themselves, so it has no duplicates. Example: two
  `accounts` entries named `sarah`, with different UIDs, break this rule whichever
  comes first, and no parser gets to choose between them.
- Every string has a rule. Everything admins sign is printable ASCII. In the outer
  payload the only member that may hold other characters is `gecos`.

| Rule name | A string that |
| :-- | :-- |
| username, admin account name, group name, tag name, host name, secret name, local group name | matches the pattern and length of that name in [C1](C1-policy-repo.md#names). C1's rules about reserved and derived names are for `bunkhouse check`; what a host checks about names is under "Identity", "Outer bundle" and R9 |
| add-on name | matches the pattern and length of a tag name in [C1](C1-policy-repo.md#names). Any such name is accepted; a host skips an add-on it does not have ([C3](C3-host-behaviour.md#add-ons)) |
| unit name | matches `^[A-Za-z0-9:_.@-]{1,200}\.service$` |
| org id | matches `^org-[a-z0-9]{10}$` |
| approval id | matches `^apr-[0-9a-hjkmnp-tv-z]{26}$` |
| bundle key id | matches `^[a-z][a-z0-9-]{0,31}$` |
| hash | is `sha256:` and 64 lowercase hex digits of a SHA-256 |
| source id | is 1 to 128 characters and matches `^[A-Za-z0-9._:-]+$` |
| SSH key | see "Encodings" |
| fingerprint | is `SHA256:` and the 43 characters of the unpadded base64 of the SHA-256 of an SSH key's binary form, as OpenSSH prints it |
| Ed25519 key | is the base64 of 32 bytes (44 characters) that are not a point of small order ("Encodings") |
| Ed25519 signature | is the base64 of 64 bytes (88 characters) |
| host key | is `ed25519:` and an Ed25519 key |
| age recipient | matches `^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$` |
| env var, home link, shell, repo URL | follows the rule for that field in C1 |
| reason | is 1 to 200 printable ASCII characters (0x20 to 0x7E) |
| gecos | is 1 to 128 bytes of UTF-8 with no `:`, no control character (U+0000 to U+001F, U+007F to U+009F), neither of the separators U+2028 and U+2029, and no character that changes the direction of text (U+202A to U+202E, U+2066 to U+2069) |

A host rejects a payload that breaks any of these. It does not check that a payload is
in canonical form; it checks the signature over the bytes it was given. Canonical form
is the signer's duty: a tool refuses to sign bytes that are not canonical.

### Encodings

- **Base64** is the standard alphabet of RFC 4648 section 4, with padding and no line
  breaks. A decoder rejects any text that does not encode back to itself.
- **SSH key:** in a payload, the key type, one space, and the base64 of the key's
  binary form. No comment and no options. Allowed types for login keys:
  `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, `ssh-ed25519`,
  `ecdsa-sha2-nistp256`. The same four for admins' signing keys, or only the two `sk-`
  types when the admins record requires security keys ("Admins chain").
- **An SSH key is at most 1,024 characters,** the type, the space and the base64
  together. A program rejects a longer one before it decodes it. A plain key of the
  four types is at most 160 characters. A security key holds an application string
  as well, and with `ssh:` it is at most 207; the limit leaves room for about 600 bytes
  of application string.
- **Keys are parsed, never passed through.** Every program that takes an SSH key from a
  payload decodes it, parses the binary form, checks that the type inside equals the
  type in front and that nothing follows the key, and writes it out again from the
  parsed form. The result must equal the input. Lines for sshd are rendered from the
  parsed key. Example: a key string with a newline and a second key after it fails to
  parse and rejects the payload; it is never written to a keys file.
- **Comments stay in the policy directory.** A key line in its key files and in
  `admins.yaml` may end with a comment (C1). The tools that read those files parse the
  key in the same way, drop the comment, and write the key into the admins record, the
  snapshot or the bundle in the form above. A comment never reaches a payload, and a
  payload key with a comment is rejected.
- **An Ed25519 key is never a point of small order.** Eight points of the curve have no
  private key, and a signature that anyone can write down verifies under each of them. A
  string that decodes to one of the eight, in any byte form, is not an Ed25519 key, and
  no signature passes under one. The same holds for the Ed25519 key inside an SSH key of
  type `ssh-ed25519` or `sk-ssh-ed25519@openssh.com`. Example: an admins record lists 32
  zero bytes as a bundle key. Without this rule that would be a bundle key that everyone
  holds. With it the record is rejected.
- **Hashes of objects** are always over payload bytes: "the hash of a record" is the
  SHA-256 of that record's payload, and "the hash of a snapshot" is the SHA-256 of the
  snapshot's payload. Signatures are not part of either.

### Canonical bytes

A signer produces payload bytes with RFC 8785. Under the value rules that means: members
sorted by name, no whitespace, integers in plain decimal, and `"` and `\` as the only
escaped characters. Every other character of a string is written as its own UTF-8
bytes. A null, where one is allowed, is written `null`. Member names are printable
ASCII, so sorting them by their bytes is the order RFC 8785 asks for.

Worked example, the ticket shown under "Approval ticket". Its payload is these 370
bytes, on one line with no trailing newline:

```
{"account":"sarah-admin","admins_head":"sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8","approval_id":"apr-01jf3k9t7q2m8x4v6b0n5c1d2e","domain":"bunkhouse-approval-v1","epoch":1,"expires_at":1797514200,"issued_at":1797499800,"min_policy_serial":18,"org_id":"org-7f3k2m9xq4","reason":"debug OOM on inf-1","target":{"tag":"inference"},"uid":25042}
```

Their SHA-256 is `fc38b8cfc7ec47761728f83128ffbe0be8f03531b390237547f35744ccc0e1f1`.
The `admins_head` value in it is a made-up example. It is the value the other examples
in this document mean by `sha256:5d0c...`. It is not the real hash of the record shown
under "Admins chain", which is cut short. The examples elsewhere in this document are
laid out for reading, with members in a readable order and long values cut short with
`...`.

Two payloads are the same only if their bytes are identical.

### Admin signatures

An admin signature is an OpenSSH signature (`SSHSIG`), made on the admin's laptop with
`ssh-keygen -Y sign`. The message is the payload bytes and the namespace is the
object's domain.

```json
{"admin": "tim", "key": "SHA256:Jq3...", "sshsig": "U1NIU0lH..."}
```

`sshsig` is the base64 of the raw SSHSIG blob, which is the content between the armor
lines with the line breaks removed. A signature entry has exactly these three members:
`admin` follows the username pattern, `key` is a fingerprint, and `sshsig` is at most
4,096 characters of base64.

`signatures` holds at most 32 of these, sorted by `admin` and then `key`, with no `key`
repeated. An envelope that breaks any of this is malformed and is rejected. What is
inside the decoded blob decides only whether the signature counts. Example: an entry
whose `sshsig` is not base64 rejects the envelope. An entry whose blob is cut short,
or was made by a key that the record does not list, is ignored.

**The record that judges an object.** An admins record is judged by the record before
it (the link rules under "Admins chain"). A snapshot and a ticket are judged by the
head, and only when their `admins_head` names the head.

A signature **counts** only if all of these hold:

- The blob is SSHSIG version 1, with an empty reserved field and nothing after the last
  field.
- The namespace equals the domain the verifier expects for this kind of object. The
  verifier takes that constant from its own code, and separately requires the payload's
  `domain` member to equal it.
- The hash algorithm is `sha512`.
- The public key inside the blob has fingerprint `key`, is listed under `admin` in the
  record that judges the object, and is of one of the four allowed types.
- The signature inside the blob is in the format of the key's own type. The WebAuthn
  format, which OpenSSH also accepts for `sk-ecdsa` keys, does not count.
- The signature field holds the signature and nothing more, except that for an `sk-`
  key it is followed by one byte of flags and a 4-byte counter. An Ed25519 signature
  is 64 bytes. The two numbers of an ECDSA signature are positive and in their
  shortest form, as OpenSSH writes them.
- For an `sk-` key, the security key's user-presence flag is set. The other flags and
  the counter are not checked.
- The signature verifies over the payload bytes.

A signature that does not count is ignored. An envelope passes when the number of
distinct `admin` names with at least one counting signature reaches the quorum. Two
signatures from one admin's two keys count once. A key may appear only once in an admins
record, so one key cannot count for two admins.

**Signatures are always verified by Bunkhouse's own code.** No program ever relies on
`ssh-keygen -Y verify`: on every supported OS it accepts a signature made without a
touch.

A signature shows which key made it, not where the key is kept or whether a person was
there ([L13](security-model.md#limits)). The application string inside an `sk-` key is
part of the key, and nothing else is required of it.

**The bytes of a signature do not identify anything.** From one ECDSA signature anyone
can derive a second that also verifies, without the key. So no rule compares
signatures or hashes them: an object is its payload bytes ("Encodings").

### Bundle signatures

```json
{"key_id": "build-2026-12", "ed25519": "<Ed25519 signature>"}
```

The signature is plain Ed25519 over the 19 bytes `bunkhouse-bundle-v1`, one zero byte,
then the payload bytes. `signatures` holds 1 to 4 of these, sorted by `key_id`, each
with exactly these two members. A bundle passes with one signature that verifies under
a key in the head's `bundle_keys` whose `not_after` is later than `now`. A key whose
`not_after` equals `now` has expired. An entry whose `key_id` the head does not list
is passed over, and so is one whose key has expired or whose signature does not
verify. Every entry must still be well formed, or the bundle is rejected.

### Limits

Checked before decoding or verifying what they cover. Anything over a limit is rejected.

| What | Limit |
| :-- | :-- |
| `bundle.json` | 64 MiB |
| Records in `admins_chain` | 1 to 1,024 |
| One admins record payload | 64 KiB |
| Snapshot payload | 4 MiB |
| Entries in `lineage` | 1,024; each snapshot payload 4 MiB, all within the limit on `bundle.json` |
| One ticket payload | 4 KiB |
| Tickets in a bundle | 256 |
| Signatures in one admin-signed envelope | 32 |
| `sshsig` value | 4,096 characters of base64 |
| One SSH key | 1,024 characters ("Encodings") |
| One secret's SOPS file | 1 MiB |
| Team dotfiles (`dotfiles.files`) together; all of `dotfiles`, team and own, together | 4 MiB; 8 MiB |
| One account's own dotfiles | 64 files, each 64 KiB |
| One admin dotfile; all `admin_dotfiles` contents together | 64 KiB; 4 MiB |
| Nesting depth of any payload | 8. The payload object is depth 1, and each object or array inside another is one deeper |
| Values in any payload | 4,194,304. Each object, array, string, integer, boolean and null counts once |

The limit on values is there because the sizes alone do not bound memory. Example: a
payload of 48 MiB that is nothing but empty arrays holds about 16 million values, and
decoding it takes about 1 GB. A decoder stops at the first value past the limit. The
envelope of `bundle.json` is decoded before any signature is checked, and what it may
hold is bounded by the limits on records and signatures.

`bunkhouse check` applies the ones a policy directory can break before anything is
built (C1). The chain limit has no way around it in v1.0: there is no chain migration.
At one new record every 90 days, 1,024 records last about 250 years. At one a week
they last about 19.

### New formats

The formats are closed on purpose. A reader that skipped a signed member it did not
know would act on part of what was signed, so no reader skips one.

- A reader refuses an outer `format` it does not know, a `domain` it does not know, a
  keys file or account table of a version it does not know, and an anchor whose tag is
  not `bha1`. It says which value it found and which it reads. A host that refuses a
  bundle keeps its checkpoint and reports the refusal on every tick.
- A new member comes only with a new `format`, or a new domain for a signed object.
- A new format is rolled out side by side. Agents that read it are installed first. The
  builder then publishes both formats, each as its own object beside the other, with
  one `serial` and `issued_at`, and a host reads the newest format its agent knows. The
  builder stops publishing the old format only when no enrolled host still reads it.
- What a new feature does in an older format, left out or withheld, is decided with
  that feature, and is always the reading that fails closed.

## Admins chain

One record per version of `admins.yaml`. Domain `bunkhouse-admins-v1`.

```json
{
  "domain": "bunkhouse-admins-v1",
  "org_id": "org-7f3k2m9xq4",
  "version": 3,
  "prev": "sha256:9f2c...",
  "epoch": 1,
  "created_at": 1797499800,
  "quorum": {"admins": 2, "approval": 1, "privileged": 1},
  "ttl": {"login": 604800, "privileged": 86400},
  "admins": [
    {"name": "priya", "keys": ["sk-ecdsa-sha2-nistp256@openssh.com AAAA..."]},
    {"name": "tim", "keys": ["sk-ssh-ed25519@openssh.com AAAA...", "sk-ssh-ed25519@openssh.com AAAA..."]}
  ],
  "bundle_keys": [{"id": "build-2026-12", "ed25519": "6Hk0...", "not_after": 1803859200}]
}
```

| Member | Rule |
| :-- | :-- |
| `domain` | `bunkhouse-admins-v1` |
| `org_id` | org id |
| `version` | integer, 1 for the first record |
| `prev` | hash of the previous record. Absent in version 1, required otherwise. |
| `epoch` | integer, at least 1 |
| `created_at` | Unix seconds, set by `bunkhouse sign` |
| `quorum` | `admins`, `privileged`, `approval`: each an integer from 1 to the number of admins |
| `ttl` | `login`, `privileged` in seconds: 300 ≤ `privileged` ≤ `login` ≤ 2592000 |
| `admins` | 1 to 32 entries, sorted by `name` |
| `admins[].name` | follows the username pattern. It is a label (C1). |
| `admins[].keys` | 1 to 4 SSH keys of the four allowed types, or of the two `sk-` types when `require_security_keys` is present, sorted. No key appears twice in the record. |
| `require_security_keys` | optional. When present it is `true`, and every admin key in the record is of an `sk-` type. |
| `bundle_keys` | 1 to 8 entries, sorted by `id`. No `ed25519` value appears twice. |
| `bundle_keys[].id` | bundle key id |
| `bundle_keys[].ed25519` | Ed25519 key |
| `bundle_keys[].not_after` | Unix seconds, at most `created_at` + 7776000 (90 days) |

**Links.** Version 1 is signed by `quorum.admins` of its own admins. For every later
record R with previous record P, all of these must hold:

1. R passes as an admin-signed object under P's admins and P's `quorum.admins`.
2. `org_id` equals P's, `version` is P's plus one, and `prev` is the hash of P.
3. `epoch` is P's or P's plus one. `created_at` is not earlier than P's.
4. A bundle key that is in both P and R, by `id` or by `ed25519`, has the same `id`,
   `ed25519` and `not_after` in both.
5. R obeys the table above.

**Bundle keys are never reused.** A bundle key, by `id` and by `ed25519`, has one
`not_after` for the life of the chain. Once a record leaves a key out, the key is
**retired**: neither its `id` nor its `ed25519` value may appear in any later record. A
longer life is a new key under a new `id`.

- `bunkhouse sign` and `bunkhouse check` enforce this over the whole chain, from
  version 1. The scan needs no trust, because it only looks for a repeat.
- A host enforces it over the records it walks, from its pinned record to the head. It
  keeps a durable set of the retired keys it has seen, by `id` and by `ed25519` (C3,
  [What the host remembers](C3-host-behaviour.md#what-the-host-remembers)), and a
  record that lists one of them fails.
- Example: version 3 lists `build-2026-12`, which expires on 1 March. Version 4 leaves
  it out. Version 5 lists the same `ed25519` value again under the name `build-2027-03`,
  expiring on 1 June. Link rule 4 alone would pass this, because it compares only
  neighbours. Version 5 fails `bunkhouse check`, and it fails on every host that walked
  version 4.
- A host that was pinned at version 4 or later is not covered
  ([L12](security-model.md#limits)).
- The rule is there because listing an old key again would bring a stolen old key
  back to life.

**A record cannot be dated ahead.** `bunkhouse sign` sets `created_at` from the
signer's clock. A host rejects a chain whose head has `created_at` more than 300
seconds ahead of its wall clock, and `bunkhouse check` does the same with its own
clock. `created_at` never goes down along the chain, so this bounds every record. A
record can then not be dated ahead to stretch a key's 90 days.

**A signing key stays with one name.** Over the whole chain, a signing key that has
appeared under one admin name never appears under another. `bunkhouse sign` and
`bunkhouse check` enforce this from version 1. The `admin` label of a signature is
outside the signed bytes, so a key that moved could make an old signature count for a
second person.

**Pinning.** A host stores `org_id` and the hash and version of the head it last
accepted. A bundle's chain must contain that record exactly once, and each record after
it must pass the link rules in turn. Records before it are ignored. The host then pins
the new head. Example: a host pinned at version 1 that meets a chain ending at version
3 checks version 2 against version 1 and version 3 against version 2, even if every
bundle key in version 2 has expired. If two different records both follow the pinned
one, each signed by a quorum, the host follows the first it accepts and rejects the
other from then on ([L9](security-model.md#limits)).

**Bundle keys expire.** `bunkhouse check` warns from 21 days before a key's
`not_after` (C1). If the last usable key expires before admins sign a replacement,
hosts accept no bundle until a record with a new key is published
([L32](security-model.md#limits)). They need no re-enrollment, and they keep reconciling
the checkpoint they hold.

**Every signed object names its record.**
The snapshot and every ticket carry `admins_head`: the hash of the admins record they
were signed under. A host accepts one only if its `admins_head` equals the hash of the
chain's head, and then counts its signatures against the head's admins and quorum. A
snapshot that fails this rejects the bundle. A ticket that fails it is dropped.

- So every new admins record needs the snapshot signed again in the same change.
  `bunkhouse sign` does both: the snapshot's `admins_head` changes, so its content
  changed and `policy_serial` goes up by one.
- Tickets that were live stop working and are approved again, as new tickets.
- A signature made under an earlier record never counts later. Lowering a quorum does
  not make a ticket with too few signatures pass. Putting a removed admin's key back
  does not bring their old tickets back. Moving a key to another name is refused by the
  tools, and would not change the count on an old object either.
- Bundle keys last at most 90 days, and each rotation is an admins record. So the
  snapshot is signed again at least every 90 days.
- Example: the head is version 3 and `quorum.approval` is 2. A ticket carries only
  `priya`'s signature, so it is dropped. Version 4 lowers the quorum to 1. The ticket
  still names version 3, so it is still dropped.

**Losing the quorum.** If fewer than `quorum.admins` admins can still sign, the chain
cannot be extended ([L11](security-model.md#limits)).

## Where trust starts

A chain that signs itself proves only that it is consistent. Anyone with write access
to the policy directory can write a new one. So nothing trusts the chain in a copy of
the policy directory or in a bundle without an **anchor** that came from somewhere
else.

```
bha1:org-7f3k2m9xq4:3:5d0c0f3e8a41...:18:9a3f71c2d5e8...
```

The six parts, separated by colons: the format tag `bha1`, the `org_id`, the `version`
of one admins record, the 64 hex digits of that record's hash, a `policy_serial`, and
the 64 hex digits of the hash of the snapshot with that number. (Both hashes are cut
short here.) `bunkhouse sign` prints the current anchor after a signing, and
`bunkhouse check` can print it for a chain and snapshot it has just verified. Neither
prints an anchor for a record that has not reached its quorum.

A chain and a snapshot are trusted from an anchor when all of these hold:

1. The chain contains a record with the anchor's version and hash.
2. Every later record passes the link rules.
3. The snapshot is the anchor's snapshot or built on it: its hash is the anchor's, or
   following `prev` from it reaches the anchor's hash.

An older anchor stays valid; it trusts more history, and reaching it takes more
snapshots in between. A number alone would not do. An anchor that said "18 or later"
would accept either of two different snapshots numbered 18, and a 20 built on either.

**The snapshots in between.** A host takes them from the bundle's `lineage` ("Outer
bundle"). A tool takes them from earlier accepted states of the policy directory, as
the builder does at a build (C1, check 9). Each is checked by its hash, so any copy
will do. A tool that cannot find one refuses, as it does for any snapshot that does
not pass rule 3.

**What an old anchor trusts** is [L10](security-model.md#limits). Move anchors forward
after removing an admin. Update the builder's anchor, and give the newest anchor to
every host that enrolls.

**Tools.** `check`, `build`, `sign`, `approve` and `secret` take the anchor from a
command-line option, the `BUNKHOUSE_ANCHOR` environment variable, or the user's own
configuration file. They never take it from the policy directory, and none of them
runs without one. The builder's anchor is configured outside the policy directory,
where a proposed change cannot change it. In addition `bunkhouse check` requires
`admins.chain.json` at the base to be a prefix of the chain in the change, record for
record and byte for byte.

Example: a proposed change replaces `admins.chain.json` with a new self-signed chain
that keeps the same `org_id`, and re-signs the snapshot under it. Every signature in
the proposed change verifies. `bunkhouse check` fails twice: the chain at the base is
not a prefix, and the anchor's record is not in the new chain.

**Genesis.** Only `bunkhouse init` creates version 1 of a chain. It refuses to run when
an anchor is configured anywhere (the option, the environment or the configuration
file), and when the policy directory already has an `admins.chain.json`. It prints the
first anchor. A policy directory with no chain is something a proposed change can
produce, so no other command treats a missing chain as a new organisation: without an
anchor they stop. C1 says what `init` writes.

- An anchor in the configuration file stops `init` whichever organisation it is for.
  Someone who already works with one organisation starts another with a separate
  configuration.
- What tools remember (next paragraph) is kept per `org_id` and does not stop `init`,
  which makes a new `org_id`.

**Tools remember the accepted policy only.** After each successful verification of the
base (the accepted policy as the tool last obtained it) a tool stores, in the user's
configuration directory and per `org_id`, the anchor of what it verified there: the
head, and the snapshot's number and hash. Nothing from a proposed change is
remembered. From then on it checks the base against the configured anchor and
against the remembered one, and refuses unless both trust it. Its memory is rewritten
only after both have. A tool therefore refuses a chain that does not contain the
newest head it has verified, and a snapshot that is not the newest it has verified or
built on it.

- Two anchors whose records have the same version and different hashes cannot both
  trust a base. They show a fork of the admins chain ([L9](security-model.md#limits)).

- Example: an admin's laptop has verified head 4 and snapshot 21. A stale copy of the
  policy directory with head 3 and snapshot 18 is refused by `bunkhouse secret`, so
  nothing is encrypted to a host that snapshot 21 removed.
- A new operator, whose tool remembers nothing, gets the current anchor from another
  admin. The policy directory is never the source.
- The builder usually keeps nothing between runs and relies on its configured anchor.
- The memory moves forward only from the base. Example: an admin runs
  `bunkhouse check` on a proposed change that signs snapshot 19, and goes back to the
  accepted policy, which is at 18. The memory still holds 18, and no tool refuses the
  accepted policy.
- A person can replace the memory by hand with an anchor that came from outside the
  policy directory: the builder's anchor, or another admin. That is the way out after
  a fork of the chain itself, and after someone with write access gets a snapshot
  published that is not built on what the tools remember. Example: every admin's tool
  remembers the accepted 19. Before it is built, someone with write access puts in its
  place another 19, signed on 18 in a change that was never accepted, and the builder
  publishes that one ([L8](security-model.md#limits)). Every tool refuses the base. Tim
  replaces his tool's memory with the builder's anchor, which names 18. His tool now
  shows the published 19 against 18, and he signs the change again as 20.

**What the signing tools do** is in
[C1](C1-policy-repo.md#signing-co-signing-and-the-release-check): `bunkhouse sign` and
`bunkhouse approve` sign only on top of the newest state the tool has verified. This
document fixes the format of what the tools write and what a host accepts.

**Enrollment.** `bunkhoused enroll` is given the anchor, the bundle location and the
host's kind, protected or delegated. The kind is that of the tags the host will have.

0. For a bundle repository read over SSH
   ([C3, "Fetching"](C3-host-behaviour.md#fetching)), the host first makes its
   identity and its fetch key. If the repository does not let
   the key read yet, the host prints its entry for `machines/enrolled.yaml` with the
   `fetch_key`, and changes nothing else on the host. An admin accepts the entry,
   which lets the key read. The host then goes on at step 1, at once if it is still
   waiting, else when enrollment is run again.
1. It fetches the bundle and verifies it as under "How a host verifies a bundle",
   using the anchor's record in place of a pinned record, and with stored counters of
   zero.
2. At step 8 the anchor's snapshot takes the place of a held one: the bundle's
   snapshot must be the anchor's snapshot or built on it through the bundle's
   `lineage` (rule 3 above). It also requires `issued_at + ttl.privileged` to be later
   than the host's clock. A host with a wrong clock, or offered an old bundle, does
   not enroll. Nor does a host given an anchor older than the bundle's `lineage`
   reaches: it is given a newer anchor. Nor does a host given a kind that is not the
   kind the snapshot gives one of its tags.
3. It records its kind, before it commits any snapshot. It then pins the head and
   stores the bundle's `serial` and `policy_serial`, and the snapshot's hash as the
   start of the next lineage check.
4. A new host is not in the signed `hosts` list yet, so it manages nothing. It prints
   its entry for `machines/enrolled.yaml`. Its tags take effect when a snapshot that
   lists it arrives, and only if they are of its kind. A snapshot that lists it under
   the other kind, the first one included, gets nothing from it (R5). So a signed
   snapshot that lists the same keys under the other kind, and was never accepted,
   cannot make the host operate under that kind.

A host whose records are in place keeps the kind it recorded when enrollment is run
again, and enrollment with the other kind is refused. A machine that is to change kind
is reinstalled and enrolled with new keys.

A host that loses its state, or whose time floor is wrong, is enrolled again. There is
no command that resets the floor. A host enrolled again starts from empty records: it
has no holds, no bindings, no kind and no owed teardowns until it records them again
([L1](security-model.md#limits)). What a host keeps is in C3
([What the host remembers](C3-host-behaviour.md#what-the-host-remembers)).

The limits of enrollment are [L31](security-model.md#limits) and
[L10](security-model.md#limits). Set the clock before enrolling, and enroll from the
newest anchor. From an older one, someone with a bundle key can hand the host a
never-accepted snapshot built on that anchor, and the host is then stranded ("Privileged
snapshot").

## Privileged snapshot

Domain `bunkhouse-privileged-policy-v1`. `bunkhouse sign` derives it from the files
of the policy directory.

```json
{
  "domain": "bunkhouse-privileged-policy-v1",
  "org_id": "org-7f3k2m9xq4",
  "epoch": 1,
  "admins_head": "sha256:5d0c...",
  "policy_serial": 18,
  "prev": "sha256:41d7...",
  "signed_at": 1797499800,
  "hosts": [
    {"name": "dev-1", "host_key": "ed25519:Rk9v...", "age_recipient": "age1...", "tags": ["dev"], "enrolled_at": 1797413400},
    {"name": "gpu-3", "host_key": "ed25519:mC5u...", "age_recipient": "age1...", "tags": ["gpu"], "enrolled_at": 1797413400},
    {"name": "inf-1", "host_key": "ed25519:Qx7p...", "age_recipient": "age1...", "tags": ["inference"], "enrolled_at": 1797413400}
  ],
  "tags": [
    {"name": "dev", "kind": "delegated"},
    {"name": "gpu", "kind": "protected", "admin_only": false, "standing_admins": ["tim-admin"], "allowed_local_groups": ["render"], "addons": ["postgres-roles"]},
    {"name": "inference", "kind": "protected", "admin_only": true, "standing_admins": ["priya-admin", "tim-admin"], "allowed_local_groups": [], "addons": []}
  ],
  "admin_accounts": [
    {"name": "priya-admin", "uid": 25007, "since": 3, "keys": ["sk-ecdsa-sha2-nistp256@openssh.com AAAA..."], "dotfiles": []},
    {"name": "sarah-admin", "uid": 25042, "since": 12, "keys": ["sk-ssh-ed25519@openssh.com AAAA..."], "dotfiles": []},
    {"name": "tim-admin", "uid": 25001, "since": 2, "keys": ["sk-ssh-ed25519@openssh.com AAAA...", "sk-ssh-ed25519@openssh.com AAAA..."],
     "dotfiles": [{"path": ".bashrc", "mode": 420, "hash": "sha256:7c1e..."}]}
  ],
  "secrets": [
    {"name": "aws-research", "generation": 1, "tags": ["gpu"], "readers": "group", "group": "ml-readers", "gid": 40112, "home_link": ".aws/credentials", "services": [], "restart": "manual"},
    {"name": "hf-token", "generation": 1, "tags": ["gpu"], "readers": "group", "group": "ml-research", "gid": 40107, "env_var": "HF_TOKEN", "services": [], "restart": "manual"},
    {"name": "models-deploy-key", "generation": 1, "tags": ["inference"], "readers": "root", "services": ["model-server.service"], "restart": "auto"}
  ],
  "revoked_approvals": []
}
```

| Member | Rule |
| :-- | :-- |
| `domain` | `bunkhouse-privileged-policy-v1` |
| `org_id` | org id, equal to the pinned one |
| `epoch` | integer, equal to the head's |
| `admins_head` | hash of the admins record the snapshot was signed under. It must equal the hash of the head. |
| `policy_serial` | integer, at least 1. It is exactly the `policy_serial` of the snapshot that `prev` names, plus one. |
| `prev` | hash of the snapshot this one replaces ("`prev`" below): the same hash an anchor carries for that snapshot. Null in the first snapshot, numbered 1, and a hash in every other. |
| `signed_at` | Unix seconds when it was signed. Hosts only display it. |
| `hosts` | sorted by `name`. No two share a `host_key` or an `age_recipient`. |
| `hosts[].name` | host name |
| `hosts[].host_key` | host key |
| `hosts[].age_recipient` | age recipient |
| `hosts[].tags` | 1 to 16 tag names, sorted. Each is in `tags`, and all have the same `kind`. |
| `hosts[].enrolled_at` | Unix seconds |
| `tags` | sorted by `name` |
| `tags[].name` | tag name |
| `tags[].kind` | `protected` or `delegated` |
| `tags[].admin_only` | boolean. Required on a protected tag, absent on a delegated one. |
| `tags[].standing_admins` | admin account names, sorted, each in `admin_accounts`. May be empty. Required on a protected tag, absent on a delegated one. |
| `tags[].allowed_local_groups` | local group names, sorted, at most 16. None is a refused local group ([C1](C1-policy-repo.md#names)). Empty when `admin_only` is true. Required on a protected tag, absent on a delegated one. |
| `tags[].addons` | add-on names, sorted. May be empty. Required on a protected tag, absent on a delegated one. |
| `tags[].shared_folders` | optional, and only on a protected tag: 1 to 16 entries, sorted by `path`, left out when the tag has none. Absent when `admin_only` is true. Each entry has `path` (a shared folder path, [C1](C1-policy-repo.md#machinestagyaml)), `group` and `gid` (a group name and an integer in 40100-59999), and may have `needs_mount` (a path of the same form that is the folder or a directory above it) and `read_only_for` and `read_only_gid` (both or neither: another group's name and GID). No path is another's or inside another's. |
| `tags[].nfs_exports` | optional, and only on a protected tag: 1 to 8 entries, sorted by `name`, left out when the tag has none. Absent when `admin_only` is true. Each entry has `name` (an NFS export name, [C1](C1-policy-repo.md#names)) and `path` (an NFS path: the form of a shared folder path), and may have `network` (1 to 16 networks in CIDR form as [C1](C1-policy-repo.md#machinestagyaml) writes them, sorted, no two the same, none of prefix length 0; absent when the export is open to its mounts' tailnet addresses), `address` (a host name in lower case or an IP address) and `homes` (`true`, absent when false). No path is another's or inside another's. |
| `tags[].nfs_mounts` | optional, and only on a protected tag: 1 to 16 entries, sorted by `path`, left out when the tag has none. Absent when `admin_only` is true. Each entry has `from` (a tag name), `export` (an NFS export name) and `path` (an NFS path). `from` names a tag in `tags` of the same kind that has an export of that name. No path is another's or inside another's, and no two entries name the same export. |
| `admin_accounts` | sorted by `name`. No two share a `uid`. |
| `admin_accounts[].name` | admin account name. Not one that "Identity" refuses. |
| `admin_accounts[].uid` | integer in 25000-39999 |
| `admin_accounts[].since` | integer from 1 to the snapshot's `policy_serial`: the number of the snapshot that added the account or last reinstated it ("Suspended, held, revoked"). |
| `admin_accounts[].keys` | 1 to 8 SSH keys of the login types, sorted. A key appears under one account only. |
| `admin_accounts[].dotfiles` | sorted by `path`, at most 32 entries, may be empty. Each entry has `path` (under the rule for `dotfiles.files` in the outer payload, and neither `.ssh/authorized_keys` nor `.ssh/authorized_keys2`), `mode` (420 or 493) and `hash` (the hash of the file's bytes). |
| `secrets` | sorted by `name` |
| `secrets[].name` | secret name |
| `secrets[].generation` | integer, at least 1 |
| `secrets[].tags` | 1 or more tag names, sorted, each in `tags` |
| `secrets[].readers` | `root` or `group`. A third value, `signed`, is reserved for signed reader lists after v1.0. Until it is defined, a snapshot that uses it is rejected. |
| `secrets[].group`, `secrets[].gid` | group name and an integer in 40100-59999. Both required when `readers` is `group`, both absent otherwise. |
| `secrets[].env_var`, `secrets[].home_link` | optional, and allowed only when `readers` is `group` |
| `secrets[].services` | unit names, sorted, at most 16. May be empty. Allowed with either value of `readers`. |
| `secrets[].restart` | `manual` or `auto` |
| `revoked_approvals` | approval ids, sorted, no duplicates: the revoked tickets |

A delegated tag carries nothing but its name and kind. What its members get is in the
outer payload.

**`prev`** names the snapshot that this one replaces: the snapshot at the base (the
accepted policy as the tool last obtained it) when this one was signed.
`policy_serial` is exactly that snapshot's plus one, always.

- **The hash of a snapshot** is the SHA-256 of its payload bytes ("Encodings"),
  written as a hash ("Value rules"). Signatures are not part of it. `prev` holds that
  hash, an anchor holds its hex digits, and a host's checkpoint keeps it.
- **A link** is one step along `prev`: snapshot B links to snapshot A when B's `prev`
  is A's hash and B's `policy_serial` is A's plus one. B is **built on** A when a run
  of one or more links leads from B to A. Nobody can make other bytes with A's hash,
  so B's signatures fix A as well, and a link needs no signature of its own.
- **Signing again on a proposed change replaces its earlier attempt.** The new
  snapshot has the same `prev` and the same number. A proposed change therefore never
  carries a chain of its own. The earlier attempt is an abandoned signed object, like
  any signed change that is never accepted.
- **Hosts check `prev`.** A host takes a new snapshot only if it is the one it holds
  or is built on it (step 8). It finds the snapshots in between in the bundle's
  `lineage` ("Outer bundle"). That `prev` names the base's snapshot is checked by the
  release check (C1, check 9).

Example. `inf-1` holds snapshot 18, with hash `sha256:41d7...`. The accepted policy
has moved to 19 and then 20, and `inf-1` missed the bundle with 19. The next bundle
carries 20 in `privileged` and 19 in `lineage`. 20's `prev` is the hash of 19, and
19's `prev` is `sha256:41d7...`, so `inf-1` takes 20.

**`addons`, `shared_folders`, `nfs_exports`, `nfs_mounts`, `services` and `restart`**
are signed here and used by C3 ([Add-ons](C3-host-behaviour.md#add-ons),
[Shared folders](C3-host-behaviour.md#shared-folders),
[NFS exports and mounts](C3-host-behaviour.md#nfs-exports-and-mounts),
[Services](C3-host-behaviour.md#services)).
Neither `services` nor `restart` is part of a secret's scope.

**Derivation.** One algorithm, used by `bunkhouse sign` to produce the snapshot and by
`bunkhouse check` to compare. File formats are in C1.

1. `org_id` and `epoch` from `admins.yaml`. `admins_head` is the hash of the last
   record in `admins.chain.json`. When `admins.yaml` has changed, `bunkhouse sign`
   adds the new record first.
2. `hosts`: one entry per host in `machines/enrolled.yaml`, with the `tag:` prefix taken
   off each tag and `enrolled_at` as Unix seconds.
3. `tags`: one entry per `machines/<tag>.yaml`. A file without `kind` is `protected`.
   For a protected tag, `admin_only` defaults to `false`, each `user:<name>` in
   `standing_admins` becomes `<name>-admin`, and `allowed_local_groups` and `addons`
   default to empty. `shared_folders` is left out when the file has none. Each entry
   has the `group:` prefix taken off its groups, and `gid` and `read_only_gid` are
   those groups' GIDs in `groups.yaml`. `nfs_exports` and `nfs_mounts` are left out
   when the file has none; exports are sorted by `name` with each `network` sorted,
   mounts by `path`, and `from` has the `tag:` prefix taken off.
4. `admin_accounts`: one entry per `people/admin-keys/<username>.pub`. The name is
   `<username>-admin`, the UID is that person's `uid` in `people/people.yaml` plus
   15000, and the keys are the file's keys, parsed and re-rendered without their
   comments. The person's `status` is not looked at. `since` has no source file. For
   an account that the snapshot named by `prev` already has, it is copied from there.
   For an account that it does not have, and for an account that is being reinstated,
   it is the `policy_serial` of the snapshot being written. `dotfiles`
   has one entry per file under `people/admin-dotfiles/<username>/`: its path
   relative to that directory, mode 493 if it is executable in the policy directory
   and 420 otherwise, and the hash of its bytes.
5. `secrets`: one entry per secret in `secrets/access.yaml` that is not marked
   `status: removed`. `generation` is copied. `tags` comes from `machines`, with the
   `tag:` prefix taken off. With a `reader_group`: `readers` is `group`, with the
   group's name and GID, and `env_var` and `home_link` are copied when present.
   Without: `readers` is `root`. `services` is copied, and is empty when the entry has
   none. `restart` is copied, and is `manual` when the entry has none.
6. `revoked_approvals`: one entry per line of `approvals/revoked`.
7. Sort every array as the table says.

`bunkhouse check` derives steps 1 to 7 and compares them with the signed file. It takes
`policy_serial`, `prev`, `signed_at` and each account's `since` from the signed file,
and checks them against the base (C1). The first snapshot of an organisation,
written by `bunkhouse init`, has `policy_serial` 1, a null `prev` and five empty lists.

**Three modes.** C1 defines them
([C1](C1-policy-repo.md#signing-co-signing-and-the-release-check)), and the names are
used in both contracts. What each does to the snapshot's bytes:

- **Authoring** (`bunkhouse sign`). It derives the snapshot, and a new admins record
  first if `admins.yaml` changed. If the derived content differs from the snapshot at
  the base it sets `prev` to that snapshot's hash, `policy_serial` to its number plus
  one and `signed_at` to the current time.
- **Co-signing.** A second admin adds a signature to bytes that already exist. The
  tool verifies that those bytes equal the derivation, and changes nothing else:
  `policy_serial`, `signed_at` and every other byte of the payload stay.
- **Release check** (`bunkhouse check`). Everything, the quorum included.

A **bump** is authoring with unchanged content: the next `policy_serial`, a new `prev`
and `signed_at`, nothing else. It puts a snapshot in the accepted policy that an
abandoned signed change is not built on. A **reinstatement** is authoring that sets
`since` to the new `policy_serial` for the accounts the admin names, which ends the
holds on them ("Suspended, held, revoked"). It is a change of content.
`bunkhouse sign` has no way to choose the number.

**A signature authorises, wherever the file is.** A host cannot see the policy
directory. A signed snapshot or admins record in a proposed change that was never
accepted verifies exactly like the accepted one on a host that holds what it was built
on, and anyone who holds a bundle key can deliver it ([L7](security-model.md#limits)).

- Sign last, on the state that will be accepted.
- If a signed change is abandoned, bump the snapshot of the accepted policy once, and
  get the bump published. A host that takes the bump refuses the abandoned snapshot
  from then on, because it is not built on the bump.
  - Once the bump is published, the route through write access to the policy
    directory is closed: the abandoned snapshot's `prev` does not name the published
    snapshot, so the release check refuses it ([L8](security-model.md#limits)).
  - Until a host takes the bump, someone with a bundle key can still hand it the
    abandoned snapshot, which is built on what the host holds. That host is then
    stranded (below). No bump brings it back.
- A stolen bundle key is answered by replacing it. That starts a new admins record,
  which ends every snapshot signed under the old one.
- A host that followed an abandoned admins record is enrolled again, as a stranded
  host is ([L9](security-model.md#limits)).

**Two snapshots with one number: a policy fork.** If two proposed changes both sign
`policy_serial` 19 with different content, then once one is accepted the other fails
`bunkhouse check`, which requires a higher number than at the base whenever the content
differs. It is signed again as 20. That keeps the accepted policy in order. It does
not take back the signature on the other 19.

A host that holds snapshot S and is offered a snapshot that is neither S nor built on
S keeps its own and rejects the bundle (step 8). If S is built on the offered
snapshot, that snapshot is **older**, not a fork, and the host reports it as older.
Otherwise, unless the bundle's `lineage` stops short of S's number, the host reports
a **policy fork** in `bunkhouse status`. The report is distinct from an ordinary
rejection, because the host will reject every later snapshot of that line, whatever
its number.

**A stranded host** holds a snapshot that was never accepted. It refuses the accepted
line from then on, also when the accepted policy's number is two or more ahead of its
own. The cure is to enroll it again from the newest anchor ("Where trust starts").

Example: one proposed change signs a 19 that makes `sarah-admin` a standing admin.
Another signs a 19 that deletes her admin account, and only that one becomes the
accepted policy. Someone with a bundle key and a copy of the first change delivers its
snapshot to `inf-1`, which is still at 18. `inf-1` accepts that snapshot, and from then
on rejects the accepted policy's 19, and the 20 and 21 signed on top of it, and reports
a policy fork. Admins enroll `inf-1` again from the newest anchor, which names 21, and
it takes the accepted line.

**Step 4 ignores status on purpose.** If it did not, the sync job marking someone
removed would change the derived snapshot, `bunkhouse check` would fail, and the bundle
that removes them could not be built.

## Approval ticket

Domain `bunkhouse-approval-v1`. Stored in the policy directory as
`approvals/<approval_id>.json`. A ticket makes one admin account active on one
protected tag, or on one host, for a limited time.

```json
{
  "domain": "bunkhouse-approval-v1",
  "org_id": "org-7f3k2m9xq4",
  "epoch": 1,
  "admins_head": "sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8",
  "approval_id": "apr-01jf3k9t7q2m8x4v6b0n5c1d2e",
  "account": "sarah-admin",
  "uid": 25042,
  "target": {"tag": "inference"},
  "min_policy_serial": 18,
  "issued_at": 1797499800,
  "expires_at": 1797514200,
  "reason": "debug OOM on inf-1"
}
```

| Member | Rule |
| :-- | :-- |
| `domain` | `bunkhouse-approval-v1` |
| `org_id` | org id |
| `epoch` | integer, at least 1 |
| `admins_head` | hash |
| `approval_id` | approval id |
| `account` | admin account name |
| `uid` | integer in 25000-39999 |
| `target` | an object with exactly one member: `tag` (a tag name) or `host_key` (a host key) |
| `min_policy_serial` | integer, at least 1 |
| `issued_at`, `expires_at` | Unix seconds. `expires_at` is later than `issued_at` by at most 604800 (7 days). |
| `reason` | reason |

A ticket is **well-formed** when its envelope is well-formed and within the limits, and
its payload obeys this table. All of that can be checked from the ticket alone. A
bundle with an element of `approvals` that is not a well-formed ticket is rejected: an
honest builder never includes one.

A ticket carries no keys. The account's keys are whatever the snapshot lists for it at
the time, so there is one key set and nothing to merge.

A host **honours** a well-formed ticket while all of these hold:

1. `org_id` equals the pinned one, `epoch` equals the head's, and `admins_head` equals
   the hash of the head.
2. It passes as an admin-signed object under the head, with `quorum.approval`.
3. `issued_at` ≤ `now` < `expires_at`.
4. `approval_id` is not revoked: it is not in the snapshot's `revoked_approvals` and not
   among the revocations the host remembers.
5. The snapshot the host holds has `policy_serial` of at least `min_policy_serial`.
6. The host is a protected host, and `target` names one of its signed tags or its own
   `host_key`.
7. `account` is in the snapshot's `admin_accounts` with the same `uid`.
8. The account is not held on this host.

What happens to a ticket that fails:

- Rules 1 and 2 cannot change while the host holds this bundle. A ticket that fails
  one is **dropped** and reported, and the rest of the bundle is unaffected.
- A ticket that fails rule 3 only because it has not started is honoured when its time
  comes, with no new bundle needed.
- A ticket whose `min_policy_serial` is above the snapshot's is not honoured now. It is
  looked at again with the next bundle, which carries it again.
- A host keeps no ticket apart from the bundle it holds. A ticket that is not in the
  checkpoint's `approvals` does not exist for that host.

While a ticket is honoured it is a source for the account (C3,
[Active or locked](C3-host-behaviour.md#active-or-locked)). The account still needs an
active owner.

- `bunkhouse approve` sets `admins_head` to the hash of the head and
  `min_policy_serial` to the current `policy_serial`. A host that has not yet seen that
  snapshot does not honour the ticket.
- Before it asks for a touch, `bunkhouse approve` shows the three quorums and what is
  still outstanding for removed people (C1), as `bunkhouse sign` does.
- A ticket signed under an earlier admins record, or in an earlier epoch, fails rule 1.
  It is dropped and must be approved again, as a new ticket with a new ID.

**A ticket follows the account and the tag.** This is intended, and the tools show it
([L14](security-model.md#limits)).

- A ticket names an account. The keys are whatever the snapshot gives that account
  when the ticket is used. A ticket approved while `sarah-admin` had one key also
  covers a second key that a later snapshot adds. Removing a key ends the account's
  sessions (R14); adding one does not.
- A tag target covers every host that carries the tag while the ticket runs, including
  a host that was enrolled after the ticket was signed.
- `min_policy_serial` is a lower bound. It does not tie the ticket to one snapshot.
- An admin account that is deleted and later created again has the same name and UID,
  so an unexpired ticket would follow it. While the account is out of the snapshot no
  ticket for it is honoured. When a key file is deleted, `bunkhouse sign` lists the
  account's live tickets, and no check makes the admin revoke them.
- Before it asks for a touch, `bunkhouse sign` lists the live tickets that a change to
  an account's keys or to a tag's hosts affects. An admin who does not want the ticket
  to follow the change revokes it in the same change.

**Revoking.**

- `bunkhouse approve --revoke` writes the ticket's ID as a line of
  `approvals/revoked`. An admin then signs, and the snapshot carries it. Nothing
  about a revocation is read from the ticket's file, and no clock is involved.
- **A revocation lasts as long as the admins record the ticket names.** A ticket
  counts only while its `admins_head` is the head, so a new admins record ends every
  earlier ticket, revoked or not. Until then a line stays in `approvals/revoked`
  (C1).
- An `approval_id` never repeats. `bunkhouse approve` draws each ID at random, a
  ticket file is named by its ID, and `bunkhouse check` refuses a new ticket whose ID
  is on a line of `approvals/revoked` (C1; [L25](security-model.md#limits)).
- A host remembers every revoked `approval_id` it has accepted, and forgets them only
  when it commits a bundle with a later admins record. The record is C3's
  ([What the host remembers](C3-host-behaviour.md#what-the-host-remembers)). Example:
  snapshot 19 revokes a ticket that expires at 13:30:00Z; snapshot 20, signed under
  the same admins record, leaves the entry out by mistake. Hosts that applied 19
  still refuse the ticket.
- **Leaving a ticket out is not revoking it.** Deleting a ticket's file, or leaving a
  ticket out of a bundle, withdraws it on hosts for now (R1). The ticket is still
  signed ([L15](security-model.md#limits)). To end a ticket early for certain, revoke
  it.

## Secrets

Three parts of a secret have three different sources.

| Part | Source | Signed |
| :-- | :-- | :-- |
| Which tags it goes to, whether a group reads it and which one, `env_var`, `home_link`, its `generation`, `services`, `restart` | `secrets` in the snapshot | yes |
| Who is in the reader group | `groups` in the outer payload | no |
| The encrypted value | `secrets` in the outer payload | no, but it must name its signed scope |

### A secret names its signed scope

The plaintext of every secret is a document with two strings:

```yaml
scope: "sha256:<64 hex>"
value: hf_AbCd...
```

The file that holds it follows the closed SOPS profile in
[C1](C1-policy-repo.md#the-sops-profile). Its top-level keys are exactly `scope`,
`value` and `sops`. The secret's name and generation are not inside the document. The
scope covers both.

**The scope** of a secret is computed from its entry in the signed snapshot and from
the admins record at the head. Build an object with exactly these members:

| Member | Value |
| :-- | :-- |
| `org_id` | the `org_id` of the admins record, which the snapshot's equals |
| `name` | the entry's `name` |
| `generation` | the entry's `generation` |
| `tags` | the entry's `tags`, sorted |
| `readers` | the entry's `readers`: `root` or `group` |
| `group` | the entry's `group`, or null when `readers` is `root` |
| `gid` | the entry's `gid`, or null when `readers` is `root` |

Take the object's canonical bytes ("Canonical bytes"). The scope is `sha256:` followed
by the 64 lowercase hex digits of the SHA-256 of those bytes. `env_var`, `home_link`,
`services` and `restart` are not part of it. The object is never stored or sent, only
its digest.

Worked example: the entry for `hf-token` in the snapshot under "Privileged snapshot".
The object:

```json
{"org_id": "org-7f3k2m9xq4", "name": "hf-token", "generation": 1, "tags": ["gpu"],
 "readers": "group", "group": "ml-research", "gid": 40107}
```

Its canonical bytes are these 127 bytes, on one line with no trailing newline:

```
{"generation":1,"gid":40107,"group":"ml-research","name":"hf-token","org_id":"org-7f3k2m9xq4","readers":"group","tags":["gpu"]}
```

So its scope is
`sha256:132b314b71564cd1cdd2178aa4ee89c59c3d33ca0eec22f17daf1b4a90607dd6`.

Second example, a root-only secret: the entry for `models-deploy-key` in the same
snapshot. Its `group` and `gid` are null, and the canonical bytes are these 131 bytes:

```
{"generation":1,"gid":null,"group":null,"name":"models-deploy-key","org_id":"org-7f3k2m9xq4","readers":"root","tags":["inference"]}
```

Its scope is `sha256:83c52772a69f6c7d088075c83bbccdb0ae0568b3f64f74a1dd27eddece32cd0b`.

**One check, everywhere.** A host delivers a secret, `bunkhouse secret get` shows one,
and a recipient sync re-encrypts one, only if the document's `scope` equals the scope
computed from the signed snapshot in hand. Otherwise it is refused and reported.

A host delivers a secret called N only if all of these hold:

1. The snapshot has a secret N with at least one of the host's tags.
2. The outer payload has a secret N, and its file obeys the SOPS profile.
3. It decrypts with the host's key and its message authentication code verifies.
4. The decrypted `scope` equals the scope computed for N from the snapshot.

If any of these fails, N is not delivered, any copy delivered earlier is removed, and
the failure is reported with its reason.

- `generation` stays in the entry as the rotation counter. Raising it changes the
  scope, so every older file stops being deliverable.
- After any change to a member of the scope, the file must be written again with
  `bunkhouse secret set`. That command takes the scope from the signed snapshot, so it
  runs after `bunkhouse sign`. Until the file is written again, hosts refuse it under
  rule 4 and the secret is withdrawn from them.

**The decryptor.** The host uses its own small decryptor, written to the SOPS profile
and tested against it, never the upstream `sops` library.

Example. `hf-token` goes to `tag:gpu` and is readable
by `ml-research`. Suppose `tag:gpu` also gets a root-only secret, `backup-key`, so both
are encrypted to the same hosts. Someone puts the encrypted file of `backup-key` in the
outer payload under the name `hf-token`. On `gpu-3` the file decrypts and its
authentication code verifies, but the decrypted `scope` is the one computed for
`backup-key`, not the one for `hf-token`. Rule 4 fails and nothing is delivered. The
fields of two files cannot be mixed either: each file's values are encrypted under that
file's own data key, each value is tied to its key name, and the authentication code
covers them all.

Example. `backup-key` is root-only, at generation 1. Proposed change A changes its
tags, raises the generation to 2, signs a snapshot and encrypts a live credential.
Proposed change B makes the secret readable by `ml-research`, also raises the
generation to 2, and stores a value that is safe to share. B is accepted and A is
abandoned. Someone with a bundle key puts A's file into a bundle that carries B's
snapshot. The name and the generation agree, but A's file holds a scope computed with
`readers` as `root`, and B's snapshot gives a scope computed with `ml-research`. Rule 4
fails and the live credential does not reach the group. The file from generation 1,
put back, fails the same way.

What the scope does **not** give is in security-model.md:
[L18](security-model.md#limits), [L19](security-model.md#limits) and
[L20](security-model.md#limits).

How a secret reaches a reader group, who its readers are on a host, and how it is
handed to the units in `services` is in C3
([Delivery to a reader group](C3-host-behaviour.md#delivery-to-a-reader-group),
[Readers](C3-host-behaviour.md#readers), [Services](C3-host-behaviour.md#services)).

## Outer bundle

`bundle.json` is an envelope with the admins chain beside the payload, so a host can
establish the bundle keys before it parses anything a bundle key signed:

```json
{
  "admins_chain": [ <envelope>, <envelope>, ... ],
  "payload": "<base64>",
  "signatures": [ {"key_id": "build-2026-12", "ed25519": "..."} ]
}
```

`admins_chain` holds every record from version 1 to the head, in order of `version`.
The payload, once decoded:

```json
{
  "format": 1,
  "org_id": "org-7f3k2m9xq4",
  "epoch": 1,
  "serial": 4812,
  "issued_at": 1797500100,
  "source_id": "a1381420c5e7",
  "admins_head": "sha256:5d0c...",
  "privileged": <envelope>,
  "lineage": [
    {"snapshot": "<base64 of the payload of snapshot 19>", "last_carried": 1797413700}
  ],
  "approvals": [ <envelope>, ... ],
  "accounts": [
    {"username": "batch-runner", "uid": 10043, "service": true, "gecos": "Batch runner",
     "shell": "/bin/bash", "status": "active", "keys": []},
    {"username": "sarah", "uid": 10042, "subid_start": 1881800704, "gecos": "Sarah Chen",
     "shell": "/usr/bin/zsh", "status": "active",
     "keys": ["sk-ssh-ed25519@openssh.com AAAA..."],
     "dotfiles": {"repo": "https://<host>/<user>/dotfiles", "method": "chezmoi"}}
  ],
  "groups": [
    {"name": "engineering", "gid": 40111, "members": ["priya", "sarah", "tim"]},
    {"name": "ml-research", "gid": 40107, "members": ["priya", "sarah"]}
  ],
  "tags": [
    {"name": "dev", "login": ["priya", "sarah", "tim"],
     "sudo": ["priya", "sarah", "tim"],
     "local_groups": [{"group": "docker", "members": ["priya", "sarah", "tim"]}],
     "addons": ["postgres-roles"]},
    {"name": "gpu", "login": ["priya", "sarah"],
     "local_groups": [{"group": "render", "members": ["priya", "sarah"]}],
     "user_limits": {"memory_max": 68719476736, "cpu_quota": 1600, "tasks_max": 4096}},
    {"name": "inference", "login": [], "local_groups": []}
  ],
  "secrets": [{"name": "hf-token", "sops": "<base64 of the SOPS file>"}],
  "dotfiles": {
    "files": [{"path": ".bashrc", "mode": 420, "content": "<base64>"}],
    "accounts": [
      {"username": "sarah",
       "files": [{"path": ".vimrc", "mode": 420, "content": "<base64>"}]}
    ]
  },
  "admin_dotfiles": [{"hash": "sha256:7c1e...", "content": "<base64>"}]
}
```

(The example is cut short: `priya` and `tim` are missing from `accounts`, three groups
from `groups`, and two secrets from `secrets`.)

| Member | Rule |
| :-- | :-- |
| `format` | 1 |
| `org_id`, `epoch` | equal to the pinned `org_id` and the head's `epoch` |
| `serial` | integer, at least 1 |
| `issued_at` | Unix seconds when the bundle was built |
| `source_id` | source id. It names the state of the policy directory that the bundle was built from. Whoever holds the policy directory chooses its form. Hosts do not interpret it. |
| `admins_head` | hash of the last record in `admins_chain` |
| `privileged` | the snapshot's envelope |
| `lineage` | at most 1,024 entries, may be empty: the snapshots that `privileged` is built on, oldest first, back as far as the builder carries them. The last entry is the snapshot that `privileged`'s `prev` names, and each earlier entry is the snapshot that the next one's `prev` names. Empty when the first snapshot of an organisation is in `privileged`. |
| `lineage[].snapshot` | base64 of a snapshot payload, without its signatures. Its hash is the SHA-256 of the decoded bytes. Hosts read only `domain`, `org_id`, `policy_serial` and `prev` from it. |
| `lineage[].last_carried` | Unix seconds: the `issued_at` of the published bundle that the builder read when it added this entry. For a snapshot that was published, that is the last bundle that carried it in `privileged`. On a first publish or a recovery, it is the new bundle's own `issued_at`. Only the builder reads it. |
| `approvals` | at most 256 well-formed tickets, sorted by the `approval_id` in each payload |
| `accounts` | sorted by `username`. No two share a `uid` or a `subid_start`. |
| `accounts[].username` | username |
| `accounts[].uid` | integer in 10000-24999 |
| `accounts[].subid_start` | optional. 1879048192 plus a multiple of 65536, at most 2147287040. |
| `accounts[].service` | optional: `true` for a service account, left out for a person |
| `accounts[].gecos` | gecos |
| `accounts[].shell` | shell. The builder writes `/bin/bash` when none is set. |
| `accounts[].status` | `active` or `removed` |
| `accounts[].keys` | SSH keys of the login types, sorted, at most 16. Empty when `status` is `removed`. |
| `accounts[].dotfiles` | optional: `repo` (repo URL) and `method` (`chezmoi`, `yadm`, `stow` or `install.sh`), both required when it is present |
| `groups` | sorted by `name`. No two share a `gid`. No group has the name of an account. |
| `groups[].name`, `groups[].gid` | group name; integer in 40100-59999 |
| `groups[].members` | usernames from `accounts`, sorted. Nesting is already flattened. |
| `tags` | sorted by `name`. Every name is in the snapshot's `tags`. |
| `tags[].login` | usernames from `accounts`, sorted. May be empty. Empty for a tag the snapshot marks `admin_only`. |
| `tags[].sudo` | usernames from `accounts`, sorted. May be empty. Required when the snapshot says the tag is delegated, absent when it says protected. |
| `tags[].local_groups` | sorted by `group`. Required on every tag, and may be empty. Each entry has `group` (a local group name that is not the name of any entry in `groups`) and `members` (usernames from `accounts`, sorted). On a tag the snapshot marks protected, every `group` must be in that tag's `allowed_local_groups`. |
| `tags[].addons` | add-on names, sorted. May be empty. Required when the snapshot says the tag is delegated, absent when it says protected, where the snapshot carries it. |
| `tags[].user_limits` | optional, on either kind of tag: an object with at least one of `memory_max` (an integer of bytes, 268435456 to 1125899906842624), `cpu_quota` (an integer percent of one CPU, 1 to 409600) and `tasks_max` (an integer, 64 to 4194304), each left out when the tag does not set it. Left out when the tag sets no limit. Absent for a tag the snapshot marks `admin_only`. |
| `tags[].shared_folders` | optional, and only where the tag has `sudo`: 1 to 16 entries, sorted by `path`, left out when the tag has none. Each entry has `path` and `group` (a name from `groups`), and may have `needs_mount` and `read_only_for` (another name from `groups`), under the rules of the snapshot's `shared_folders`. A host takes the GIDs from `groups`. |
| `tags[].nfs_exports`, `tags[].nfs_mounts` | optional, and only where the tag has `sudo`, under the rules of the snapshot's, left out when the tag has none. A mount's `from` names a tag of this payload that has `sudo` and an export of that name. |
| `secrets` | sorted by `name`. Every name is in the snapshot's `secrets`. |
| `secrets[].sops` | base64 of the secret's SOPS file, which is at most 1 MiB |
| `admin_dotfiles` | sorted by `hash`, may be empty. Each entry has `hash` and `content`, the base64 of at most 64 KiB. The SHA-256 of the decoded content equals `hash`, and the `dotfiles` of at least one admin account in the snapshot lists that hash. All contents together are at most 4 MiB. |
| `dotfiles.files` | at most 1,000 entries, sorted by `path`. `path` is relative, of 1 to 8 segments matching `^[A-Za-z0-9._-]{1,64}$`, none equal to `.` or `..`. `mode` is 420 or 493. `content` is base64 of any bytes. The decoded contents together are at most 4 MiB. |
| `dotfiles.accounts` | optional: the own dotfiles of normal accounts. Sorted by `username`, at least 1 entry, left out when no account has any. The decoded contents of `dotfiles.files` and of every `dotfiles.accounts[].files` together are at most 8 MiB. |
| `dotfiles.accounts[].username` | a username from `accounts` whose `status` is `active` |
| `dotfiles.accounts[].files` | 1 to 64 entries, sorted by `path`, each under the rule for `dotfiles.files`, with at most 64 KiB of decoded content |

- The outer payload has no member that can describe an admin account. A username ending
  in `-admin` breaks the username rule, and a UID of 25000 or more is out of range, so
  either rejects the bundle. A local group name in `local_groups` may end in `-admin`:
  it names a group that exists on the machine, such as `incus-admin` on a delegated
  tag, and creates nothing.
- No account or group name starts with `bunkhouse-` or `systemd-`. Hosts check this
  themselves. The longer list of reserved names in C1 is checked only by
  `bunkhouse check`. Whatever that list says, a host checks each name and ID against
  the accounts and groups it really has (R9).
- People and service accounts differ only in `service`, which a host reads for
  per-person limits alone ([C3](C3-host-behaviour.md#per-person-limits)). A removed
  account stays in `accounts` with `status: removed`, so hosts keep a locked entry and
  tear it down.
- A removed account is a locked entry whatever the lists say. The builder leaves it out
  of every `members`, `login`, `sudo` and `local_groups` list; a host that finds one
  there ignores it.
- The builder writes an entry in `tags` for every tag of the snapshot. Where a tag's
  file leaves out `login`, `sudo` or `local_groups`, the builder writes an empty list.
  A host does not rely on that: R15 says how it reads a tag whose entry is missing.
- Emails and identity provider identifiers are left out. The bundle may sit on a public
  URL.

**How far back `lineage` reaches.** Every host whose last accepted bundle was issued
less than 30 days ago can follow `lineage` from the new snapshot to its own. 30 days
(2,592,000 seconds) is the longest `ttl.login` can be, so this covers a host whose
checkpoint carries a longer `ttl.login` than the head does now. The builder keeps
`lineage` that way from build to build:

1. It starts from the `lineage` of the published bundle.
2. If the snapshot being built is not the published one, it appends the published
   snapshot and then every accepted snapshot between it and the new one, oldest
   first. Each appended entry gets the published bundle's `issued_at` as
   `last_carried`.
3. It drops entries from the start while the first entry's `last_carried` is 30 days
   or more before the new bundle's `issued_at`, whatever `ttl.login` is.
4. If what is left breaks a limit, normally the one on the bytes of `bundle.json`, it
   drops more from the start, oldest first, until the bundle fits. It reports how far
   back the bundle now reaches.

The byte limit, not the limit of 1,024 entries, normally decides how far back
`lineage` reaches. Each entry is base64 inside the base64 payload, so a snapshot takes
about 1.8 times its size in `bundle.json`. Example: with snapshots of 1 MiB, about 36
entries fit in 64 MiB.

A first publish has no published bundle, and its `lineage` holds every accepted
snapshot that the new one is built on, up to the limits. Each entry gets the new
bundle's `issued_at` as `last_carried`. A recovery starts the same way, and its
entries get the same `last_carried`.

**A host further behind** finds that `lineage` does not reach its snapshot. It rejects
the bundle, reports in `bunkhouse status` that it is behind the lineage, and is
enrolled again from the newest anchor. Unless step 4 cut `lineage` short, such a host
had no bundle for 30 days or longer, so its normal logins and its admin accounts had
already lapsed, whatever `ttl.login` its checkpoint carried.

Example, with every time at noon. The last bundle with 18 in `privileged` was issued
on 2 March, and the last with 19 on 5 March. Since then the bundles carry 20. A bundle
issued on 8 March carries 18 and 19 in `lineage`. From 1 April it carries 19 only,
and 18 is still reached as 19's `prev`. From 4 April `lineage` is empty, and only 19
is reached, as 20's `prev`. `gpu-3` was switched off on 1 March while it held 18. It
catches up with any bundle issued before 4 April, and after that it is behind the
lineage. That holds whether `ttl.login` is 7 days or was lowered to 1 day on 3 March.

**What the builder guarantees.**

- Two builds of the same state of the policy directory may differ in these things and
  no others: `serial`, `issued_at`, which tickets are in `approvals` (a ticket that
  has expired by the later build is left out), how far back `lineage` reaches, and
  the signatures. The payload is in canonical form, although hosts do not require
  it.
- Tickets are written sorted by `approval_id`. A ticket is left out when its
  `expires_at` is at or before the bundle's `issued_at`, when it does not pass under
  the head (its `admins_head` names an earlier record, or its signatures fall short),
  and when it is revoked.
- `admin_dotfiles` holds the content of every file that an admin account's entry
  lists, each distinct content once.
- `dotfiles.accounts` has an entry for each account in `accounts` whose `status` is
  `active` and that has files in `people/dotfiles/<username>/` (C1), with all of
  them.
- It never builds from a tree that fails a blocking check (C1), and it is never stopped
  by a follow-up finding.

## Publishing

`bunkhouse build` publishes one object per organisation, at the publishing location.
The builder has first run the release check, so the policy directory's chain and
snapshot are verified from its anchor. The comparisons with the base (C1) run after
step 2, against the published state, which the published bundle's `source_id` names.

1. **Read** the published bundle together with the publishing location's version token
   for it.
2. **Verify** it as a host would, with these differences. Its `admins_chain` must be a
   prefix of the policy directory's chain, record for record. It need not contain the
   anchor's record, and the anchor's `policy_serial` and snapshot hash do not apply to
   it. There are no clock checks. The outer signature may be by any bundle key in its
   own head, expired or not.
3. **The builder's own record.** Whether the builder keeps a record of what it last
   published, and what it does when the publishing location disagrees with that
   record, is not fixed here. What a publishing location that goes backwards can do
   without one is [L30](security-model.md#limits).
4. **Order.** If the policy directory's epoch equals the published one: the new
   `serial` is the published `serial` plus one, and the state being built must be the
   published state or an accepted state after it. If it is not, the build is stale and
   stops. If the policy directory's epoch is higher: the new `serial` is 1 and the
   state being built is not compared with the published state. If it is lower, stop.
5. **Build and sign**, with `issued_at` from the builder's clock.
6. **Write conditionally:** replace the object only if its version token is still the
   one read in step 1. If the publishing location says it changed, start again at
   step 1.

- **The prefix rule keeps anchors free to move.** Example: admins sign admins record 4
  and the builder's anchor is moved to record 4. The published bundle still ends at
  record 3. Its chain is a prefix of the policy directory's chain, which the builder
  has verified, so step 2 passes and the build publishes the first bundle under
  record 4.
- **What hosts enforce.** A host accepts a bundle only if its `serial` is higher than
  the one the host holds in the same epoch (step 7). So no host goes back, whatever
  the publishing location does.
- A publishing location that cannot write conditionally is allowed only when it is
  guaranteed that one build runs at a time for the organisation, and the builder is
  told so explicitly.
- **First publish** is an explicit mode: `serial` 1, written only if no object exists.
- **Recovery** is an explicit mode for a published object that is missing, does not
  verify, or went backwards (step 3). The operator gives a `serial` to start above:
  the highest `serial` that `bunkhouse status` shows on any host, and not lower than
  the builder's own record where there is one. If that is not known, raise the epoch
  instead. Scheduled jobs never use this mode.
- Until an operator runs recovery, no build publishes, and that includes builds that
  carry removals. A publishing location that went backwards is an incident to act on
  at once.
- If `serial` would pass 2^53 - 1, the build stops. The way out is a new epoch.
- **`policy_serial` needs no recovery mode.** A bundle key cannot push it up, because
  the number is inside the snapshot that admins sign, and it is always the replaced
  snapshot's plus one. Only a quorum of admins could run it to its limit.

**A bundle repository written by push.** Where the publishing location is a branch of
a Git repository that holds only the bundle file:

- The version token is the commit the branch names.
- Step 6 writes one commit with no parent that holds only the bundle file, and moves
  the branch to it only if the branch still names the commit read in step 1. A move
  refused for that is a changed location, and the build starts again at step 1.
- First publish creates the branch only if it does not exist, or names a commit that
  holds no bundle file.
- The builder writes with a key of its own, which the repository lets write and which
  is kept only where the build runs. Each host reads with its own `fetch_key`
  ([C1](C1-policy-repo.md#machinesenrolledyaml)), which the repository lets read and
  nothing more. `bunkhouse init --check` reports any other key the repository lets
  write, and any key it lets read that no entry lists.
- The builder checks the server's host key as a host does
  ([C3, "Fetching"](C3-host-behaviour.md#fetching)).

Examples. Two builders read serial 100 and both try to publish 101: one write succeeds,
the other is refused by the publishing location, re-reads, and publishes 102 or stops
as stale. A build of state A finishes after a build of B, an accepted state after A,
has been published: A is neither B nor an accepted state after it, so the build stops.

**Raising the epoch.** Admins raise `epoch` in `admins.yaml`, normally together with
replacing the stolen bundle key, and run `bunkhouse sign`. As with every change to
`admins.yaml`, that adds an admins record and signs the snapshot again under it, with
the new epoch, the new `admins_head` and the next `policy_serial`. Tickets stop working
and are approved again. The builder then starts `serial` at 1.

## How a host verifies a bundle

**Accepting a bundle and keeping one are separate.** The steps below decide whether a
candidate bundle becomes the host's checkpoint. They say nothing about the checkpoint
the host already holds. That one is reconciled on every start and on every tick,
whether or not a candidate arrives and whether or not it passes.

- A candidate that fails changes nothing.
- A download identical to the checkpoint refreshes nothing: no deadline, no counter,
  no revocation.
- An expired bundle key stops new bundles from being accepted. It never invalidates the
  checkpoint, which keeps its windows.

Inputs: the candidate's bytes, the host's checkpoint and its other records (C3,
[What the host remembers](C3-host-behaviour.md#what-the-host-remembers)), the host's
own facts (C3), the wall clock and `now`. The steps run in this order.

1. **Bounds.** Check the size of the file. Parse the outer envelope, check the limits
   on `admins_chain`, and decode `payload`. Every other limit is checked at the step
   that parses the thing it covers, before anything else is done with that thing: the
   payload's nesting depth and number of values, the number and size of the tickets
   and the size of each secret at step 5, the snapshot and the entries of `lineage` at
   step 8.
2. **Already held.** If the SHA-256 of the payload bytes equals the payload hash in
   the checkpoint, stop without error. This comes before any signature is checked, and
   that is safe because no decision is taken on it: the host does exactly what it would
   have done if nothing had been offered. It also means that a repeated download of
   the held bundle does not fail once its bundle key has expired.
3. **Admins chain.** Find the pinned record in `admins_chain`. Check each later record
   against the one before it, and against the retired keys the host has seen. The last
   record is the head. Its `created_at` must be at most 300 seconds ahead of the wall
   clock.
4. **Bundle signature.** One signature must verify under a bundle key of the head whose
   `not_after` is later than `now`.
5. **Header.** Parse the payload under the value rules. `format` is 1. `org_id` equals
   the pinned one. `epoch` equals the head's. `admins_head` equals the hash of the
   head.
6. **Epoch.** If `epoch` is lower than the stored epoch, reject. If it is higher, use 0
   as the stored `serial` in step 7. Nothing is stored yet, and `policy_serial`, the
   bindings and the holds are not reset. Remembered revocations go with the admins
   record, as under "Approval ticket".
7. **Serial and time.** `serial` must be higher than the stored `serial`. `issued_at`
   must be at most 300 seconds ahead of the wall clock. A bundle is not rejected for
   being old.
8. **Snapshot.** `privileged` must be a well-formed envelope. Its `admins_head` must
   equal the hash of the head, and it must pass as an admin-signed object under the
   head with `quorum.privileged`. Its `org_id` and `epoch` must equal the payload's.
   It must obey its table. It must be the held snapshot, or built on it through
   `lineage`:
   - Each entry of `lineage` must decode under the value rules within the snapshot
     limits, with the snapshot's `domain`, the pinned `org_id`, and a `policy_serial`
     and `prev` that obey the snapshot's table. The entry after each entry must link
     to it, and `privileged` must link to the last entry ("A link": a hash and a
     number). Otherwise the bundle is rejected.
   - The **run** is a list of pairs of a hash and a number, oldest first: the `prev`
     of the first entry (of `privileged` when `lineage` is empty) with that entry's
     `policy_serial` minus one, unless the `prev` is null; then the hash and
     `policy_serial` of each entry; then those of `privileged`.
   - If the held snapshot's hash and `policy_serial` are one pair of the run, the
     snapshot passes. Holding `privileged` itself, or the snapshot its `prev` names,
     is in the run.
   - Otherwise the bundle is rejected, and the host reports one of three outcomes in
     `bunkhouse status`. The **held run** is the run of the held bundle, worked out
     the same way.
     - **Older:** the hash and `policy_serial` of `privileged` are one pair of the
       held run, so the held snapshot is built on it. A `policy_serial` below the
       first number of the held run is reported as older too: the host cannot see
       that far back.
     - **Behind the lineage:** the held snapshot's `policy_serial` is below the
       first number of the run ("Outer bundle").
     - **Policy fork:** every other case. Example: the host holds 18, and
       `privileged` is a different 18, or a 17 that differs from the 17 in the held
       run.
9. **Tickets.** Every element of `approvals` must be a well-formed ticket, and they
   must be in strictly increasing order of `approval_id`. Then each ticket is checked
   against rules 1 and 2 under "Approval ticket", and the ones that fail are dropped.
10. **Outer structure.** The rest of the payload must obey its table, including the
    rules that refer to the snapshot. An entry that contradicts the host's bindings
    does not reject the bundle; it is marked to be skipped (R9).
11. **Resolve.** Work out what the host would serve under this bundle (C3), and which
    teardown events (R14) the bundle creates compared with the checkpoint it replaces.
    This has no side effects.
12. **Commit.** In one atomic, durable step: store the candidate as the new checkpoint,
    with the bindings, revocations, holds and retired keys it brings, the time floor,
    and the teardowns the host owes because of it. C3 lists each record and what is
    written to it
    ([What the host remembers](C3-host-behaviour.md#what-the-host-remembers)).
13. **Reconcile** (C3, [Reconcile](C3-host-behaviour.md#reconcile)).

Nothing from a candidate touches the host before step 12 has completed.

### Reject, drop or skip

Every failure has one of three outcomes.

| Outcome | Cases |
| :-- | :-- |
| **Reject** the bundle and change nothing | A limit is exceeded. The outer envelope is malformed. The chain fails: a link rule, a retired key, a head dated ahead. No bundle signature passes. The header does not match. The serial or time rule fails. The snapshot fails in any way: its envelope, `admins_head`, signatures, table, an entry of `lineage`, or it is not the held snapshot or built on it. That includes an older snapshot, one that the held snapshot is built on, which the host reports as older and not as a policy fork. Any rule of the outer table is broken. An element of `approvals` is not a well-formed ticket within the limits. Two tickets share an `approval_id`, or the tickets are out of order. A `secrets[].sops` value is not base64 or is over its limit. An `admin_dotfiles` entry whose content does not hash to its `hash`, or whose hash no admin account lists. |
| **Drop** the item and apply the rest | A well-formed ticket that fails rule 1 or 2: `org_id`, `epoch`, `admins_head` or its signatures. A ticket that is outside its times, revoked, aimed at another host, or names an account the snapshot does not have, is simply not honoured. A secret that fails a delivery rule: the SOPS profile, decryption, its scope. An admin account's dotfiles, as a set, when the bundle lacks the content of one of them. |
| **Skip** the identity and apply the rest | An entry that contradicts the host's bindings or clashes with a local account or group (R9). |

- A signature that does not count is ignored and is not a failure by itself. The
  failure is an envelope that does not reach its quorum.
- The order of the checks is the order of the steps. Example: an oversized file rejects
  the bundle at step 1, and an oversized ticket at step 5. A ticket with two members in
  `target` is not well-formed and rejects it at step 9. A well-formed ticket signed
  under the previous admins record is dropped at step 9, and the bundle is applied.
- A host keeps no ticket apart from the bundle it holds, and it looks at every ticket
  again with each bundle.

### After step 12

Everything a host does once step 12 has completed is in
[C3](C3-host-behaviour.md): [Reconcile](C3-host-behaviour.md#reconcile) and
[What the host remembers](C3-host-behaviour.md#what-the-host-remembers),
[Take-away mode](C3-host-behaviour.md#take-away-mode),
[Time](C3-host-behaviour.md#time), and
[Rules a host applies](C3-host-behaviour.md#rules-a-host-applies).

## How these are stored in the policy directory

Readable, so a proposed change shows what was signed. All three are written by tools
in the fixed JSON form of C1.

- `privileged.sig.json`: `{"snapshot": {...}, "signatures": [...]}`
- `admins.chain.json`: `{"records": [{"record": {...}, "signatures": [...]}, ...]}`
- `approvals/<approval_id>.json`: `{"ticket": {...}, "signatures": [...]}`

The signature covers the RFC 8785 bytes of the inner object. `bunkhouse build` turns
each into an envelope.

## Test vectors and adversarial fixtures

The vectors are part of this contract: an implementation that disagrees with a vector
is wrong.

Vectors, each with the exact payload bytes, its hash, and a signature made with the
test keys:

- an admins chain of three records, including a bundle key rotation;
- the first snapshot of an organisation, with a null `prev`, the snapshot that
  replaces it, a ticket, and a complete `bundle.json` whose `lineage` carries two
  snapshots;
- the `scope` of a secret with a reader group and of a root-only one, each with its
  object and its canonical bytes;
- an SSH key of each allowed type in its one accepted form, and rejected forms: a
  comment, two spaces, unpadded base64, a trailing key, a type that does not match;
- the Ed25519 keys of small order, in every byte form, each of which is rejected, and
  for two of them a signature that would verify without the rule;
- payloads that break a value rule one way each: a byte before the object, a byte
  after it, a member twice, a float, a null where none is allowed, nesting one deeper
  than the limit, one value more than the limit;
- signatures that must not count: wrong namespace, user presence cleared, a key not in
  the record, trailing bytes, one key listed under two admins, armored input, SHA-256
  as the hash, a reserved field that is not empty, the WebAuthn format, an ECDSA
  number with a zero byte in front that its sign does not need, and a signature by a
  plain `ssh-ed25519` key checked against an entry that lists only that admin's
  security key;
- a signature that counts: one by a plain `ssh-ed25519` key under a record that does
  not require security keys;
- an anchor string, a chain and snapshot it accepts, and ones it rejects: the record
  missing, a lower `policy_serial`, the same `policy_serial` with another hash, a
  higher `policy_serial` that is not built on the anchor's snapshot. It accepts the
  anchor's own snapshot and one built on it through two links;
- a secret file that obeys the SOPS profile, with the `age` identity that opens it,
  its `scope` and `value` in the clear and its authentication code; the same file with
  the code computed over the two values in the other order, which fails; and files
  that break the profile one way each: a clear value through a suffix option, a null,
  a value that is not a string, an unknown member under `sops`, a second YAML
  document, a key service other than `age`.

Adversarial fixtures are histories of several bundles, not only single malformed ones.
At least:

- the two-secret substitution under "Secrets", the old file put back after a secret's
  generation was raised, and a file written in one signed proposed change delivered
  under another's snapshot that gives the same name and generation another scope;
- an outer account named `tim-admin`, one with UID 25001, and an outer group that lists
  an admin account;
- `sudo` on a protected tag; a `local_groups` entry on a protected tag for a group the
  tag does not allow, and one that another tag of the same host allows; a snapshot
  that allows `docker`; a login list on an admin-only tag;
- an allowed local group that shares its GID with `docker` on the host, and a local
  group that already lists a managed name as a member;
- an owner shown as removed, then active again, with a standing admin entry: on a host
  that saw the removal, on one that did not, after a later snapshot that leaves
  `since` as it was, and after a reinstatement; a reinstatement that arrives in a
  bundle where the owner is still removed; a snapshot with a `since` above its own
  `policy_serial`; an owner entry with the right name and another UID; an owner whose
  entry is skipped;
- a ticket for a delegated host, for another host, before its start, after a
  revocation that a later snapshot dropped, before and after a new admins record,
  after the account's keys changed, and for a held account;
- a ticket signed under the previous admins record, one that fell short of its quorum
  before the quorum was lowered, and two tickets with one `approval_id`;
- two tickets for one account with a gap between them that the agent slept through;
- an old snapshot inside a new epoch, a snapshot whose epoch differs from the
  payload's, and a snapshot whose `admins_head` names the previous record;
- two different snapshots with one `policy_serial`, offered in either order; a
  snapshot with a higher number whose `prev` names a snapshot the host never held,
  with a `lineage` that reaches back past the host's number, which the host rejects
  as a policy fork;
- lineage: a host two snapshots behind that catches up in one bundle; a bundle with
  one entry of `lineage` missing; an entry whose `prev` is wrong; an entry whose
  `policy_serial` is not one below the next; an entry that is not a snapshot payload;
  a host further behind than `lineage` reaches; an enrolling host given an anchor
  older than `lineage` reaches;
- a stranded host: given a never-accepted snapshot built on what it holds, it rejects
  the accepted policy's snapshot of the same number and the two after it, each as a
  policy fork, and takes the accepted line once it is enrolled again;
- a fresh payload paired with an older but valid admins chain;
- a self-signed replacement chain with the same `org_id`;
- a chain that lists a retired bundle key again, under the same `id` and under a new
  one, and a head dated more than 300 seconds ahead;
- a binding reassigned across two bundles, and across an epoch change; a served
  identity that a later bundle contradicts; a reader group that is skipped;
- the same `serial` with different bytes;
- an expired bundle key, a key whose `not_after` was extended in a later record, and
  the held bundle downloaded again after its key expired;
- a host removed from `hosts` after it had applied grants, a host listed under the
  other kind, and a host that becomes admin-only while normal accounts have sessions;
- a missing outer entry for one of a host's tags; an account with sudo and no login;
- own dotfiles: an entry for a removed account and for an unknown one, 65 files for
  one account, a file of 64 KiB plus one byte, and contents that pass 8 MiB together
  with the team baseline;
- a bundle that is already stale when it arrives and adds a secret and a membership;
- admin dotfiles: content that does not match its hash, content that no account
  lists, one file of two left out, a file removed from the list after it was
  installed, and a file the account changed, under a new list that changes its entry
  and under one that does not;
- a single admin with every quorum at 1: genesis, a bundle key rotation, a ticket for
  their own admin account, a reinstatement of it, and one of their two keys dropped;
- a first delivery to a reader group while a former member's process holds its GID;
- a lapse followed by a fresh bundle, and a lapse followed by a removal;
- a wall clock set ahead and then corrected, with a ticket and a revocation in between;
- a crash after every durable write; a crash between commit and reconcile with a
  restart a day later; a newer bundle that arrives while a teardown is unfinished.

The fixtures for the policy directory's own files are listed in C1.
