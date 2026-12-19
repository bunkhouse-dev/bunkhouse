# C4: files the login-path programs read

**Status:** draft, not frozen.

## What this covers

Two kinds of file that the host agent writes, and the two programs that read them:

- the **table**, read by the **lookup module** `libnss_bunkhouse.so.2`, which the C
  library loads into every process that looks up a user or a group;
- the **keys files**, read by the **key lookup**
  `/usr/libexec/bunkhouse/authorized-keys`, which sshd runs at every login.

The agent is the only writer. The agent, the lookup module and the key lookup ship in
one package and are updated together ("Versions").

Not here: which accounts, groups, keys and deadlines a host serves, which is
[C3](C3-host-behaviour.md); the sshd configuration that makes sshd call the key
lookup ([C3, "Host safety conditions"](C3-host-behaviour.md#host-safety-conditions));
how the agent keeps its own state ([C5](C5-agent-state.md)).

**Terms.** Normal account, admin account, locked entry and the other terms are used
as [C2 defines them](C2-signed-envelopes.md#terms). An **account name** is a username
or an admin account name ([C1, "Names"](C1-policy-repo.md#names)).

## Rules for both kinds of file

| | Table | Keys file |
| :-- | :-- | :-- |
| Path | `/var/lib/bunkhouse/nss/table` | `/var/lib/bunkhouse/keys/<account name>` |
| Largest size | 64 MiB | 64 KiB |
| SELinux type, on the RHEL family | `bunkhouse_table_t` | `bunkhouse_keys_t` |

- **Owned by root, written by nobody else.** The two directories are owned by root
  with mode 0755, and each file is owned by root with mode 0644.
- **Labelled for their readers.** On the RHEL family the package's SELinux policy
  module, `/usr/share/selinux/packages/bunkhouse.pp`, gives each directory and its
  files the type in the table. It lets every domain that may look up names read the
  table, and sshd read the keys files, and nothing more.
- **A reader checks the file it opened, not the path.** It opens the file without
  following a symbolic link in the last part of the path. It then requires a regular
  file that is owned by UID 0, is not writable by its group or by others, and is no
  larger than the limit. It checks the size before it reads the content.
- **A file is replaced whole.** The agent writes the new content to a file in the same
  directory whose name starts with a dot, flushes it to disk, renames it over the old
  file and flushes the directory. A reader therefore sees the old file or the new one,
  never a mixture. No account name starts with a dot, so a reader never opens a file
  that is still being written.
- **One lookup uses one file.** A reader answers a lookup from a single opened file.
  An enumeration, from its start to its end, uses a single opened file too.
- **A reader that cannot trust a file serves nothing from it.** If a file is missing,
  cannot be opened, or breaks any rule of this document, the lookup module answers
  that the service is unavailable, and the key lookup prints no key. Neither falls
  back to anything else. So a broken file means that managed names do not resolve and
  managed logins are refused. Local accounts are not affected.
- **Readers take nothing from their surroundings.** They read no environment variable
  and no configuration file, start no other program and open no network connection.

## The table

The table holds every account and every group that the host serves: active accounts
and locked entries, their private groups, `bunkhouse-people`, and the managed groups.
Memberships of the host's local groups are not in it. The agent writes those into the
host's own group file (C3).

### Layout

Every number is an unsigned 32-bit integer, least significant byte first. The file is
seven sections, in this order, with nothing between them:

| Section | Size in bytes | Content |
| :-- | :-- | :-- |
| Header | 32 | below |
| Account records | 36 × A | sorted by name |
| UID index | 4 × A | the numbers of the account records, in order of UID |
| Group records | 16 × G | sorted by name |
| GID index | 4 × G | the numbers of the group records, in order of GID |
| Lists | 4 × W | lists of numbers that the records point into |
| String pool | the rest, at least 1 | strings, each ended by a zero byte |

The header:

| Offset | Field | Value |
| :-- | :-- | :-- |
| 0 | magic | the 8 bytes `BHNSSTBL` |
| 8 | version | 1 |
| 12 | size | the size of the whole file in bytes |
| 16 | checksum | the CRC-32 of the whole file, computed with these 4 bytes as zero |
| 20 | A | the number of account records |
| 24 | G | the number of group records |
| 28 | W | the number of entries in the lists section |

An account record, 9 numbers:

| Field | Meaning |
| :-- | :-- |
| name | a string: the account name |
| uid | the UID |
| gid | the GID of the primary group |
| gecos | a string: the display name |
| home | a string: the home directory |
| shell | a string: the shell |
| login | 1 if the account may have accepted keys on this host, 2 if it may not |
| groups at | where the account's list starts in the lists section, counted in entries |
| groups count | how many entries it has |

The account's list holds the GID of every group record that lists the account as a
member, in increasing order. `login` is 2 for a locked entry and for an account that
has no login on this host. No other value than 1 and 2 is valid.

A group record, 4 numbers:

| Field | Meaning |
| :-- | :-- |
| name | a string: the group name |
| gid | the GID |
| members at | where the group's list starts in the lists section, counted in entries |
| members count | how many entries it has |

The group's list holds one string for each member, the member's account name, sorted
by name.

- **A string** is a number: an offset into the string pool. The string is the bytes
  from that offset up to the next zero byte. The last byte of the pool is zero, so
  every offset inside the pool names a string that ends inside the pool.
- **Sorted means strictly increasing.** Names compare by their bytes. So no two
  account records share a name or a UID, and no two group records share a name or a
  GID.
- **The CRC-32** is the one used by zlib and gzip (polynomial `0xEDB88320`, reflected,
  with the starting value and the final value both inverted).
- A table with no records is valid.

### What the writer guarantees

- Every member in a group's list is the name of an account record in the same table.
  An account's list has a GID exactly when the group record with that GID lists the
  account. A private group lists no member.
- Every string follows the rule for what it holds: a name follows its pattern in C1,
  a display name follows the `gecos` rule of
  [C2](C2-signed-envelopes.md#value-rules), and a home and a shell are absolute paths
  in printable ASCII with no `:`.
- **The same content gives the same bytes.** The pool holds each distinct string once,
  in the order in which the records first use it: for each account record in turn its
  name, display name, home and shell, and then for each group record its name. The
  lists section holds each account's list in the order of the account records, and
  then each group's list in the order of the group records. An empty list has both of
  its numbers zero.

### What a reader checks

Before it uses a table:

1. The rules for both kinds of file.
2. The file is at least 32 bytes, the magic is right and the version is 1.
3. The header's size equals the size of the file.
4. `32 + 40 × A + 20 × G + 4 × W` is less than the size, computed so that it cannot
   wrap around. What is left is the string pool, and its last byte is zero.
5. The checksum.

At each use, for whatever it touches: a record number in an index is below A or G, a
list lies wholly inside the lists section, and a string's offset is inside the pool.
A value that fails is treated as a broken file.

The agent never changes a table in place: it only ever replaces one by rename. A
reader that maps a table into memory relies on this.

A reader that has checked a file may keep it open and answer later lookups from it.
Before each lookup it looks at the path again. If another file is there now, it lets
the old one go and checks the new one.

### What the lookup module answers

| Question | Answer |
| :-- | :-- |
| An account by name, or by UID | the record, with `*` as its password |
| Every account | the account records in order |
| A group by name, or by GID | the record with its members, with `*` as its password |
| Every group | the group records in order |
| The groups of an account | the account's list |

- It answers nothing about passwords: the host's shadow database is not its business.
- It allocates no memory of its own. An answer is written into the buffer the caller
  gave, and a buffer that is too small is reported as such, so that the caller tries
  again with a larger one. The one exception is the list of an account's groups,
  where the C library's interface has the module enlarge the caller's array.
- It is safe to call from several threads at once, and from a program that runs with
  another user's rights.
- **Where it is listed.** The agent adds `bunkhouse` directly after `files` on the
  `passwd` and `group` lines of `/etc/nsswitch.conf`. If the file has an `initgroups`
  line, it adds `[SUCCESS=continue] bunkhouse` directly after `files` there. Without
  that action the C library stops at `files` for an account that is in any local
  group, and the account loses its managed groups. Example: `sarah` is in the local
  group `docker`, and `initgroups: files bunkhouse` gives her `docker` only. The agent
  changes no other line.
- **The RHEL form.** On the RHEL family authselect writes `/etc/nsswitch.conf` from a
  profile, so the agent lists the module in the `nsswitch.conf` of its own profile,
  `custom/bunkhouse`, by the same rule, on every `passwd`, `group` and `initgroups`
  line there ([C5, "authselect"](C5-agent-state.md#authselect)). A profile may name a
  database twice, one of the two lines left out by a feature. On the line that
  `with-group-merging` keeps, `files` is followed by `[SUCCESS=merge]`, and the agent
  adds `bunkhouse [SUCCESS=merge]` after that action, so that merging goes on through
  the module: `group: files [SUCCESS=merge] bunkhouse [SUCCESS=merge] sss
  [SUCCESS=merge] systemd [SUCCESS=merge]`. Where a line lists `files` only inside a
  directive with alternatives, as Amazon Linux 2023's `sssd` profile does with
  `{if "with-files-domain":sss files|files sss}`, the agent adds `bunkhouse` directly
  after `files` in each alternative.
- **Where it is installed.** `/usr/lib/<multiarch>/libnss_bunkhouse.so.2` on Debian
  and Ubuntu, such as `/usr/lib/x86_64-linux-gnu/`, and `/usr/lib64/libnss_bunkhouse.so.2`
  on the RHEL family. One build serves both: it needs no C library newer than RHEL 9's,
  glibc 2.34.

### Worked example

One account, `sarah`, with her private group, `bunkhouse-people` and one managed
group, `ml-research`. The table is these 216 bytes:

```
0000  42 48 4e 53 53 54 42 4c 01 00 00 00 d8 00 00 00  BHNSSTBL........
0010  64 fe 9b 10 01 00 00 00 03 00 00 00 04 00 00 00  d...............
0020  00 00 00 00 3a 27 00 00 3a 27 00 00 06 00 00 00  ....:'..:'......
0030  11 00 00 00 1d 00 00 00 01 00 00 00 00 00 00 00  ................
0040  02 00 00 00 00 00 00 00 27 00 00 00 40 9c 00 00  ........'...@...
0050  02 00 00 00 01 00 00 00 38 00 00 00 ab 9c 00 00  ........8.......
0060  03 00 00 00 01 00 00 00 00 00 00 00 3a 27 00 00  ............:'..
0070  00 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00  ................
0080  01 00 00 00 40 9c 00 00 ab 9c 00 00 00 00 00 00  ....@...........
0090  00 00 00 00 73 61 72 61 68 00 53 61 72 61 68 20  ....sarah.Sarah
00a0  43 68 65 6e 00 2f 68 6f 6d 65 2f 73 61 72 61 68  Chen./home/sarah
00b0  00 2f 62 69 6e 2f 62 61 73 68 00 62 75 6e 6b 68  ./bin/bash.bunkh
00c0  6f 75 73 65 2d 70 65 6f 70 6c 65 00 6d 6c 2d 72  ouse-people.ml-r
00d0  65 73 65 61 72 63 68 00                          esearch.
```

Read from the top:

- **Header** (0x00): version 1, size 216, checksum `0x109bfe64`, 1 account record,
  3 group records, 4 list entries.
- **Account record** (0x20): `sarah`, UID 10042, primary GID 10042, `Sarah Chen`,
  `/home/sarah`, `/bin/bash`, `login` 1, and a list of 2 entries starting at entry 0.
- **UID index** (0x44): record 0.
- **Group records** (0x48), sorted by name: `bunkhouse-people` (40000) with 1 member
  at entry 2, `ml-research` (40107) with 1 member at entry 3, and `sarah` (10042)
  with none.
- **GID index** (0x78): records 2, 0, 1, which is the order 10042, 40000, 40107.
- **Lists** (0x84): 40000 and 40107 for `sarah`, then the offset of the string `sarah`
  twice, once for each group she is in.
- **String pool** (0x94): 68 bytes.

The SHA-256 of the file is
`4cb45896c78e59d8ebfc12a57768bd9125f9e878c3370d0ba9fb99e441ced712`.

## The keys files

An account has a keys file on a host exactly while it has accepted keys there. A
locked entry has none. Neither has an account that has no login on the host, nor any
account during a clock fault (C3).

### Form

Text in ASCII. Every line ends with a line feed. There are no blank lines, no
comments, no spaces at the end of a line, and nothing after the last line.

```
bunkhouse-keys 1
account sarah
uid 10042
deadline 1798104600
key sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t...
key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
```

The lines come in exactly this order:

| Line | Content |
| :-- | :-- |
| 1 | `bunkhouse-keys 1`: the name of the format and its version |
| 2 | `account` and the account name, which is also the name of the file |
| 3 | `uid` and the account's UID in decimal |
| 4 | `deadline` and a time in Unix seconds, in decimal |
| 5 onwards | 1 to 16 lines, each `key` and one SSH key |

- A number is written with no sign and no leading zero.
- An SSH key is written as in [C2, "Encodings"](C2-signed-envelopes.md#encodings): the
  type, one space and the base64 of the key's binary form, with no comment and no
  options. The type is one of the four allowed for login keys, and the key is at most
  1,024 characters.
- So a keys file is at most 16,558 bytes, well under its limit: the first four lines
  take at most 94 (a 32-character name, UID 39999 and a 16-digit deadline), and each
  of 16 key lines at most 1,029.
- **The deadline** is the one C3 gives the account's keys on this host. The keys are
  accepted while the wall clock is earlier than it. One deadline covers every key in
  the file.

### The key lookup

sshd runs `/usr/libexec/bunkhouse/authorized-keys <name> <uid>`, where the two
arguments are the login name and the UID that sshd resolved for it. The login name is
chosen by whoever is connecting.

The key lookup prints the account's keys only if every one of these holds. Otherwise
it prints nothing and ends with a failure status.

1. There are exactly two arguments. The first is an account name by its pattern. The
   second is a number, with no sign and no leading zero, from 10000 to 39999.
2. The keys file for that name passes the rules for both kinds of file.
3. The file has exactly the form above. Its `account` is the first argument and its
   `uid` is the second.
4. The wall clock is earlier than the `deadline`.
5. Every key is of an allowed type and at most 1,024 characters, its base64 encodes
   back to itself, and the type named inside its binary form is the type in front.
6. **The table agrees.** The table passes its checks. It has an account record with
   this name and this UID, and the record's `login` is 1. Its group
   `bunkhouse-people` has GID 40000 and lists the name.

- It prints each key on a line of its own: the type, one space and the base64, with
  no options and no comment.
- It prints only after every check has passed, and all at once. A check that fails
  late leaves no partial output.
- It runs as `_bunkhouse-keys`, a local system account that the package creates for
  nothing else. The account has no password, no keys and a `nologin` shell. Its name
  starts with an underscore, which no managed name can.
- sshd may run it more than once for one login. Each run stands alone.

Example: `sarah` was removed, and through a fault her keys file is still on the host.
The table has her locked entry, with `login` 2. Check 6 fails and no key is printed.
Either file alone can refuse a login, and it takes both to accept one.

## The order of writes

- **To give a login:** the table first, with the account's `login` as 1, then the keys
  file.
- **To take one away:** the keys file first, then the table.

An account's keys file is removed whenever the account stops having accepted keys on
the host: it is removed or locked, it loses its login, its keys lapse, or a clock
fault begins (C3). A keys file whose content must change is replaced whole.

Example: `sarah` is removed from the policy. The agent removes
`/var/lib/bunkhouse/keys/sarah`, and from that moment no new login of hers is
accepted. It then writes a table in which her entry is locked.

## Versions

The table carries its version in the header, and a keys file in its first line. A
reader accepts exactly the versions it was built for. This document describes
version 1 of each.

The three programs are updated together. When an update changes a format, the agent
writes every file again in the new form as the first thing it does when it starts.
Until it has, the new readers refuse the old files: no managed name resolves and no
managed login is accepted.
