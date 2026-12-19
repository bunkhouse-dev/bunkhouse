# libnss_bunkhouse

`libnss_bunkhouse.so.2` is the lookup module of
[C4](../../docs/contracts/C4-login-path-files.md). The C library loads it into every
process that looks up a user or a group. It answers managed accounts and groups from
`/var/lib/bunkhouse/nss/table`, which the host agent writes. It is the one part of
Bunkhouse written in C: an NSS module runs inside other programs, so it cannot be Go.

C11 and the C library only. It builds with gcc or clang.

## What it answers

| Entry point | Question |
| :-- | :-- |
| `_nss_bunkhouse_getpwnam_r`, `_getpwuid_r` | an account by name, by UID |
| `_setpwent`, `_getpwent_r`, `_endpwent` | every account, in order of name |
| `_getgrnam_r`, `_getgrgid_r` | a group by name, by GID, with its members |
| `_setgrent`, `_getgrent_r`, `_endgrent` | every group, in order of name |
| `_nss_bunkhouse_initgroups_dyn` | the groups of an account |

The password field is always `*`. There is nothing for shadow.

Outcomes, as glibc expects them:

| Outcome | Status | `errno` |
| :-- | :-- | :-- |
| Found | `SUCCESS` | unchanged |
| Not in a good table | `NOTFOUND` | `ENOENT` |
| Caller's buffer too small | `TRYAGAIN` | `ERANGE` |
| Table missing or breaks any rule of C4 | `UNAVAIL` | `ENOENT` |

## How it reads the table

- **One lookup, one file.** Every lookup opens the path with `O_NOFOLLOW`, checks the
  opened file (regular, owned by UID 0, not writable by group or others, at most
  64 MiB), maps it read-only, checks the header, the sizes, the pool's last byte and
  the CRC-32, answers, and unmaps it before it returns. Nothing is kept between
  lookups, so threads, `fork` and a change of user ID need no care.
- **One enumeration, one file.** `setpwent` and `setgrent` open and check the table and
  every record the enumeration will give. The enumeration then reads only that
  mapping until it ends, so a table renamed in meanwhile is seen by the next one. A
  record that fails a check makes the whole enumeration unavailable, so an enumeration
  gives all of a table or nothing. Its state is behind a mutex, which is taken around
  `fork` so that a child never inherits it held.
- **Checks at each use.** A record number from an index is below A or G, a list lies
  inside the lists section, a string's offset is inside the pool and its end is found
  inside the pool. An account record's `login` must be 1 or 2. A lookup checks the
  whole record it answers with.
- **No allocation.** Answers go into the caller's buffer. The one exception is
  `initgroups_dyn`, which enlarges the caller's array with `realloc` as glibc requires.
- **Nothing from its surroundings.** No environment variable, configuration file,
  logging, other program or network. The path is fixed. A test build may name another
  path at compile time (`BH_TEST_TABLE_PATH`); the shipped build cannot.

## Cost

Each lookup checks the whole file, so its cost grows with the table's size. These are
times for one `getpwnam_r` through the entry point, measured with `build/<cc>/bench`
in a container:

| Accounts | Table | One lookup |
| --: | --: | --: |
| 1 | 189 B | 10 µs |
| 100 | 11 KB | 14 µs |
| 1,000 | 112 KB | 65 µs |
| 3,000 | 338 KB | 176 µs |
| 10,000 | 1.1 MB | 556 µs |
| 100,000 | 11 MB | 5.4 ms |

About 10 µs for the system calls, then about 0.5 µs per KB, mostly the CRC-32. An
enumeration pays this once and then about 0.1 µs per entry.

## Build and test

```
make                  # build/<cc>/libnss_bunkhouse.so.2
make check            # unit and thread tests, ASan and UBSan; run as UID 0
make tsan             # the thread test under TSan
make fuzz             # libFuzzer (clang), FUZZ_SECONDS=60 by default
tests/containers.sh   # against the real C library of five distributions
tests/arm64.sh        # cross-built for arm64, unit and thread tests under qemu-user
```

`make check` creates files that must be owned by root, so run it as UID 0 in a
throwaway container. Pass `CC=gcc` or `CC=clang`. It checks:

- the reader core and the entry points on C4's worked example, which the table
  generator in `tests/gen.c` reproduces byte for byte (SHA-256 checked);
- one test per rule of C4, each changing one thing in a good table: missing, owner,
  group-writable, other-writable, symbolic link, directory, FIFO, too large, empty,
  shorter than the header, cut short, checksum, magic, version 2, counts that do not
  fit or wrap, pool not ending in zero, an index out of range, a list past its
  section, a string offset outside the pool, `login` 0 and 3;
- every answer of a 500-account table against what made it;
- a rename during an enumeration;
- lookups and enumerations from five threads while the table is replaced 400 times;
- what the built library exports and takes from the C library, its fixed path and
  its hardening (`tests/check-lib.sh`).

`tests/containers.sh` builds a small image per distribution
(`localhost/bunkhouse-nss-*`; `KEEP_IMAGES=0` removes them) and runs
`tests/distro.sh` in it without network: the unit tests with that distribution's gcc,
then the module installed after `files` on the `passwd` and `group` lines, compared
with the table through `getent passwd`, `getent group`, by name and by ID, `id` and
`getent initgroups`, for C4's example and for 3,000 accounts; every buffer size from 0
up; a missing, corrupted, cut short, wrongly owned, group-writable and symbolically
linked table; and enumerations looping for ten seconds while another process renames
two tables over each other. gcc 12's sanitiser runtime (Debian 12) can crash at start
on kernels with 32-bit mmap randomisation; `ASLR_OFF=1` lets the tests turn
randomisation off.

## Choices where C4 is silent

- "Unavailable" is `NSS_STATUS_UNAVAIL` with `ENOENT`, the pair glibc documents for a
  missing input file.
- `initgroups_dyn` leaves out the primary GID and GIDs already in the array, stops at
  glibc's limit, and answers `SUCCESS` for an account in the table even when it adds
  nothing.
- An enumeration checks all its records first, so that it serves nothing from a broken
  table rather than part of it.
- The reader does not check that records are sorted, that a member names an account
  record, or that an account's GIDs name group records. A table that breaks these
  gives wrong answers, never reads outside the file.
- The table is mapped, so a file truncated in place while mapped would kill the
  caller with `SIGBUS`. C4 has the agent replace the file whole by rename, which never
  does that.
