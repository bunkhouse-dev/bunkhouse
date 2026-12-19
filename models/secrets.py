"""Model 1: secrets. Who can end up reading which value.

What is modelled
----------------
The policy repo, the signing and secret tools, one host, and one attacker, for two
secrets (`backup-key`, root only, and `hf-token`, read by `ml-research`).

- A secret has an *entry* (generation, tags, readers) in `secrets/access.yaml`. Admins
  edit entries on a branch, sign a snapshot there, write files there, and then merge the
  branch or abandon it. `bunkhouse check` and `bunkhouse sign` refuse what C1's check 11
  refuses: a generation that went down, or an entry that changed without a higher
  generation, both compared with the base ref (the main branch). Adding
  `status: removed` is the one exception. An honest admin may do anything the tools do
  not refuse, including the mistakes the contract itself mentions (a file left as it
  was after a generation was raised).
- Every snapshot that was ever signed stays signed, merged or not. Every file that was
  ever committed to any branch stays available.
- A *file* carries, inside, a name, a generation and a value, and it can be decrypted
  by exactly the recipients it was written for: host keys, and for a group secret the
  laptop keys of that group. `bunkhouse secret set` writes the generation of the entry,
  which must equal the verified snapshot's entry, to the hosts of the entry's tags.
  A recipient sync decrypts, checks name and generation against the verified snapshot,
  and writes the same value again for the recipients expected now.
- Every value carries a ghost label: the scope admins had signed for the secret at the
  moment the value was written (secret, tags, readers). The rules below are written
  against that label, not against the host's own checks.
- The host delivers by the five rules of C2 "A secret must name itself and its
  generation", and applies "A stale checkpoint only takes away" to a bundle that
  arrives late. An admin-only host delivers everything root-only. On a delegated host
  whoever controls the unsigned layer is root.
- Attackers, one per run. (c) controls the publishing location: a host gets honest
  bundles, late or never. (b) has merge rights and no admin key: it also chooses which
  committed file sits on main for each secret, can commit a file of its own making, and
  is assumed to be in every reader group with a laptop key. (a) holds a bundle key: it
  delivers any signed snapshot the host accepts with any committed or self-made file
  under any secret name, and is in every reader group on the host.

Rules (ground truth)
--------------------
G1  a value is readable by a group on a host only if admins had signed that group as
    its readers when it was written.  G1b the same for laptop recipients.
G2  a value is delivered only on a host inside the scope signed when it was written.
    G2b the same for host recipients of a file.
G3  a value is never delivered under another secret's name.
G4  a root-only value is never decryptable away from its hosts.
G5  the attacker never reads a value that was written root-only for protected tags
    (C2: "a secret that a stolen bundle key must not reach is a root-only secret on
    protected tags only"). This is already the stated limit: a root-only secret with a
    delegated tag is readable by the unsigned layer (C2 "Readers", C1 follow-up 7).
T1  the "Cannot" cell, read literally: a file is delivered to readers only if some
    signed snapshot gives those readers to that secret at the file's generation.

Histories
---------
How much freedom the honest admins have, one setting per run:

- "linear": every branch is signed once and merged before the next one opens.
- "resign" ("branch signed twice"): a branch may be edited and signed again before it
  is merged. Check 11 compares with the base ref, so the second signing is not
  compared with the first.
- "abandon" ("signed branch abandoned"): a signed branch may be dropped, and main may
  then reach the same generation by another branch.
- "forks": both.

Switches
--------
Each turns one protection off, to show that the checker then finds the known attack:
`name_check` (host rule 4), `gen_check` (host rule 5), `gen_must_rise` (C1 check 11),
`sync_check` (the tool compares before it re-encrypts), `fresh_key` (every write makes
a new data key), `stale_strict` (the other reading of "no wider set of readers").

Two switches are not in the contract. They are possible repairs, run only to show what
closes finding 1: `scope_binding` (the file names the signed scope itself, not a
counter) and `sign_compares_previous` (signing also compares with the snapshot it
replaces on the same branch).

What the runs show
------------------
- Linear history: every rule holds for all three attackers.
- Finding 1, "branch signed twice" and "signed branch abandoned": one generation of a
  secret can be signed with two scopes, so a file written under the narrower scope
  passes host rule 5 under the wider one (G1, G1b, G2, G2b, G5 break; G3, G4 and the
  literal "Cannot" cell T1 hold). `scope_binding` closes both variants.
  `sign_compares_previous` closes only the first.
- A root-only secret with a delegated tag is readable by attackers (a) and (b). That is
  a stated limit, and G5 is written to it.

Left out
--------
- Who may sign, quorums, the admins chain, holds, tickets (another model has those).
  A snapshot in the model is always one that admins really signed.
- Who is in a reader group. It is unsigned, so the attackers (a) and (b) are simply
  taken to be members. Processes that keep a group after leaving it, and the rule that
  ends them before a delivery, are not modelled. Nor are GID mismatches and skipped
  groups, which only make a secret root-only.
- Hosts that change tags, new hosts, and a machine that is reinstalled under the other
  kind. Each host has one tag for the whole run. `env_var`, `home_link`, the SOPS
  profile itself and recipient labels.
- Two honest values written under the same scope look the same here, so "an older
  value from the same generation can be served again" (a stated limit) is invisible.
  A value the attacker wrote, or one it could already read, is one opaque
  "attacker's value" and is outside the rules.
- Time. A bundle is either in its login window when the host takes it, or late.
- A bump of the snapshot is modelled only where `max_bumps` is above zero.

Bounds
------
Two secrets, at most two groups, two hosts looked at one at a time (hosts do not
influence each other or the repo, so this loses nothing), generations 1 to 2 (3 in one
run), and a small budget of admin edits, signings, file writes and planted files per
run. The budgets are printed with each run. Within them the search is exhaustive.

Run `python3 models/secrets.py` (all runs) or `python3 models/secrets.py --quick`.
`--trace` prints the shortest trace for every broken rule, not only for findings.
"""

from __future__ import annotations

import argparse
import itertools
import os
import sys
from concurrent.futures import ProcessPoolExecutor
from typing import NamedTuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mc  # noqa: E402

SECRETS = ("backup-key", "hf-token")
ATT = "the attacker's own value"
START_SERIAL = 18

# ----------------------------------------------------------------------------------
# Data


class Entry(NamedTuple):
    """One secret's entry in secrets/access.yaml."""

    gen: int
    tags: frozenset
    readers: str  # "root" or a group name
    removed: bool = False


class Val(NamedTuple):
    """Ghost label of an honest value: the scope signed when it was written."""

    secret: str
    tags: frozenset
    readers: str


class File(NamedTuple):
    """An encrypted file."""

    name: str  # the name inside
    gen: int  # the generation inside
    val: object  # a Val, or ATT
    hosts: frozenset  # hosts whose keys open it
    laptop: str  # "" or the group whose members' laptop keys open it
    planted: bool  # the attacker knows its data key
    scope: object = None  # only with the repair `scope_binding`: (tags, readers) inside


class Snap(NamedTuple):
    """A signed snapshot, as far as secrets go."""

    serial: int
    entries: tuple  # per secret: an Entry that is not removed, or None


class Checkout(NamedTuple):
    """The main branch, or the open branch."""

    entries: tuple  # per secret: Entry or None (no such secret)
    snap: Snap  # the signed snapshot in this checkout
    files: tuple  # per secret: File or None
    signs: int = 0  # signings made on this branch
    need: int = 0  # bit i: entry i changed in a signing here and was not `set` since


class Host(NamedTuple):
    name: str
    snap: Snap
    got: tuple  # per secret: (File, readers as delivered) or None


class State(NamedTuple):
    main: Checkout
    branch: object  # Checkout or None
    signed: frozenset  # every snapshot ever signed
    merged: frozenset  # the snapshots that have been main's
    pool: frozenset  # every file ever committed anywhere
    host: Host
    used: tuple  # budget counters


OPEN, EDIT, SET, SYNC, PLANT, BUMP = range(6)


class Cfg:
    """One run: the world, the attacker, the budgets and the switches."""

    def __init__(self, **kw):
        self.name = "?"
        self.kind = "contract"  # contract | attack | limit | repair
        self.attacker = "c"
        self.world = "protected"
        self.options = None  # per secret: the scopes admins may move it to
        # linear: one signing per branch, every signed branch is merged.
        # resign: a branch may be signed twice. abandon: a signed branch may be
        # abandoned. forks: both.
        self.history = "linear"
        self.careful = True  # admins `set` again after every signing that changed an entry
        self.allow_remove = False
        self.max_gen = 2
        self.max_branches = 2
        self.max_edits = 2
        self.max_sets = 2
        self.max_syncs = 1
        self.max_plants = 1
        self.max_bumps = 0
        self.max_states = 3_000_000
        # protections of the contract
        self.name_check = True
        self.gen_check = True
        self.gen_must_rise = True
        self.sync_check = True
        self.fresh_key = True
        self.stale_strict = True
        # possible repairs, not in the contract
        self.scope_binding = False  # the file names its signed scope inside
        self.sign_compares_previous = False  # check 11 also against the snapshot being replaced
        # expectations
        self.must_break = ()  # for kind "attack": rules the switch must break
        self.findings = {}  # rule -> why it is expected to break in a contract run
        self.want = ()  # witnesses that must be reached
        self.__dict__.update(kw)
        w = WORLDS[self.world]
        self.kind_of_tag = w["tags"]
        self.host_tag = w["hosts"]
        self.admin_only = w["admin_only"]
        self.all_hosts = frozenset(self.host_tag)
        self.init_entries = w["init"]
        if self.options is None:
            self.options = w["options"]

    def but(self, **kw):
        d = dict(self.__dict__)
        d.update(kw)
        for k in ("kind_of_tag", "host_tag", "admin_only", "all_hosts", "init_entries"):
            d.pop(k)
        if "world" in kw and "options" not in kw:
            d["options"] = None
        return Cfg(**d)

    def budgets(self) -> str:
        return (
            f"branches {self.max_branches}, edits {self.max_edits}, sets {self.max_sets}, "
            f"syncs {self.max_syncs}, planted {self.max_plants}, bumps {self.max_bumps}, "
            f"generations to {self.max_gen}"
        )


def fs(*xs):
    return frozenset(xs)


GPU, INF, DEV = "gpu", "inference", "dev"
ML, ENG = "ml-research", "engineering"

WORLDS = {
    # gpu-3 serves normal accounts; inf-1 is admin-only. Both protected.
    "protected": {
        "tags": {GPU: "protected", INF: "protected"},
        "hosts": {"gpu-3": GPU, "inf-1": INF},
        "admin_only": fs("inf-1"),
        "init": (Entry(1, fs(GPU), "root"), Entry(1, fs(GPU), ML)),
        "options": (
            ((fs(GPU), "root"), (fs(GPU), ML), (fs(GPU, INF), "root")),
            ((fs(GPU), ML), (fs(GPU), ENG), (fs(GPU, INF), ML)),
        ),
    },
    # the same with a delegated tag, to check the stated limit about tags of both kinds
    "delegated": {
        "tags": {GPU: "protected", DEV: "delegated"},
        "hosts": {"gpu-3": GPU, "dev-1": DEV},
        "admin_only": fs(),
        "init": (Entry(1, fs(GPU), "root"), Entry(1, fs(GPU), ML)),
        "options": (
            ((fs(GPU), "root"), (fs(GPU, DEV), "root"), (fs(GPU), ML)),
            ((fs(GPU), ML),),
        ),
    },
}

# ----------------------------------------------------------------------------------
# The tools


def derive(entries: tuple) -> tuple:
    """C2 derivation step 5: removed secrets are left out of the snapshot."""
    return tuple(e if e is not None and not e.removed else None for e in entries)


def hosts_for(cfg: Cfg, tags: frozenset) -> frozenset:
    return frozenset(h for h, t in cfg.host_tag.items() if t in tags)


def scope_of(cfg: Cfg, e: Entry):
    return (e.tags, e.readers) if cfg.scope_binding else None


def gen_rule_ok(cfg: Cfg, old: Entry | None, new: Entry | None) -> bool:
    """C1 check 11, against the base ref."""
    if old is None:
        return True
    if new is None:
        return False  # check 4: an entry may not be deleted
    if new.gen < old.gen:
        return False
    if (old.tags, old.readers) == (new.tags, new.readers):
        if old.removed == new.removed:
            return True
        if new.removed:
            return True  # the one exception: `status: removed` is added
    return new.gen > old.gen or not cfg.gen_must_rise


def write_set(cfg: Cfg, i: int, e: Entry, old: File | None) -> File:
    """`bunkhouse secret set`: a new value, written for the entry's scope."""
    kept = old is not None and old.planted and not cfg.fresh_key
    return File(
        SECRETS[i],
        e.gen,
        Val(SECRETS[i], e.tags, e.readers),
        hosts_for(cfg, e.tags),
        "" if e.readers == "root" else e.readers,
        kept,
        scope_of(cfg, e),
    )


def write_sync(cfg: Cfg, i: int, e: Entry, old: File) -> File | None:
    """A recipient sync: the same value, for the recipients expected now.

    None when nobody honest can decrypt the file, or the tool refuses.
    """
    if not old.laptop:
        return None  # only hosts can open it; nobody away from them can sync it
    if cfg.sync_check:
        if old.name != SECRETS[i] or old.gen != e.gen:
            return None
        if cfg.scope_binding and old.scope != (e.tags, e.readers):
            return None
    return File(
        SECRETS[i],
        e.gen,
        old.val,
        hosts_for(cfg, e.tags),
        "" if e.readers == "root" else e.readers,
        old.planted and not cfg.fresh_key,
        scope_of(cfg, e),
    )


def crafted(cfg: Cfg, i: int, e: Entry) -> File:
    """A file the attacker made: right name and generation, its own value."""
    return File(SECRETS[i], e.gen, ATT, cfg.all_hosts, "", True, scope_of(cfg, e))


# ----------------------------------------------------------------------------------
# The host


def outcome(cfg: Cfg, host: str, snap: Snap, i: int, f: File | None):
    """C2's five delivery rules. Returns ((file, readers), 'ok') or (None, reason)."""
    e = snap.entries[i]
    if e is None or cfg.host_tag[host] not in e.tags:
        return None, "not for this host"
    if f is None:
        return None, "no file"
    if host not in f.hosts:
        return None, "does not decrypt"
    if cfg.name_check and f.name != SECRETS[i]:
        return None, "name"
    if cfg.gen_check and f.gen != e.gen:
        return None, "generation"
    if cfg.scope_binding and f.scope != (e.tags, e.readers):
        return None, "scope"
    readers = "root" if host in cfg.admin_only else e.readers
    return (f, readers), "ok"


def stale_adjust(cfg: Cfg, old, new):
    """"A stale checkpoint only takes away", for one secret. Returns (result, held)."""
    if new is None:
        return None, False
    if old is None:
        return None, True  # no secret that it had not delivered
    f, r = new
    if r == old[1] or r == "root":
        return new, False
    # no wider set of readers. Chosen reading: the old readers lose it (a withdrawal),
    # the new ones do not get it (an addition), so root only.
    if cfg.stale_strict:
        return (f, "root"), True
    # the other reading: "a secret the host had delivered stays delivered, with the
    # value in the checkpoint", to the readers it has in place.
    return (f, old[1]), True


def take(cfg: Cfg, h: Host, snap: Snap, files: tuple, late: bool):
    """The host accepts a bundle. Returns (new host, notes for the label)."""
    got, notes = [], []
    for i in range(len(SECRETS)):
        res, why = outcome(cfg, h.name, snap, i, files[i])
        if res is None and why in ("name", "generation", "scope", "does not decrypt"):
            notes.append(f"{SECRETS[i]} refused ({why})")
        if late:
            res, held = stale_adjust(cfg, h.got[i], res)
            if held:
                notes.append(f"{SECRETS[i]} held back (stale)")
        got.append(res)
    return Host(h.name, snap, tuple(got)), notes


# ----------------------------------------------------------------------------------
# Moves


def key_entry(e):
    return () if e is None else (e.gen, tuple(sorted(e.tags)), e.readers, e.removed)


def key_snap(snap: Snap):
    return (snap.serial, tuple(key_entry(e) for e in snap.entries))


def key_file(f: File):
    v = (f.val,) if f.val == ATT else (f.val.secret, tuple(sorted(f.val.tags)), f.val.readers)
    return (f.name, f.gen, v, tuple(sorted(f.hosts)), f.laptop, f.planted, repr(f.scope))


def inc(used: tuple, k: int) -> tuple:
    return used[:k] + (used[k] + 1,) + used[k + 1 :]


def put(t: tuple, i: int, x) -> tuple:
    return t[:i] + (x,) + t[i + 1 :]


def say_scope(tags, readers) -> str:
    who = "root only" if readers == "root" else f"readers {readers}"
    return f"{who}, tags {'+'.join(sorted(tags))}"


def say_entry(e: Entry | None) -> str:
    if e is None:
        return "absent"
    s = f"generation {e.gen}, {say_scope(e.tags, e.readers)}"
    return s + (", removed" if e.removed else "")


def say_file(f: File | None) -> str:
    if f is None:
        return "no file"
    if f.val == ATT:
        return f"a file the attacker made (says {f.name}, generation {f.gen})"
    v = f.val
    s = f"the file that says {f.name}, generation {f.gen}"
    s += f", whose value was written for {v.secret} as {say_scope(v.tags, v.readers)}"
    extra = []
    if f.hosts != frozenset():
        extra.append("opens on " + "+".join(sorted(f.hosts)))
    if f.laptop:
        extra.append(f"and on laptops of {f.laptop}")
    if f.planted:
        extra.append("attacker knows its data key")
    return s + " (" + " ".join(extra) + ")"


def edits(cfg: Cfg, base: tuple, cur: tuple, prev: tuple | None = None):
    """Every single-entry edit that check 11 lets through, compared with the base ref.

    `prev` is the snapshot already signed on this branch; only the repair
    `sign_compares_previous` looks at it.
    """
    for i, e in enumerate(cur):
        b = base[i]
        lo = b.gen if b is not None else 1
        cands = []
        for tags, readers in cfg.options[i]:
            for g in range(lo, cfg.max_gen + 1):
                cands.append(Entry(g, tags, readers, False))
        if cfg.allow_remove and e is not None:
            for g in range(lo, cfg.max_gen + 1):
                cands.append(Entry(g, e.tags, e.readers, True))
        for new in cands:
            if new == e or not gen_rule_ok(cfg, b, new):
                continue
            if cfg.sign_compares_previous and prev is not None and prev[i] is not None:
                if not gen_rule_ok(cfg, prev[i], new):
                    continue
            yield i, new


def file_moves(cfg: Cfg, s: State, co: Checkout, where: str):
    """`bunkhouse secret set` and a recipient sync, in a checkout whose entries are signed."""
    for i, e in enumerate(co.entries):
        if e is None or e.removed:
            continue
        old = co.files[i]
        if s.used[SET] < cfg.max_sets:
            f = write_set(cfg, i, e, old)
            if f != old:
                co2 = co._replace(files=put(co.files, i, f), need=co.need & ~(1 << i))
                yield (
                    f"admin runs `bunkhouse secret set {SECRETS[i]}` {where}: a new value, "
                    f"written for {say_scope(e.tags, e.readers)}, generation {e.gen}",
                    co2,
                    s.pool | {f},
                    inc(s.used, SET),
                )
        if old is not None and s.used[SYNC] < cfg.max_syncs:
            f = write_sync(cfg, i, e, old)
            if f is not None and f != old:
                yield (
                    f"a member of {old.laptop} runs a recipient sync of {SECRETS[i]} {where}: "
                    f"the value in place is re-encrypted for {say_scope(e.tags, e.readers)}",
                    co._replace(files=put(co.files, i, f)),
                    s.pool | {f},
                    inc(s.used, SYNC),
                )


def admin_moves(cfg: Cfg, s: State):
    used, br, main = s.used, s.branch, s.main
    max_signs = 2 if cfg.history in ("resign", "forks") else 1
    may_abandon = cfg.history in ("abandon", "forks")
    if br is None:
        if used[OPEN] < cfg.max_branches and used[EDIT] < cfg.max_edits:
            for i, new in edits(cfg, main.entries, main.entries):
                files = put(main.files, i, None) if new.removed else main.files
                co = Checkout(put(main.entries, i, new), main.snap, files, 0, 0)
                yield (
                    f"admin opens a branch and edits {SECRETS[i]}: {say_entry(new)}",
                    s._replace(branch=co, used=inc(inc(used, OPEN), EDIT)),
                )
        for label, co, pool, used2 in file_moves(cfg, s, main, "on main"):
            yield label, s._replace(main=co, pool=pool, used=used2)
        if used[BUMP] < cfg.max_bumps:
            snap = Snap(main.snap.serial + 1, main.snap.entries)
            yield (
                f"admin bumps the snapshot on main to {snap.serial}",
                s._replace(
                    main=main._replace(snap=snap),
                    signed=s.signed | {snap},
                    merged=s.merged | {snap},
                    used=inc(used, BUMP),
                ),
            )
        return

    dirty = derive(br.entries) != br.snap.entries
    if used[EDIT] < cfg.max_edits and (dirty or br.signs < max_signs):
        prev = br.snap.entries if br.signs else None
        for i, new in edits(cfg, main.entries, br.entries, prev):
            files = put(br.files, i, None) if new.removed else br.files
            yield (
                f"admin edits {SECRETS[i]} on the branch: {say_entry(new)}",
                s._replace(branch=br._replace(entries=put(br.entries, i, new), files=files),
                           used=inc(used, EDIT)),
            )
    if dirty:
        if br.signs < max_signs:
            new_entries = derive(br.entries)
            snap = Snap(br.snap.serial + 1, new_entries)
            need = br.need
            for i in range(len(SECRETS)):
                if new_entries[i] != br.snap.entries[i]:
                    need = need | (1 << i) if new_entries[i] is not None else need & ~(1 << i)
            yield (
                f"admin signs snapshot {snap.serial} on the branch",
                s._replace(branch=br._replace(snap=snap, signs=br.signs + 1, need=need),
                           signed=s.signed | {snap}),
            )
        return

    for label, co, pool, used2 in file_moves(cfg, s, br, "on the branch"):
        yield label, s._replace(branch=co, pool=pool, used=used2)
    if not (cfg.careful and br.need):
        assert all(gen_rule_ok(cfg, main.entries[i], br.entries[i]) for i in range(len(SECRETS)))
        closed = br._replace(signs=0, need=0)
        if br.snap != main.snap:
            assert br.snap.serial > main.snap.serial
            yield (
                f"the branch is merged: main is at snapshot {br.snap.serial}",
                s._replace(main=closed, branch=None, merged=s.merged | {br.snap}),
            )
        elif not br.signs:
            # nothing was signed here: only files, or a removed entry, changed
            yield "the branch is merged (nothing in it needed a signature)", s._replace(
                main=closed, branch=None)
    if may_abandon and br.signs:
        yield (
            f"the branch is abandoned; snapshot {br.snap.serial} stays signed",
            s._replace(branch=None),
        )


def merge_rights_moves(cfg: Cfg, s: State):
    """Attacker (b): choose which file sits on main for a secret."""
    if s.branch is not None or s.used[PLANT] >= cfg.max_plants:
        return
    main = s.main
    for i, e in enumerate(main.entries):
        if e is None or e.removed:
            continue  # check 11: a file needs an entry that is not removed
        for f in sorted(s.pool | {crafted(cfg, i, e)}, key=key_file):
            if f == main.files[i]:
                continue
            what = "a file of their own" if f.val == ATT else say_file(f)
            yield (
                f"attacker with merge rights commits, as the file of {SECRETS[i]} on main: {what}",
                s._replace(main=main._replace(files=put(main.files, i, f)), pool=s.pool | {f},
                           used=inc(s.used, PLANT)),
            )


def host_moves(cfg: Cfg, s: State):
    h = s.host
    seen = set()

    def emit(label, snap, files):
        for late in (False, True):
            h2, notes = take(cfg, h, snap, files, late)
            if h2 == h or h2 in seen:
                continue
            seen.add(h2)
            text = label + (", after its login window has passed" if late else "")
            if notes:
                text += " [" + "; ".join(notes) + "]"
            yield text, s._replace(host=h2)

    main = s.main
    if cfg.attacker in "bc":
        yield from emit(
            f"{h.name} takes the published bundle (snapshot {main.snap.serial})",
            main.snap, main.files,
        )
        return

    # Attacker (a): any signed snapshot the host accepts, any file under any name.
    for snap in sorted(s.signed, key=key_snap):
        if not (snap.serial > h.snap.serial or snap == h.snap):
            continue  # older, or a policy fork: rejected
        per_secret = []
        for i in range(len(SECRETS)):
            choices = {None: None}
            e = snap.entries[i]
            cands = set(s.pool)
            if e is not None:
                cands.add(crafted(cfg, i, e))
            for f in sorted(cands, key=key_file):
                res, _ = outcome(cfg, h.name, snap, i, f)
                if res is not None and res not in choices.values():
                    choices[f] = res
            per_secret.append(list(choices))
        if snap in s.merged:
            origin = ""
        elif s.branch is not None and s.branch.snap == snap:
            origin = ", which is signed on the open branch and not merged"
        else:
            origin = ", which was signed on a branch and never merged"
        for files in itertools.product(*per_secret):
            parts = [
                f"as {SECRETS[i]}: " + ("a file of their own" if f.val == ATT else say_file(f))
                for i, f in enumerate(files)
                if f is not None
            ]
            yield from emit(
                f"attacker with a bundle key delivers to {h.name}: snapshot {snap.serial}{origin}; "
                + ("; ".join(parts) if parts else "no secret files"),
                snap, files,
            )


def make_step(cfg: Cfg):
    def step(s: State):
        yield from admin_moves(cfg, s)
        if cfg.attacker == "b":
            yield from merge_rights_moves(cfg, s)
        yield from host_moves(cfg, s)

    return step


def initial(cfg: Cfg):
    entries = cfg.init_entries
    snap = Snap(START_SERIAL, derive(entries))
    files = tuple(write_set(cfg, i, e, None) for i, e in enumerate(entries))
    main = Checkout(entries, snap, files)
    for host in sorted(cfg.host_tag):
        h, _ = take(cfg, Host(host, snap, (None,) * len(SECRETS)), snap, files, False)
        yield State(main, None, fs(snap), fs(snap), frozenset(files), h, (0,) * 6)


# ----------------------------------------------------------------------------------
# Rules


def protected_root_only(cfg: Cfg, v) -> bool:
    return v != ATT and v.readers == "root" and all(
        cfg.kind_of_tag[t] == "protected" for t in v.tags
    )


def attacker_reads(cfg: Cfg, s: State):
    """The honest values the attacker of this run can read in this state."""
    if cfg.attacker == "c":
        return
    h = s.host
    delegated = cfg.kind_of_tag[cfg.host_tag[h.name]] == "delegated"
    for d in h.got:
        if d is None or d[0].val == ATT:
            continue
        if delegated or (d[1] != "root" and h.name not in cfg.admin_only):
            yield d[0].val  # root on a delegated host, or a member of the reader group
    if cfg.attacker == "b":
        for f in s.pool:
            if f.val != ATT and (f.laptop or f.planted):
                yield f.val  # a laptop key in the group, or the data key


def make_rules(cfg: Cfg):
    def delivered(s):
        for i, d in enumerate(s.host.got):
            if d is not None and d[0].val != ATT:
                yield i, d[0], d[1]

    def g1(s):
        return all(r == "root" or f.val.readers == r for _, f, r in delivered(s))

    def g1b(s):
        return all(f.val == ATT or f.laptop in ("", f.val.readers) for f in s.pool)

    def g2(s):
        return all(cfg.host_tag[s.host.name] in f.val.tags for _, f, _ in delivered(s))

    def g2b(s):
        return all(f.val == ATT or f.hosts <= hosts_for(cfg, f.val.tags) for f in s.pool)

    def g3(s):
        return all(f.val.secret == SECRETS[i] for i, f, _ in delivered(s))

    def g4(s):
        return all(
            f.val == ATT or f.val.readers != "root"
            or (not f.laptop and not f.planted and f.hosts <= hosts_for(cfg, f.val.tags))
            for f in s.pool
        )

    def g5(s):
        return not any(protected_root_only(cfg, v) for v in attacker_reads(cfg, s))

    def t1(s):
        for i, d in enumerate(s.host.got):
            if d is None:
                continue
            f, r = d
            if not any(
                snap.entries[i] is not None and snap.entries[i].gen == f.gen
                and (r == "root" or snap.entries[i].readers == r)
                for snap in s.signed
            ):
                return False
        return True

    return {
        "G1 group readers were signed for the value": g1,
        "G1b laptop recipients were signed for the value": g1b,
        "G2 host was in the value's signed scope": g2,
        "G2b host recipients were in the value's signed scope": g2b,
        "G3 no value under another secret's name": g3,
        "G4 a root-only value stays on its hosts": g4,
        "G5 attacker never reads a protected root-only value": g5,
        "T1 readers signed for the file's generation (Cannot cell)": t1,
    }


def make_witnesses(cfg: Cfg):
    """State witnesses and move witnesses. A move witness is fn(before, label, after)."""
    init_scopes = [(e.tags, e.readers) for e in cfg.init_entries]

    def to_group(s):
        return any(d is not None and d[1] != "root" and d[0].val != ATT for d in s.host.got)

    def new_generation(s):
        for i, d in enumerate(s.host.got):
            if d is None or d[0].val == ATT:
                continue
            f, v = d[0], d[0].val
            if f.gen >= 2 and (v.tags, v.readers) != init_scopes[i] and v.secret == SECRETS[i]:
                e = s.host.snap.entries[i]
                if e is not None and (e.tags, e.readers) == (v.tags, v.readers):
                    return True
        return False

    def own_value(s):
        return any(d is not None and d[0].val == ATT for d in s.host.got)

    def limit_delegated(s):
        return any(
            v.readers == "root" and not protected_root_only(cfg, v)
            for v in attacker_reads(cfg, s)
        )

    state = {
        "a secret is delivered to a reader group": to_group,
        "a scope change with a new generation is delivered": new_generation,
        "the attacker's own value is delivered": own_value,
        "limit: attacker reads a root-only value that has a delegated tag": limit_delegated,
    }
    move = {
        "a file is refused for its generation": lambda a, l, b: "refused (generation)" in l,
        "a file is refused for its name": lambda a, l, b: "refused (name)" in l,
        "a late bundle has something held back": lambda a, l, b: "held back (stale)" in l,
        "a recipient sync writes a file": lambda a, l, b: "recipient sync" in l,
        "a host takes a snapshot that was never merged": lambda a, l, b: "never merged" in l,
        "a host takes a snapshot from an open branch": lambda a, l, b: "not merged" in l,
        "a signed branch is abandoned": lambda a, l, b: "abandoned" in l,
    }
    return state, move


# ----------------------------------------------------------------------------------
# Running. mc.py has witnesses over states only. A witness over a move is passed to it
# as a step rule that "breaks" when the move is seen, and filed under witnesses here.

W = "witness: "


def run(cfg: Cfg) -> dict:
    state_w, move_w = make_witnesses(cfg)
    rules = make_rules(cfg)
    step_rules = {W + n: (lambda a, l, b, f=f: not f(a, l, b)) for n, f in move_w.items()}
    res = mc.check(
        list(initial(cfg)),
        make_step(cfg),
        invariants=rules,
        step_rules=step_rules,
        witnesses=state_w,
        max_states=cfg.max_states,
    )
    reached = set(res.witnessed) | {n[len(W):] for n in res.broken if n.startswith(W)}
    broken = {n: t for n, t in res.broken.items() if not n.startswith(W)}
    short = {n: n.split()[0] for n in rules}
    out = {
        "name": cfg.name,
        "kind": cfg.kind,
        "budgets": cfg.budgets(),
        "states": res.states,
        "moves": res.moves,
        "depth": res.depth,
        "seconds": res.seconds,
        "complete": res.complete,
        "held": sorted(short[n] for n in rules if n not in broken),
        "broken": {short[n]: (n, len(t.labels), t.labels) for n, t in broken.items()},
        "missing": [w for w in cfg.want if w not in reached],
        "reached": sorted(reached),
        "must_break": list(cfg.must_break),
        "findings": dict(cfg.findings),
    }
    problems = []
    if not res.complete:
        problems.append("search stopped at max_states")
    if cfg.kind == "attack":
        for r in cfg.must_break:
            if r not in out["broken"]:
                problems.append(f"known attack NOT found: {r} still holds")
    else:
        for r in out["broken"]:
            tag = "expected finding" if r in cfg.findings else "UNEXPECTED"
            problems.append(f"{r} broken with protections on ({tag})")
        for r in cfg.findings:
            if r not in out["broken"]:
                problems.append(f"{r} was expected to break here and held")
    for w in out["missing"]:
        problems.append(f"witness never reached: {w}")
    out["problems"] = problems
    return out


def line(o: dict) -> str:
    head = (
        f"[{o['kind']:8}] {o['name']:<70} {o['states']:>9,} states, depth {o['depth']:>2}, "
        f"{o['seconds']:6.1f}s, {'complete' if o['complete'] else 'STOPPED EARLY'}"
    )
    if o["kind"] == "attack":
        found = [f"{r} in {o['broken'][r][1]} moves" for r in o["must_break"] if r in o["broken"]]
        lost = [r for r in o["must_break"] if r not in o["broken"]]
        tail = "attack found: " + ", ".join(found) if found else ""
        if lost:
            tail += " ATTACK NOT FOUND: " + ", ".join(lost)
    else:
        tail = "holds: " + (",".join(o["held"]) or "-")
        if o["broken"]:
            tail += " | BROKEN: " + ", ".join(
                f"{r} in {o['broken'][r][1]} moves" for r in sorted(o["broken"])
            )
    if o["missing"]:
        tail += " | WITNESS MISSING: " + "; ".join(o["missing"])
    return head + " | " + tail


def show_trace(o: dict, rule: str) -> str:
    full, n, labels = o["broken"][rule]
    out = [f"  {o['name']}: {full}, broken in {n} moves ({o['budgets']})"]
    out += [f"    {k}. {l}" for k, l in enumerate(labels, 1)]
    return "\n".join(out)


# ----------------------------------------------------------------------------------
# The runs

W_GROUP = "a secret is delivered to a reader group"
W_NEWGEN = "a scope change with a new generation is delivered"
W_OWN = "the attacker's own value is delivered"
W_GENREF = "a file is refused for its generation"
W_NAMEREF = "a file is refused for its name"
W_STALE = "a late bundle has something held back"
W_SYNC = "a recipient sync writes a file"
W_UNMERGED = "a host takes a snapshot that was never merged"
W_ABANDON = "a signed branch is abandoned"
W_LIMIT = "limit: attacker reads a root-only value that has a delegated tag"

GAP = "finding 1: one generation, two signed scopes"


def all_runs(quick: bool) -> list:
    runs = []
    base = Cfg()
    big = dict(max_edits=2, max_sets=2) if quick else dict(max_edits=3, max_sets=3)

    # 1. The contract as written, one change signed and merged at a time.
    for att, want in (
        ("c", (W_GROUP, W_NEWGEN, W_GENREF, W_STALE)),
        ("b", (W_GROUP, W_NEWGEN, W_GENREF, W_NAMEREF, W_OWN, W_STALE)),
        ("a", (W_GROUP, W_NEWGEN, W_OWN, W_STALE)),
    ):
        runs.append(base.but(name=f"linear history, attacker ({att})", attacker=att,
                             careful=False, want=want, allow_remove=True,
                             max_gen=2 if quick else 3, **big))

    # 2. The contract as written, where one generation can meet two signed scopes:
    #    a branch that is signed twice, and a signed branch that is abandoned.
    for hist, att, careful, broken in (
        ("resign", "c", True, ("G1b", "G2b")),
        ("resign", "c", False, ("G1", "G1b", "G2", "G2b")),
        ("resign", "b", True, ("G1", "G1b", "G2", "G2b", "G5")),
        ("resign", "a", True, ("G1", "G1b", "G2", "G2b", "G5")),
        ("abandon", "c", False, ()),
        ("abandon", "b", True, ("G1", "G1b", "G2", "G2b", "G5")),
        ("abandon", "a", True, ("G1", "G5")),
    ):
        want = [W_GROUP, W_NEWGEN]
        if hist == "abandon":
            want.append(W_ABANDON)
            if att == "a":
                want.append(W_UNMERGED)
        else:
            want.append(W_SYNC)
        what = "branch signed twice" if hist == "resign" else "signed branch abandoned"
        runs.append(base.but(
            name=f"{what}, attacker ({att})" + ("" if careful else ", admin may skip a set"),
            attacker=att, history=hist, careful=careful, want=tuple(want),
            findings={r: GAP for r in broken}, max_bumps=0 if quick else 1, **big,
        ))

    # 3. The stated limit: a root-only secret with a delegated tag.
    for att in ("a", "b"):
        runs.append(base.but(name=f"delegated tag, attacker ({att})", kind="limit", attacker=att,
                             world="delegated", careful=False, want=(W_LIMIT, W_GROUP), **big))

    # 4. Known attacks: one protection off, linear history. With every protection on
    #    the same rules hold (the runs under 1).
    lin = base.but(kind="attack", careful=False)
    for att in ("a", "b"):
        runs.append(lin.but(name=f"no name check, attacker ({att})", attacker=att,
                            name_check=False, must_break=("G3", "G1", "G5")))
        # careful admins here, so that the attack has to be the old file put back
        runs.append(lin.but(name=f"no generation check, attacker ({att})", attacker=att,
                            gen_check=False, careful=True, must_break=("G1", "G5", "T1")))
    runs.append(lin.but(name="scope may change at the same generation, attacker (b)",
                        attacker="b", gen_must_rise=False, must_break=("G1", "G5")))
    runs.append(lin.but(name="sync does not compare first, attacker (b)", attacker="b",
                        sync_check=False, must_break=("G3",)))
    runs.append(lin.but(name="set keeps the old data key, attacker (b)", attacker="b",
                        fresh_key=False, must_break=("G4", "G5")))
    runs.append(lin.but(name="stale: old readers keep the new value, attacker (c)",
                        attacker="c", stale_strict=False, must_break=("G1",)))

    # 5. Possible repairs for finding 1, to show what closes it. Not in the contract.
    for att in ("c", "b", "a"):
        runs.append(base.but(
            name=f"repair: file names its scope, attacker ({att})", kind="repair",
            attacker=att, history="forks", careful=att != "c", scope_binding=True,
            want=(W_GROUP, W_NEWGEN, W_ABANDON), **big,
        ))
    runs.append(base.but(
        name="repair: sign compares with the snapshot it replaces, signed twice, (a)",
        kind="repair", attacker="a", history="resign", sign_compares_previous=True,
        want=(W_GROUP, W_NEWGEN), **big,
    ))
    runs.append(base.but(
        name="repair: sign compares with the snapshot it replaces, abandoned, (a)",
        kind="repair", attacker="a", history="abandon", sign_compares_previous=True,
        want=(W_GROUP, W_NEWGEN, W_ABANDON), findings={"G1": GAP, "G5": GAP}, **big,
    ))
    return runs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true", help="smaller budgets, under two minutes")
    ap.add_argument("--trace", action="store_true", help="print a trace for every broken rule")
    ap.add_argument("--jobs", type=int, default=8, help="processes to use (at most 8)")
    ap.add_argument("--only", default="", help="run only the runs whose name contains this")
    args = ap.parse_args()

    runs = [c for c in all_runs(args.quick) if args.only in c.name]
    jobs = max(1, min(8, args.jobs, len(runs)))
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        outs = list(ex.map(run, runs))

    print("Model 1: secrets" + (" (quick)" if args.quick else ""))
    for o in outs:
        print(line(o))

    shown = set()
    findings = [(o, r) for o in outs if o["kind"] != "attack" for r in sorted(o["broken"])]
    if findings:
        print("\nRules broken with every protection on. For each rule, the shortest trace "
              "with a branch signed twice and with a signed branch abandoned:")
        for o, r in sorted(findings, key=lambda x: (x[1], x[0]["broken"][x[1]][1])):
            key = (r, o["name"].split(",")[0])
            if o["kind"] != "contract" or (key in shown and not args.trace):
                continue
            shown.add(key)
            print(show_trace(o, r))
    if args.trace:
        print("\nKnown attacks:")
        for o in outs:
            if o["kind"] == "attack":
                for r in o["must_break"]:
                    if r in o["broken"]:
                        print(show_trace(o, r))

    bad = [(o["name"], p) for o in outs for p in o["problems"]]
    unexpected = [(n, p) for n, p in bad if "expected finding" not in p]
    print()
    if not bad:
        print("RESULT: every rule held, every witness was reached, every known attack was found.")
        return 0
    for n, p in bad:
        print(f"RESULT: {n}: {p}")
    if not unexpected:
        print("RESULT: nothing unexpected. Non-zero exit because rules are broken with "
              "protections on (the findings above).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
