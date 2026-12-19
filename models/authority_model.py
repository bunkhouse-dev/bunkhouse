"""The state machine behind models/authority.py: the repo, the tools, the hosts, the attackers.

This file holds no rule. It says what can happen: what honest tools produce, what a host
does with a bundle (C2, "How a host verifies a bundle", steps 2 to 12), and what each
attacker may add. The rules that judge the result are in authority.py and are written
against ghost facts, not against the host's own checks.

Signed objects are immutable records. A record carries the set of admins who signed it
(`sig`) and what the contract puts inside the signed bytes. Nobody can change one; anyone
who holds one can copy it. A hash is the object's identity: every object is interned in a
table and referred to by its index there.

Members marked "ghost" are not in the real bytes. No host code reads them. They record
what really happened (which move made a snapshot, who built a bundle, what the main branch
was before someone with merge rights moved it), so that the rules can speak about the truth.

Two readings of the contracts live here, chosen by Cfg.draft:

4 (the default)  the fourth drafts, after docs brief sections D3, D5, D6 and D14.
   A snapshot names the one it replaces in `prev`, and its number is exactly that one's
   plus one. Tools sign from the base ref (the main branch as fetched) and remember the
   newest snapshot they verified there. Signing again on a branch replaces the earlier
   attempt: same `prev`, same number. The release check follows `prev`. A revocation
   line is an id and the time it was signed, and lives for a fixed time.
3  the third drafts, kept so that what the fourth drafts answer can still be shown.
   A branch may carry a chain of its own snapshots, the release check compares numbers
   only, and a revocation line carries the expiry read from the ticket's file.

On top of draft 4 sits a candidate rule, on by default, with four switches in Cfg.off:

host_chain    off: a host compares numbers, as in the fourth drafts. On (the default):
              a host that holds snapshot S takes S itself or a snapshot signed on top
              of S, directly or through a run of `prev` links that the bundle carries.
enroll_chain  off: a host that enrolls goes by its anchor's number, as in the fourth
              drafts: the anchor's snapshot, or any snapshot with a higher number. On
              (the default): the anchor's snapshot, or one signed on top of it.
reset         off: nothing brings a tool's memory back, as in the fourth drafts. On: a
              person can replace the memory by hand with the builder's anchor, which
              trusts any snapshot at or after its own number.
toolmem       off: tools remember nothing at all, and sign on top of whatever base they
              are given.
"""

from __future__ import annotations

from typing import NamedTuple

# ----------------------------------------------------------------------------------------
# Names. The example people of the contract.

PRIYA, TIM = 1, 2  # admins, as bits of a set
ADMIN_NAME = {PRIYA: "priya", TIM: "tim"}
PERSON = {"sarah": 1, "tim": 2}  # people who own an admin account, as bits
OWNER = {"sarah-admin": "sarah", "tim-admin": "tim"}
HOSTS = ("inf-1", "inf-2")  # the contract's example hosts; both carry the one protected tag


def admin_names(mask: int) -> str:
    return "+".join(n for b, n in ADMIN_NAME.items() if mask & b) or "nobody"


def people_names(mask: int) -> str:
    return "+".join(n for n, b in PERSON.items() if mask & b) or "nobody"


def first_n(mask: int, n: int) -> int:
    """The n lowest members of a set of admins (a fixed, minimal set of signers)."""
    out, b = 0, 1
    while n and b <= mask:
        if mask & b:
            out |= b
            n -= 1
        b <<= 1
    return out


def bits(mask: int):
    b = 1
    while b <= mask:
        if mask & b:
            yield b
        b <<= 1


def subsets(items):
    items = tuple(items)
    for m in range(1 << len(items)):
        yield tuple(x for i, x in enumerate(items) if m >> i & 1)


# ----------------------------------------------------------------------------------------
# Signed objects.


class Rec(NamedTuple):
    """One admins record. `prev` makes the chain."""

    ver: int
    prev: int  # index of the previous record, -1 for version 1
    epoch: int
    created: int
    qa: int  # quorum.admins
    qp: int  # quorum.privileged
    qt: int  # quorum.approval
    admins: int  # set of admins
    keys: tuple  # bundle keys: ((id, not_after), ...), sorted
    sig: int  # admins who signed this record
    how: str  # ghost: the move that made it


class Snap(NamedTuple):
    """A privileged snapshot's payload. Signatures are kept beside it, as in an envelope."""

    ps: int  # policy_serial
    under: int  # admins_head: the record it was signed under
    epoch: int
    accts: tuple  # admin accounts: ((name, since, keys), ...), sorted
    standing: tuple  # standing admins of the one protected tag, sorted
    revoked: tuple  # revoked_approvals: ((approval id, time), ...), sorted. The time is
    #                 `revoked_at` (draft 4), or the ticket's expiry as read from its file (draft 3)
    parent: int  # the snapshot this one was signed on top of, -1 for the first. In draft 4
    #              it is the signed member `prev`. In draft 3 nothing carries it: a ghost.
    why: tuple  # ghost: what the signing changed against `parent`: ((kind, argument), ...)
    stamp: tuple = ()  # ghost, only with Cfg.stamp: the snapshot each host held when this was signed


class Tix(NamedTuple):
    """An approval ticket with its signatures."""

    tid: int  # approval_id
    under: int  # admins_head
    epoch: int
    acct: str
    target: str  # "tag", or a host name for a host_key target
    min_ps: int
    issued: int
    expires: int
    sig: int
    how: str  # ghost


class Bundle(NamedTuple):
    """An outer bundle. `head` stands for the whole admins chain up to that record."""

    epoch: int
    serial: int
    issued: int
    head: int
    snap: int
    ssig: int  # the signatures on the snapshot envelope, as carried
    tix: tuple  # tickets, sorted
    owners: int  # the people shown with status active
    keys: tuple  # the bundle keys that signed it
    by: str  # ghost: "ci" or "mallory"
    seen: tuple = ()  # ghost, CI only: signed additions and reinstatements that existed at
    #                   build time and are not part of this bundle's snapshot's history
    left: tuple = ()  # ghost, CI only: live tickets whose file mallory had taken out or edited


class Host(NamedTuple):
    pin: int  # the pinned head
    epoch: int
    serial: int
    cp: int  # checkpoint: the bundle held
    holds: tuple  # ((account, number), ...)
    retired: tuple  # bundle keys seen retired
    revmem: tuple  # remembered revocations: ((approval id, first moment it is forgotten), ...)
    sus: tuple  # ghost: open suspensions ((account, snapshot seen under, built by, older), ...)
    grev: tuple  # ghost: approval ids whose revocation this host accepted, ever
    flags: int  # ghost: 1 a hold ended through a reinstatement, 2 took a replayed bundle,
    #             4 a suspension was ended by a signing older than the removal it answers,
    #             8 left a never-merged snapshot for one of the main branch,
    #             16 took a bundle from which mallory had kept a live ticket,
    #             32 held a never-merged snapshot, was enrolled again, and is on the main branch,
    #             64 was enrolled again, 128 (Cfg.jump) took a CI bundle three or more snapshots ahead
    rm: tuple = ()  # ghost: removals this host accepted (the snapshots that made them) and
    #                 whose history it has left since. Empty for as long as the host only
    #                 moves to snapshots signed on top of the one it holds.


class State(NamedTuple):
    clock: int
    main: int  # the snapshot on the main branch; its `under` is the main chain's head
    snaps: tuple  # every snapshot ever signed, with its signatures: ((index, sig), ...)
    tix: tuple  # every ticket ever signed (newest signatures)
    files: int  # people the unsigned files show as active
    pub: int  # the published bundle
    pubs: tuple  # every bundle ever published (kept only when someone can replay)
    hosts: tuple
    at: tuple = ()  # draft 4, D3: per admin, the newest main-branch snapshot the tool has
    #                 verified. It is also the base ref the admin signs from when Cfg.stale
    #                 is set. Empty when nothing in the run can make it matter.
    hm: int = 0  # ghost: the last snapshot that honest admins put on the main branch
    edits: tuple = ()  # draft 3 approvals only: tickets whose file mallory has edited


class Table:
    """Interning: one index per distinct object."""

    __slots__ = ("ids", "objs")

    def __init__(self):
        self.ids: dict = {}
        self.objs: list = []

    def put(self, obj) -> int:
        i = self.ids.get(obj)
        if i is None:
            i = len(self.objs)
            self.ids[obj] = i
            self.objs.append(obj)
        return i

    def clear(self):
        self.ids.clear()
        self.objs.clear()


RECS, SNAPS, TIXS, BUNDLES = Table(), Table(), Table(), Table()


# ----------------------------------------------------------------------------------------
# Configuration. One object per run; module globals for speed.


class Cfg:
    """Bounds, the organisation, who attacks, which honest moves exist, what is off."""

    DEFAULTS = dict(
        name="",
        attacker=0,  # 0 nobody, 1 bundle key and delivery, 2 merge rights,
        #              3 publishing location, 4 one admin's key (with 1's delivery),
        #              5 a bundle key and merge rights in one hand (1 and 2 together),
        #              6 all of 1, 2 and 3 in one hand (a hosted service)
        draft=4,  # which drafts are modelled: 4, or 3 (see the top of this file)
        admins=PRIYA | TIM,
        quorum=(2, 1, 1),  # admins, privileged, approval
        accounts=("sarah-admin",),  # admin accounts that may exist
        init_accts=("sarah-admin",),
        init_standing=("sarah-admin",),
        hosts=1,
        targets=("tag",),  # what a ticket may target
        T=0,  # last clock value
        PS=3,  # highest policy_serial
        VER=1,  # highest admins version
        EP=1,  # highest epoch
        SER=4,  # highest serial a host is taken to
        PUB=3,  # highest serial CI publishes in one epoch
        BR=0,  # snapshots that may sit off the main line at once
        CH=1,  # draft 4: changes one branch may hold. 2 lets an admin sign again on a branch
        NTIX=0,  # tickets ever approved
        TLEN=2,  # ticket length in ticks
        TTL=2,  # ttl.privileged in ticks
        RLIFE=None,  # draft 4, D5: the fixed life of a revocation; None is TLEN + 1
        #              ("the longest ticket plus a day")
        KEY_LIFE=9,  # a new bundle key lasts this many ticks (the 90 days)
        moves=frozenset(),
        authors="first",  # who authors a snapshot: "first" admin or "any"
        tix_authors="first",
        mallory_keys=("k1",),  # the bundle keys attacker 1 holds
        replay=False,  # attacker can replay any bundle ever published
        careless=False,  # admins may sign a record by hand that lists a retired key again
        poison=False,  # attacker 1 may also use the highest serial
        forge=(),  # attacker 4: kinds of object it signs with the stolen admin key
        strict_since=False,  # draft 3: check 9 read as "a raised `since` is the base number plus one"
        stale=False,  # draft 4: an admin may sign from a main branch fetched earlier
        gate=False,  # another reading of merge rights: the checks on a proposed change
        #              cannot be skipped, so mallory merges only what passes them
        edit=False,  # draft 3 approvals: mallory may edit a ticket's file
        stamp=False,  # ghost: a snapshot records what each host held when it was signed
        jump=False,  # ghost: mark a host that takes a CI bundle three or more snapshots ahead
        off=frozenset(),  # protections switched off
    )

    def __init__(self, **kw):
        unknown = set(kw) - set(self.DEFAULTS)
        assert not unknown, unknown
        self.__dict__.update(self.DEFAULTS)
        self.__dict__.update(kw)
        self.moves = frozenset(self.moves)
        self.off = frozenset(self.off)
        self.people = tuple(sorted({OWNER[a] for a in self.accounts}))

    def but(self, **kw) -> "Cfg":
        d = {k: getattr(self, k) for k in self.DEFAULTS}
        d.update(kw)
        return Cfg(**d)


C: Cfg = Cfg()
BIND = SINCE = HOLD = KEYMEM = REVMEM = FORK = True
WINDOW = TARGET = TACCT = THELD = SERIAL = True  # more switches, to show that more rules can fail
D4 = True  # the fourth-draft tools: `prev`, one attempt a branch, signing from the base ref
PREV = True  # D14: the release check follows `prev`
TRACK = False  # D3: this run keeps each tool's memory in the state
MEM = False  # D3: and the tools act on it
RFIX = True  # D5: a revocation line is (id, revoked_at) with a fixed life
RLIFE = 3
HCHAIN = True  # candidate: a host takes only its own snapshot or one signed on top of it
ECHAIN = True  # candidate: a host that enrolls takes only the anchor's snapshot or one signed on top of it
RESET = False  # candidate: a tool's memory can be replaced by hand with the builder's anchor
MERGERS = (2, 5, 6)  # attackers with merge rights
DELIVERERS = (1, 4, 5, 6)  # attackers with a bundle key and a way to deliver
REMOVALS = ("del", "unstand", "unkey")

_chain: dict = {}
_line: dict = {}
_lineset: dict = {}
_dec: dict = {}
_link: dict = {}
_tool: dict = {}
_retired_upto: dict = {}
_walk: dict = {}
_sinfo: dict = {}
_keys: dict = {}
_removals: dict = {}
_backok: dict = {}


def setup(cfg: Cfg) -> None:
    """Start a run: set the configuration and forget every object."""
    global C, BIND, SINCE, HOLD, KEYMEM, REVMEM, FORK, WINDOW, TARGET, TACCT, THELD, SERIAL
    global D4, PREV, TRACK, MEM, RFIX, RLIFE, HCHAIN, ECHAIN, RESET
    C = cfg
    assert cfg.draft in (3, 4)
    D4 = cfg.draft == 4
    PREV = D4 and "prev" not in cfg.off  # D14: the release check follows `prev`
    # D3. A tool's memory can only matter where the main branch can stop being a successor
    # of what a tool saw: someone with merge rights moves it, or a tool works from an old fetch.
    # With Cfg.stale the same slot is the admin's working copy, memory or not.
    toolmem = D4 and "toolmem" not in cfg.off
    TRACK = D4 and (cfg.stale or (cfg.attacker in MERGERS and toolmem))
    MEM = TRACK and toolmem and "mem" not in cfg.off
    RESET = MEM and "reset" not in cfg.off
    HCHAIN = D4 and "host_chain" not in cfg.off
    ECHAIN = D4 and "enroll_chain" not in cfg.off
    RFIX = D4 and "rfix" not in cfg.off  # D5: fixed life; off, the third draft's approvals rules
    RLIFE = 0 if "rlife" in cfg.off else (cfg.TLEN + 1 if cfg.RLIFE is None else cfg.RLIFE)
    BIND = "bind" not in cfg.off  # admins_head binds snapshots and tickets to a record
    SINCE = "since" not in cfg.off  # a hold ends only when `since` passes its number
    HOLD = "hold" not in cfg.off  # hosts keep holds at all
    KEYMEM = "keys" not in cfg.off  # hosts remember retired bundle keys
    REVMEM = "revmem" not in cfg.off  # hosts remember revocations
    FORK = "fork" not in cfg.off  # same policy_serial, other snapshot: rejected
    WINDOW = "window" not in cfg.off  # ticket rule 3: inside its window
    TARGET = "target" not in cfg.off  # ticket rule 6: names this host or its tag
    TACCT = "tacct" not in cfg.off  # ticket rule 7: the account is in the snapshot
    THELD = "theld" not in cfg.off  # ticket rule 8: the account is not held
    SERIAL = "serial" not in cfg.off  # step 7: the serial is higher than the one held
    for t in (RECS, SNAPS, TIXS, BUNDLES):
        t.clear()
    for c in (_chain, _line, _lineset, _dec, _link, _tool, _retired_upto, _walk, _sinfo, _keys, _removals, _backok):
        c.clear()


def initial_state() -> State:
    qa, qp, qt = C.quorum
    r1 = RECS.put(
        Rec(1, -1, 1, 0, qa, qp, qt, C.admins, (("k1", C.KEY_LIFE),), first_n(C.admins, qa), "init")
    )
    accts = tuple(sorted((a, 1, ("ka",)) for a in C.init_accts))
    s1 = SNAPS.put(Snap(1, r1, 1, accts, tuple(sorted(C.init_standing)), (), -1, (("init", ""),)))
    sig1 = first_n(C.admins, qp)
    files = 0
    for p in C.people:
        files |= PERSON[p]
    b0 = BUNDLES.put(Bundle(1, 1, 0, r1, s1, sig1, (), files, ("k1",), "ci"))
    host = Host(r1, 1, 1, b0, (), (), (), (), (), 0)
    at = (s1, s1) if TRACK else ()
    return State(0, s1, ((s1, sig1),), (), files, b0, (b0,) if C.replay else (), (host,) * C.hosts, at, s1, ())


# ----------------------------------------------------------------------------------------
# Facts about objects (cached by index).


def rec_chain(r: int) -> tuple:
    """The records from version 1 to r."""
    c = _chain.get(r)
    if c is None:
        R = RECS.objs[r]
        c = (r,) if R.prev < 0 else rec_chain(R.prev) + (r,)
        _chain[r] = c
    return c


def line(s: int) -> tuple:
    """Ghost: the snapshots s was derived from, oldest first, ending with s."""
    c = _line.get(s)
    if c is None:
        S = SNAPS.objs[s]
        c = (s,) if S.parent < 0 else line(S.parent) + (s,)
        _line[s] = c
        _lineset[s] = frozenset(c)
    return c


def lineset(s: int) -> frozenset:
    if s not in _lineset:
        line(s)
    return _lineset[s]


def decider(s: int, acct: str) -> int:
    """Ghost: the signing that last deliberately switched `acct` on, seen from snapshot s.

    That is the nearest snapshot in s's own history that added the account or
    reinstated it. The first snapshot, and one an attacker signed with a stolen key,
    decide for every account they list.
    """
    key = (s, acct)
    d = _dec.get(key)
    if d is None:
        S = SNAPS.objs[s]
        if S.parent < 0 or any(k in ("init", "forged") or (k in ("add", "reinst") and a == acct) for k, a in S.why):
            d = s
        else:
            d = decider(S.parent, acct)
        _dec[key] = d
    return d


def did(S: Snap, kind: str, arg=None) -> bool:
    """Ghost: did the signing that made S make this change?"""
    return any(k == kind and (arg is None or a == arg) for k, a in S.why)


def removals(s: int) -> tuple:
    """Ghost: the snapshots in the history of s whose signing removed an account, a standing entry or a key."""
    r = _removals.get(s)
    if r is None:
        r = tuple(x for x in line(s) if any(k in REMOVALS for k, _ in SNAPS.objs[x].why))
        _removals[s] = r
    return r


def back_ok(s: int, kind: str, acct: str, removal: int) -> bool:
    """Ghost: does the history of s hold a signing, made on top of `removal`, that deliberately made this change?"""
    key = (s, kind, acct, removal)
    ok = _backok.get(key)
    if ok is None:
        ok = any(x != removal and removal in lineset(x) and did(SNAPS.objs[x], kind, acct) for x in line(s))
        _backok[key] = ok
    return ok


def line_end(ln: tuple) -> int:
    """The first moment a revocation line may be deleted, and a host forgets it.

    Draft 4 (D5): when `revoked_at` plus the fixed life has passed. Draft 3: at the
    expiry that the line carries.
    """
    return ln[1] + RLIFE + 1 if RFIX else ln[1]


def rec_keys(r: int) -> dict:
    d = _keys.get(r)
    if d is None:
        d = dict(RECS.objs[r].keys)
        _keys[r] = d
    return d


def table_ok(R: Rec) -> bool:
    n = R.admins.bit_count()
    return (
        n >= 1
        and 1 <= R.qa <= n
        and 1 <= R.qp <= n
        and 1 <= R.qt <= n
        and len(R.keys) >= 1
        and all(na <= R.created + C.KEY_LIFE for _, na in R.keys)
    )


def link_ok(r: int) -> bool:
    """C2 "Admins chain", link rules 1 to 5, for record r against the one before it."""
    ok = _link.get(r)
    if ok is None:
        R = RECS.objs[r]
        if R.prev < 0:
            ok = (R.sig & R.admins).bit_count() >= R.qa and table_ok(R)
        else:
            P = RECS.objs[R.prev]
            pk = rec_keys(R.prev)
            ok = (
                (R.sig & P.admins).bit_count() >= P.qa
                and R.ver == P.ver + 1
                and R.epoch in (P.epoch, P.epoch + 1)
                and R.created >= P.created
                and all(pk.get(k, na) == na for k, na in R.keys)
                and table_ok(R)
            )
        _link[r] = ok
    return ok


def retired_upto(r: int) -> frozenset:
    """Bundle keys that some record up to r left out after an earlier one listed them."""
    s = _retired_upto.get(r)
    if s is None:
        R = RECS.objs[r]
        if R.prev < 0:
            s = frozenset()
        else:
            s = retired_upto(R.prev) | (set(rec_keys(R.prev)) - set(rec_keys(r)))
        _retired_upto[r] = s
    return s


def chain_tool_ok(r: int) -> bool:
    """What `bunkhouse check` 8 asks of a whole chain, from version 1."""
    ok = _tool.get(r)
    if ok is None:
        R = RECS.objs[r]
        ok = link_ok(r) and (
            R.prev < 0 or (chain_tool_ok(R.prev) and not (set(rec_keys(r)) & retired_upto(R.prev)))
        )
        _tool[r] = ok
    return ok


def walk(pin: int, head: int, retired: tuple):
    """Step 3. Returns the retired keys after the walk, or None if the chain fails."""
    key = (pin, head, retired)
    if key in _walk:
        return _walk[key]
    ch = rec_chain(head)
    out = None
    if pin in ch:
        ret = set(retired)
        out = retired
        for r in ch[ch.index(pin) + 1 :]:
            if not link_ok(r):
                out = None
                break
            listed = set(rec_keys(r))
            if KEYMEM and listed & ret:
                out = None
                break
            ret |= set(rec_keys(RECS.objs[r].prev)) - listed
            out = tuple(sorted(ret))
    _walk[key] = out
    return out


def sinfo(s: int):
    """(accounts as a dict, revoked ids, whether the snapshot obeys its table)."""
    i = _sinfo.get(s)
    if i is None:
        S = SNAPS.objs[s]
        acc = {n: (since, keys) for n, since, keys in S.accts}
        ok = all(1 <= since <= S.ps and keys for since, keys in acc.values()) and all(
            a in acc for a in S.standing
        )
        i = (acc, frozenset(t for t, _ in S.revoked), ok)
        _sinfo[s] = i
    return i


def sig_of(st: State, s: int) -> int:
    for h, sig in st.snaps:
        if h == s:
            return sig
    return 0


# ----------------------------------------------------------------------------------------
# The host. C2 "How a host verifies a bundle", "Approval ticket", "Active or locked".


def ticket_passes_1_2(T: Tix, head: int, H: Rec) -> bool:
    return (
        T.epoch == H.epoch
        and (not BIND or T.under == head)
        and (T.sig & H.admins).bit_count() >= H.qt
    )


def offer(st: State, hi: int, B: Bundle, anchor: tuple | None = None):
    """A host is offered bundle B. Returns the host after the commit, or None if nothing changes.

    With `anchor` (an admins record and a snapshot) the host is enrolling: C2
    "Enrollment". The anchor's record stands in place of a pinned record, the stored
    counters are zero, nothing is remembered, and the snapshot goes by the anchor's
    number and hash in place of a snapshot held.
    """
    old = st.hosts[hi]
    if anchor is None:
        h = old
        if BUNDLES.ids.get(B) == h.cp:  # step 2: already held
            return None
    else:
        h = Host(anchor[0], 0, 0, -1, (), (), (), (), (), 0)
    ret = walk(h.pin, B.head, h.retired)  # step 3: the chain, the retired keys
    if ret is None:
        return None
    H = RECS.objs[B.head]
    now = st.clock
    hk = rec_keys(B.head)  # step 4: one signature by a listed key that has not expired
    for k in B.keys:
        na = hk.get(k)
        if na is not None and na > now:
            break
    else:
        return None
    if B.epoch != H.epoch or B.epoch < h.epoch:  # steps 5 and 6
        return None
    if SERIAL and B.serial <= (h.serial if B.epoch == h.epoch else 0):  # step 7
        return None
    if B.issued > now:
        return None
    if anchor is not None and B.issued + C.TTL <= now:  # enrollment, rule 2: not an old bundle
        return None
    S = SNAPS.objs[B.snap]  # step 8
    if BIND and S.under != B.head:
        return None
    if (B.ssig & H.admins).bit_count() < H.qp:
        return None
    if S.epoch != B.epoch:
        return None
    acc, revoked_ids, ok = sinfo(B.snap)
    if not ok:
        return None
    if anchor is not None:
        # "Where trust starts", rules 3 and 4: at least the anchor's number, and at that
        # number the anchor's snapshot. As the fourth drafts stand, a higher number is
        # taken on its own signatures. With ECHAIN it must be signed on top of the
        # anchor's snapshot, through `prev` links that the bundle carries.
        cur_s = None
        A = SNAPS.objs[anchor[1]]
        if S.ps < A.ps or (S.ps == A.ps and B.snap != anchor[1]):
            return None
        if ECHAIN and B.snap != anchor[1] and anchor[1] not in lineset(B.snap):
            return None
    else:
        cur_s = BUNDLES.objs[h.cp].snap
        cur_ps = SNAPS.objs[cur_s].ps
        if HCHAIN:
            # Candidate H1: the snapshot held, or one signed on top of it through `prev`
            # links. Anything else is a policy fork.
            if B.snap != cur_s and cur_s not in lineset(B.snap):
                return None
        else:
            if S.ps < cur_ps:
                return None
            if S.ps == cur_ps and B.snap != cur_s and FORK:  # policy fork
                return None

    # Step 9. A ticket that fails rule 1 or 2 is dropped. The model also leaves out, as
    # equal in effect, a ticket that can never be honoured while this bundle is held:
    # expired, revoked by this snapshot, for an account the snapshot lacks, for a later
    # snapshot, or aimed at another host.
    me = HOSTS[hi]
    keep = tuple(
        t
        for t in B.tix
        if ticket_passes_1_2(T := TIXS.objs[t], B.head, H)
        and (now < T.expires or not WINDOW)
        and T.tid not in revoked_ids
        and (T.acct in acc or not TACCT)
        and T.min_ps <= S.ps
        and (T.target in ("tag", me) or not TARGET)
    )
    if keep != B.tix:
        B = B._replace(tix=keep)

    # Step 12, commit. Holds ("Suspended, held, revoked").
    flags = h.flags
    holds = dict(h.holds)
    for a, (since, _) in acc.items():
        n = holds.get(a)
        shown_active = B.owners & PERSON[OWNER[a]]
        if n is not None and ((since > n) if SINCE else (S.ps > n)):
            del holds[a]
            if shown_active and did(SNAPS.objs[decider(B.snap, a)], "reinst", a):
                flags |= 1
        if not shown_active:
            holds[a] = S.ps
    if not HOLD:
        holds = {}

    # Remembered revocations. Draft 4 (D5): until the floor has passed `revoked_at` plus
    # the fixed life. Draft 3: until the latest expiry seen for the id.
    rm = dict(h.revmem)
    for ln in S.revoked:
        end = line_end(ln)
        if end > rm.get(ln[0], -1):
            rm[ln[0]] = end
    revmem = tuple(sorted((t, e) for t, e in rm.items() if e > now)) if REVMEM else ()

    # Ghost: open suspensions. One is opened when the host commits a bundle that shows
    # an account's owner as not active. It is closed only when the host commits a
    # snapshot in which the account was deliberately added or reinstated by a signing
    # that is not part of the history of the snapshot the suspension was seen under.
    # `older` lists the additions and reinstatements of the account that were already
    # signed, somewhere else, when CI built the bundle that showed the removal.
    sus = []
    for e in h.sus:
        a, x, _, older = e
        if a in acc and (d := decider(B.snap, a)) not in lineset(x):
            if d in older and B.owners & PERSON[OWNER[a]]:
                flags |= 4
        else:
            sus.append(e)
    for a in acc:
        if not B.owners & PERSON[OWNER[a]]:
            older = tuple(d for d in B.seen if did(D := SNAPS.objs[d], "add", a) or did(D, "reinst", a))
            sus.append((a, B.snap, B.by, older))
    grev = h.grev
    if revoked_ids - set(grev):
        grev = tuple(sorted(set(grev) | revoked_ids))
    mainline = lineset(st.main)
    if cur_s is None:
        flags |= 64
        was = BUNDLES.objs[old.cp].snap
        if (
            anchor[1] == st.hm
            and was not in mainline
            and B.snap in mainline
            and S.ps >= SNAPS.objs[was].ps + 2
        ):
            flags |= 32  # the accepted line was two numbers ahead, and the host had still refused it
        rm = ()  # a new life for the machine; what it must keep is a rule about this one step
    else:
        if cur_s not in mainline and B.snap in mainline:
            flags |= 8
        if C.jump and B.by == "ci" and cur_s in lineset(B.snap) and len(line(B.snap)) - len(line(cur_s)) >= 3:
            flags |= 128
        rm = h.rm
        if rm or cur_s not in lineset(B.snap):
            now_line = lineset(B.snap)
            rm = tuple(sorted(x for x in set(rm) | set(removals(cur_s)) if x not in now_line))
    if B.left:
        flags |= 16

    return Host(
        B.head,
        B.epoch,
        B.serial,
        BUNDLES.put(B),
        tuple(sorted(holds.items())),
        ret,
        revmem,
        tuple(sorted(set(sus))),
        grev,
        flags,
        rm,
    )


def honoured(st: State, hi: int) -> list:
    """The tickets host hi honours now: "Approval ticket", rules 1 to 8."""
    h = st.hosts[hi]
    B = BUNDLES.objs[h.cp]
    if not B.tix:
        return []
    S = SNAPS.objs[B.snap]
    acc, revoked_ids, _ = sinfo(B.snap)
    H = RECS.objs[h.pin]
    now = st.clock
    me = HOSTS[hi]
    held = dict(h.holds) if HOLD else {}
    remembered = {t for t, _ in h.revmem} if REVMEM else ()
    out = []
    for t in B.tix:
        T = TIXS.objs[t]
        if (
            ticket_passes_1_2(T, h.pin, H)  # 1, 2
            and (T.issued <= now < T.expires or not WINDOW)  # 3
            and T.tid not in revoked_ids  # 4
            and T.tid not in remembered
            and S.ps >= T.min_ps  # 5
            and (T.target in ("tag", me) or not TARGET)  # 6
            and (T.acct in acc or not TACCT)  # 7
            and (T.acct not in held or not THELD)  # 8
        ):
            out.append(T)
    return out


def active(st: State, hi: int, hon=None) -> dict:
    """The admin accounts active on host hi ("Active or locked"), each with its deadline W."""
    h = st.hosts[hi]
    B = BUNDLES.objs[h.cp]
    S = SNAPS.objs[B.snap]
    acc = sinfo(B.snap)[0]
    held = dict(h.holds) if HOLD else {}
    if hon is None:
        hon = honoured(st, hi)
    fresh = B.issued + C.TTL
    out = {}
    for a in acc:  # 1: in admin_accounts
        if not B.owners & PERSON[OWNER[a]]:  # 2: its owner is active
            continue
        if a in held:  # 3: not held
            continue
        w = -1
        if a in S.standing:  # 4: a source
            w = fresh
        for T in hon:
            if T.acct == a:
                w = max(w, min(T.expires, fresh))
        if w >= 0:
            out[a] = w
    return out


# ----------------------------------------------------------------------------------------
# Honest tools. Nothing here does what C1's checks refuse.


def release_check(x: int, xsig: int, base: int, clock: int, pool: dict | None = None, proposed: bool = False) -> bool:
    """`bunkhouse check` 8, 9 and 10 for snapshot x against the base ref's snapshot.

    Draft 4 adds the lineage rule (D14), in two forms. On a proposed change
    (`proposed`): the snapshot's `prev` is the base ref's snapshot. At a build: following
    `prev` from x reaches the base ref's snapshot, which is the published one, and every
    snapshot on the way reached its quorum. `pool` holds the signed snapshots that can be
    found in the commits, with their signatures. Draft 3 compares the numbers only.
    """
    X = SNAPS.objs[x]
    R = RECS.objs[X.under]
    if not chain_tool_ok(X.under):  # 8
        return False
    Bs = SNAPS.objs[base]
    if Bs.under not in rec_chain(X.under):  # 8: the base ref's chain is a prefix
        return False
    if (xsig & R.admins).bit_count() < R.qp:  # 9: quorum under the last record
        return False
    acc, _, ok = sinfo(x)
    if not ok:
        return False
    if x == base:
        return True  # nothing to follow
    if PREV:
        if proposed:
            if X.parent != base:  # 9, lineage: `prev` is the base ref's snapshot
                return False
        else:
            if base not in lineset(x):  # 9, lineage: `prev` links reach the published snapshot
                return False
            ln = line(x)
            for s in ln[ln.index(base) + 1 : -1]:
                if not full(s, pool.get(s, 0)):
                    return False
    elif X.ps <= Bs.ps:  # 9, draft 3: changed content, or a bump, has a higher number
        return False
    bacc = sinfo(base)[0]
    # 9: `since` is as at the base ref, or above the base ref's `policy_serial` (and, by
    # the table, not above the snapshot's own). strict_since is a draft 3 reading.
    for a, (since, _) in acc.items():
        if a in bacc and since == bacc[a][0]:
            continue
        if since <= Bs.ps or (C.strict_since and since != Bs.ps + 1):
            return False
    have = set(X.revoked)
    for ln in Bs.revoked:  # 10: a line stays, unchanged, until its time has passed
        if ln not in have and clock < line_end(ln):
            return False
    return True


def snapshot_changes(st: State, Bs: Snap):
    """The content changes `bunkhouse sign` may be asked to sign on top of snapshot Bs."""
    mv = C.moves
    acc = {n: (since, keys) for n, since, keys in Bs.accts}
    if "bump" in mv:
        yield ("bump", "")
    for a in C.accounts:
        if a in acc:
            if "del" in mv:
                yield ("del", a)
            if "stand" in mv:
                yield ("unstand", a) if a in Bs.standing else ("stand", a)
            # `sign` refuses to reinstate an account whose owner the files show as not active
            if "reinst" in mv and st.files & PERSON[OWNER[a]]:
                yield ("reinst", a)
            if "key" in mv:
                yield ("unkey", a) if "kb" in acc[a][1] else ("key", a)
        elif "add" in mv:
            yield ("add", a)
    if "revoke" in mv:
        # D5: nothing is read from the ticket's file, so the id is enough. (The model
        # offers the ids of tickets that are still running; revoking others changes nothing.)
        gone = {t for t, _ in Bs.revoked}
        for t in st.tix:
            T = TIXS.objs[t]
            if T.tid not in gone and st.clock < T.expires:
                yield ("revoke", T.tid)
    if "drop" in mv:
        for ln in Bs.revoked:
            if st.clock >= line_end(ln):  # check 10
                yield ("drop", ln[0])


def revoke_time(st: State, tid: int) -> int:
    """What a new revocation line carries beside the id."""
    if RFIX:
        return st.clock  # D5: `revoked_at`, the time of the signing, written by the tool
    T = next(TIXS.objs[t] for t in st.tix if TIXS.objs[t].tid == tid)
    # Draft 3: the expiry, read from the ticket's file. An edited file reads as mallory wrote it.
    return T.issued if tid in st.edits else T.expires


def change(kind: str, arg, ps: int, acc: dict, standing: set, revoked: set, bacc: dict, st: State) -> set:
    """Apply one change to a snapshot's content, in place. Returns the revocation lines."""
    if kind == "add":
        # `since` is copied from the snapshot named by `prev` when that one has the account
        acc[arg] = (bacc[arg][0] if arg in bacc else ps, ("ka",))
    elif kind == "del":
        del acc[arg]
        standing.discard(arg)
    elif kind == "stand":
        standing.add(arg)
    elif kind == "unstand":
        standing.discard(arg)
    elif kind == "reinst":
        acc[arg] = (ps, acc[arg][1])
    elif kind == "key":
        acc[arg] = (acc[arg][0], ("ka", "kb"))
    elif kind == "unkey":
        acc[arg] = (acc[arg][0], ("ka",))
    elif kind == "revoke":
        revoked.add((arg, revoke_time(st, arg)))
    elif kind == "drop":
        revoked = {ln for ln in revoked if ln[0] != arg}
    else:
        assert kind in ("bump", "resign"), kind
    return revoked


def derive(st: State, base: int, kind: str, arg, under: int | None = None) -> Snap:
    """The snapshot `bunkhouse sign` writes on top of `base`: the next number, `since` copied or set."""
    Bs = SNAPS.objs[base]
    ps = Bs.ps + 1
    acc = {n: (since, keys) for n, since, keys in Bs.accts}
    standing = set(Bs.standing)
    revoked = change(kind, arg, ps, acc, standing, set(Bs.revoked), {}, st)
    u = Bs.under if under is None else under
    return Snap(
        ps,
        u,
        RECS.objs[u].epoch,
        tuple(sorted((n, s, k) for n, (s, k) in acc.items())),
        tuple(sorted(standing)),
        tuple(sorted(revoked)),
        base,
        ((kind, arg),),
        tuple(BUNDLES.objs[h.cp].snap for h in st.hosts) if C.stamp else (),
    )


def content_diff(Bs: Snap, acc: dict, standing: set, revoked: set) -> tuple:
    """Ghost: what a snapshot changes against the one it names in `prev`, in a fixed order."""
    bacc = {n: (since, keys) for n, since, keys in Bs.accts}
    out = []
    for a in sorted(set(acc) | set(bacc)):
        if a not in bacc:
            out.append(("add", a))
            if "kb" in acc[a][1]:
                out.append(("key", a))  # added and given a second key in one signing
        elif a not in acc:
            out.append(("del", a))
        else:
            if acc[a][0] != bacc[a][0]:
                out.append(("reinst", a))
            if acc[a][1] != bacc[a][1]:
                out.append(("key", a) if "kb" in acc[a][1] else ("unkey", a))
    for a in sorted(standing ^ set(Bs.standing)):
        if a in standing:
            out.append(("stand", a))
        elif a in acc:
            out.append(("unstand", a))
    old, new = {t for t, _ in Bs.revoked}, {t for t, _ in revoked}
    out += [("revoke", t) for t in sorted(new - old)]
    out += [("drop", t) for t in sorted(old - new)]
    return tuple(out) or (("bump", ""),)


def sign_again(st: State, x1: int, kind: str, arg) -> Snap | None:
    """Draft 4, D14: what `bunkhouse sign` writes when a branch that holds the signed attempt x1 changes again.

    The new snapshot replaces x1: the same `prev` and the same number. `since` is copied
    from the base ref's snapshot, never from x1. A revocation line that is new against
    the base ref carries the time of this signing. None when nothing would be left to sign.
    """
    X1 = SNAPS.objs[x1]
    Bs = SNAPS.objs[X1.parent]
    bacc = {n: (since, keys) for n, since, keys in Bs.accts}
    acc = {n: (since, keys) for n, since, keys in X1.accts}
    standing = set(X1.standing)
    revoked = change(kind, arg, X1.ps, acc, standing, set(X1.revoked), bacc, st)
    if RFIX:
        old = set(Bs.revoked)
        revoked = {ln if ln in old else (ln[0], st.clock) for ln in revoked}
    why = content_diff(Bs, acc, standing, revoked)
    if why == (("bump", ""),):
        return None
    return Snap(
        X1.ps,
        X1.under,
        X1.epoch,
        tuple(sorted((n, s, k) for n, (s, k) in acc.items())),
        tuple(sorted(standing)),
        tuple(sorted(revoked)),
        X1.parent,
        why,
        tuple(BUNDLES.objs[h.cp].snap for h in st.hosts) if C.stamp else (),
    )


def record_changes(P: Rec, clock: int):
    """The new admins records honest admins may sign after record P (and one careless one)."""
    mv = C.moves
    if P.ver >= C.VER:
        return
    nxt = "k%d" % (P.ver + 1)
    new_key = (nxt, clock + C.KEY_LIFE)
    base = dict(ver=P.ver + 1, created=clock)
    if "rot" in mv:
        yield "rot", P._replace(keys=(new_key,), **base)
    if "addkey" in mv:
        yield "addkey", P._replace(keys=tuple(sorted(P.keys + (new_key,))), **base)
    if "dropkey" in mv and len(P.keys) >= 2:
        yield "dropkey", P._replace(keys=P.keys[1:], **base)
    if "epoch" in mv and P.epoch < C.EP:
        yield "epoch", P._replace(epoch=P.epoch + 1, keys=(new_key,), **base)
    if "rmadmin" in mv and P.admins == PRIYA | TIM:
        yield "rmadmin", P._replace(admins=TIM, qa=1, qp=1, qt=1, **base)
    if "addadmin" in mv and P.admins == TIM and C.admins & PRIYA:
        yield "addadmin", P._replace(admins=PRIYA | TIM, **base)
    n = P.admins.bit_count()
    if "qt" in mv and n >= 2:
        yield ("qt-" if P.qt == 2 else "qt+"), P._replace(qt=3 - P.qt, **base)
    if "qp" in mv and n >= 2:
        yield ("qp-" if P.qp == 2 else "qp+"), P._replace(qp=3 - P.qp, **base)


def careless_changes(p: int, clock: int):
    """Not an honest move. Admins sign, by hand, a record that lists a retired key again."""
    P = RECS.objs[p]
    if P.ver >= C.VER:
        return
    for k in sorted(retired_upto(p)):
        keys = tuple(sorted(P.keys + ((k, clock + C.KEY_LIFE),)))
        yield "relist " + k, P._replace(ver=P.ver + 1, created=clock, keys=keys)


RECORD_WORDS = {
    "rot": "replaces the bundle key",
    "addkey": "adds a bundle key",
    "dropkey": "drops the oldest bundle key",
    "epoch": "raises the epoch and replaces the bundle key",
    "rmadmin": "removes priya as an admin",
    "addadmin": "lists priya as an admin again",
    "qt-": "lowers quorum.approval to 1",
    "qt+": "raises quorum.approval to 2",
    "qp-": "lowers quorum.privileged to 1",
    "qp+": "raises quorum.privileged to 2",
}

CHANGE_WORDS = {
    "bump": "a bump, nothing changed",
    "add": "adds {}",
    "del": "deletes {}",
    "stand": "makes {} a standing admin",
    "unstand": "removes the standing entry of {}",
    "reinst": "reinstates {}",
    "key": "adds a second key to {}",
    "unkey": "removes the second key of {}",
    "revoke": "revokes ticket {}",
    "drop": "drops the revocation line of ticket {}",
}


def sname(s: int) -> str:
    S = SNAPS.objs[s]
    return "snapshot S%d (policy_serial %d)" % (s, S.ps)


def rname(r: int) -> str:
    return "admins record R%d (version %d)" % (r, RECS.objs[r].ver)


def with_snap(snaps: tuple, s: int, sig: int) -> tuple:
    d = dict(snaps)
    d[s] = d.get(s, 0) | sig
    return tuple(sorted(d.items()))


def full(s: int, sig: int) -> bool:
    R = RECS.objs[SNAPS.objs[s].under]
    return (sig & R.admins).bit_count() >= R.qp


def sign_moves3(st: State):
    """Draft 3. Authoring, co-signing, merging: on the main branch and on branches never merged.

    A branch may carry a chain of its own snapshots: an admin may sign on top of any
    signed snapshot, merged or not.
    """
    mainline = lineset(st.main)
    pool = dict(st.snaps)
    n_off = sum(1 for s in pool if s not in mainline)
    can_branch = "branch" in C.moves and n_off < C.BR
    bases = [(st.main, True)]
    if can_branch:
        bases += [(s, False) for s, sig in st.snaps if full(s, sig)]
    for base, to_main in bases:
        Bs = SNAPS.objs[base]
        if Bs.ps >= C.PS:
            continue
        R = RECS.objs[Bs.under]
        authors = [first_n(R.admins, 1)] if C.authors == "first" else list(bits(R.admins))
        where = "on the main branch" if to_main else "on a branch, from " + sname(base)
        for kind, arg in snapshot_changes(st, Bs):
            s = SNAPS.put(derive(st, base, kind, arg))
            if s in pool:
                # These bytes are signed already. The model keeps one object for one
                # change to one snapshot; it is co-signed or merged below, not authored twice.
                continue
            what = CHANGE_WORDS[kind].format(arg)
            for a in authors:
                snaps = with_snap(st.snaps, s, a)
                done = full(s, dict(snaps)[s])
                lab = "%s signs %s %s: %s" % (ADMIN_NAME[a], sname(s), where, what)
                if to_main and done:
                    yield lab, st._replace(main=s, hm=s, snaps=snaps)
                elif can_branch and snaps != st.snaps:
                    # not merged: a branch, or a change that waits for its co-signer
                    yield lab if done else lab + " (waits for a co-signer)", st._replace(snaps=snaps)

        # A new admins record, and the snapshot signed again under it, in one change.
        changes = [(k, r, False) for k, r in record_changes(R, st.clock)]
        if C.careless and can_branch:
            changes += [(k, r, True) for k, r in careless_changes(Bs.under, st.clock)]
        for kind, R2, hand in changes:
            R2 = R2._replace(prev=Bs.under, sig=first_n(R.admins, R.qa), how="careless" if hand else kind)
            r2 = RECS.put(R2)
            s = SNAPS.put(derive(st, base, "resign", kind, under=r2))
            if s in pool:
                continue
            snaps = with_snap(st.snaps, s, first_n(R2.admins, R2.qp))
            if hand:
                words = "by hand, past the tools: lists bundle key %s again" % kind.split()[1]
            else:
                words = RECORD_WORDS[kind]
            merged = to_main and not hand
            lab = "admins sign %s %s (%s) and sign the snapshot again as %s" % (
                rname(r2),
                where if merged or not to_main else "on a branch, from " + sname(base),
                words,
                sname(s),
            )
            if merged:
                yield lab, st._replace(main=s, hm=s, snaps=snaps)
            elif can_branch and snaps != st.snaps:
                yield lab, st._replace(snaps=snaps)

    for s, sig in st.snaps:
        S = SNAPS.objs[s]
        R = RECS.objs[S.under]
        if s in mainline:
            continue
        if not full(s, sig):  # co-signing: a signature is added, nothing else changes
            for a in bits(R.admins & ~sig):
                snaps = with_snap(st.snaps, s, a)
                lab = "%s co-signs %s" % (ADMIN_NAME[a], sname(s))
                yield lab, st._replace(snaps=snaps)
                if S.parent == st.main and full(s, sig | a):
                    yield lab + ", and it is merged", st._replace(main=s, hm=s, snaps=snaps)
        elif "merge" in C.moves and st.main in lineset(s) and release_check(s, sig, st.main, st.clock):
            yield "the branch with %s is merged" % sname(s), st._replace(main=s, hm=s)


def at_of(st: State, a: int) -> int:
    return st.at[a.bit_length() - 1]


def with_at(st: State, a: int, s: int) -> tuple:
    i = a.bit_length() - 1
    return st.at[:i] + (s,) + st.at[i + 1 :]


def base_for(st: State, a: int):
    """Draft 4, D3: the base ref that admin a's tool signs from, and what the tool remembers afterwards.

    The base ref is the main branch as fetched: as it is now, or, with Cfg.stale, as the
    admin fetched it last. The tool refuses (None) a main branch that is not the newest
    it has verified, or a successor of that by `prev` links. It remembers the main branch
    only: after a signing it remembers the base ref it signed from, not what it signed.
    """
    if not TRACK:
        return st.main, st.at
    if C.stale:
        return at_of(st, a), st.at
    if MEM and at_of(st, a) not in lineset(st.main):
        return None  # "update your branch" does not help: this main branch is refused
    return st.main, with_at(st, a, st.main)


def fetch_moves(st: State):
    """With Cfg.stale: an admin fetches the main branch, and the tool verifies it."""
    if not (TRACK and C.stale):
        return
    for a in bits(C.admins):
        cur = at_of(st, a)
        if cur == st.main or (MEM and cur not in lineset(st.main)):
            continue
        yield (
            "%s fetches the main branch, and the tool verifies %s" % (ADMIN_NAME[a], sname(st.main)),
            st._replace(at=with_at(st, a, st.main)),
        )


def reset_moves(st: State):
    """Candidate: a person replaces a tool's memory by hand with the builder's anchor.

    C2 "Where trust starts": "A person can replace the memory by hand with an anchor that
    came from outside the policy directory". The builder's anchor here is the first one:
    it trusts the first snapshot, and any snapshot with a higher number on its own
    signatures. So after the move the tool accepts the main branch as it is. The move
    is offered only when the tool refuses the main branch; a person has no other reason.
    """
    if not RESET:
        return
    for a in bits(C.admins):
        if at_of(st, a) not in lineset(st.main):
            yield (
                "%s replaces the tool's memory by hand with the builder's anchor, and the tool then verifies %s"
                % (ADMIN_NAME[a], sname(st.main)),
                st._replace(at=with_at(st, a, st.main)),
            )


def sign_moves4(st: State):
    """Draft 4. Authoring, signing again on a branch, co-signing, merging.

    Every snapshot is signed on top of the base ref's snapshot, which it names in
    `prev`. A branch never carries a chain: signing again replaces the earlier attempt,
    and that attempt stays in the world as an abandoned signed object.
    """
    mainline = lineset(st.main)
    pool = dict(st.snaps)
    n_off = sum(1 for s in pool if s not in mainline)
    can_branch = "branch" in C.moves and n_off < C.BR

    for a in bits(C.admins):
        r = base_for(st, a)
        if r is None:
            continue
        base, at = r
        Bs = SNAPS.objs[base]
        if Bs.ps >= C.PS:
            continue
        R = RECS.objs[Bs.under]
        first = first_n(R.admins, 1)
        if not a & R.admins or (C.authors == "first" and a != first):
            continue
        on_main = base == st.main
        on_branch = "on a branch" if on_main else "on a branch, from the main branch as fetched earlier, " + sname(base)

        # Authoring from the base ref, then signing again on a branch of one's own.
        cands = [
            (SNAPS.put(derive(st, base, k, g)), "signs %s", CHANGE_WORDS[k].format(g))
            for k, g in snapshot_changes(st, Bs)
        ]
        if C.CH > 1:
            for x1, sig1 in st.snaps:
                X1 = SNAPS.objs[x1]
                if X1.parent != base or x1 in mainline or X1.under != Bs.under or not sig1 & a:
                    continue
                if len(X1.why) >= C.CH or did(X1, "bump"):
                    continue
                for k, g in snapshot_changes(st, X1):
                    X2 = sign_again(st, x1, k, g) if k != "bump" else None
                    if X2 is not None:
                        words = "signs again, %%s replaces %s," % sname(x1).replace("snapshot ", "")
                        cands.append((SNAPS.put(X2), words, "also " + CHANGE_WORDS[k].format(g)))
        for s, verb, what in cands:
            if s in pool:
                continue  # these bytes are signed already: co-signed or merged below
            snaps = with_snap(st.snaps, s, a)
            done = full(s, a)
            lab = "%s %s %%s: %s" % (ADMIN_NAME[a], verb % sname(s), what)
            if on_main and done:
                yield lab % "on the main branch", st._replace(main=s, hm=s, snaps=snaps, at=at)
            if can_branch:
                yield (
                    lab % on_branch + ("" if done else " (waits for a co-signer)"),
                    st._replace(snaps=snaps, at=at),
                )

        # A new admins record, and the snapshot signed again under it, in one change.
        if a != first:
            continue
        changes = [(k, r2, False) for k, r2 in record_changes(R, st.clock)]
        if C.careless and can_branch:
            changes += [(k, r2, True) for k, r2 in careless_changes(Bs.under, st.clock)]
        for kind, R2, hand in changes:
            R2 = R2._replace(prev=Bs.under, sig=first_n(R.admins, R.qa), how="careless" if hand else kind)
            r2 = RECS.put(R2)
            s = SNAPS.put(derive(st, base, "resign", kind, under=r2))
            if s in pool:
                continue
            snaps = with_snap(st.snaps, s, first_n(R2.admins, R2.qp))
            if hand:
                words = "by hand, past the tools: lists bundle key %s again" % kind.split()[1]
            else:
                words = RECORD_WORDS[kind]
            lab = "admins sign %s %%s (%s) and sign the snapshot again as %s" % (rname(r2), words, sname(s))
            if on_main and not hand:
                yield lab % "on the main branch", st._replace(main=s, hm=s, snaps=snaps, at=at)
            if can_branch:
                yield lab % on_branch, st._replace(snaps=snaps, at=at)

    for s, sig in st.snaps:
        if s in mainline:
            continue
        S = SNAPS.objs[s]
        R = RECS.objs[S.under]
        if not full(s, sig):
            # Co-signing: a signature is added to bytes that exist. The co-signer's tool
            # works from the base ref too, and the bytes must equal its own derivation,
            # so `prev` must name the base ref's snapshot.
            for a in bits(R.admins & ~sig):
                r = base_for(st, a)
                if r is None or r[0] != S.parent:
                    continue
                snaps = with_snap(st.snaps, s, a)
                lab = "%s co-signs %s" % (ADMIN_NAME[a], sname(s))
                yield lab, st._replace(snaps=snaps, at=r[1])
                if S.parent == st.main and full(s, sig | a):
                    yield lab + ", and it is merged", st._replace(main=s, hm=s, snaps=snaps, at=r[1])
        elif (
            "merge" in C.moves
            and (PREV or st.main in lineset(s))
            and release_check(s, sig, st.main, st.clock, pool, proposed=True)
        ):
            yield "the branch with %s is merged" % sname(s), st._replace(main=s, hm=s)


def ticket_moves(st: State):
    if "approve" in C.moves and len(st.tix) < C.NTIX:
        for who in bits(C.admins):
            r = base_for(st, who) if D4 else (st.main, st.at)  # D3: `approve` works from the base ref too
            if r is None:
                continue
            base, at = r
            B = SNAPS.objs[base]
            Hb = RECS.objs[B.under]
            if not who & Hb.admins or (C.tix_authors == "first" and who != first_n(Hb.admins, 1)):
                continue
            for a in sinfo(base)[0]:
                for target in C.targets:
                    T = Tix(
                        len(st.tix) + 1, B.under, B.epoch, a, target, B.ps,
                        st.clock, st.clock + C.TLEN, who, "approve",
                    )  # fmt: skip
                    lab = "%s approves ticket %d for %s on %s, from %d until %d" % (
                        ADMIN_NAME[who], T.tid, a,
                        "the tag" if target == "tag" else target, T.issued, T.expires,
                    )  # fmt: skip
                    if Hb.qt > 1:
                        lab += " (waits for a co-signer)"
                    yield lab, st._replace(tix=tuple(sorted(st.tix + (TIXS.put(T),))), at=at)
    M = SNAPS.objs[st.main]
    H = RECS.objs[M.under]
    for t in st.tix:
        T = TIXS.objs[t]
        if T.under == M.under and (T.sig & H.admins).bit_count() < H.qt and st.clock < T.expires:
            for a in bits(H.admins & ~T.sig):
                t2 = TIXS.put(T._replace(sig=T.sig | a))
                yield (
                    "%s co-signs ticket %d" % (ADMIN_NAME[a], T.tid),
                    st._replace(tix=tuple(sorted(x for x in st.tix if x != t) + [t2])),
                )


def eligible(st: State) -> list:
    """The tickets the honest builder writes into a bundle (C2, "What the builder guarantees")."""
    M = SNAPS.objs[st.main]
    H = RECS.objs[M.under]
    gone = sinfo(st.main)[1]
    return [
        t
        for t in st.tix
        if ticket_passes_1_2(T := TIXS.objs[t], M.under, H)
        and st.clock < T.expires
        and T.tid not in gone
    ]


def describe_bundle(B: Bundle) -> str:
    S = SNAPS.objs[B.snap]
    parts = ["serial %d" % B.serial]
    if B.epoch > 1:
        parts.append("epoch %d" % B.epoch)
    parts.append("%s under R%d" % (sname(B.snap), B.head))
    for a, _, _ in S.accts:
        o = OWNER[a]
        parts.append("%s shown %s" % (o, "active" if B.owners & PERSON[o] else "removed"))
    if B.tix:
        parts.append("ticket " + ",".join(str(TIXS.objs[t].tid) for t in B.tix))
    return ", ".join(parts)


def build_moves(st: State):
    """`bunkhouse build`: the release check, the next serial, the main branch as it is."""
    M = SNAPS.objs[st.main]
    P = BUNDLES.objs[st.pub]
    msig = sig_of(st, st.main)
    if M.epoch < P.epoch or not release_check(st.main, msig, P.snap, st.clock, dict(st.snaps)):
        return
    serial = P.serial + 1 if M.epoch == P.epoch else 1
    if serial > C.PUB:
        return
    keys = tuple(k for k, _ in RECS.objs[M.under].keys)
    live = tuple(eligible(st))
    elig = tuple(t for t in live if TIXS.objs[t].tid not in st.edits)  # an edited file does not verify
    if C.attacker not in MERGERS:
        choices = [elig]
    elif RFIX:
        # D5: a ticket's file is never edited, and it may be deleted only when its id is
        # revoked or its own expiry has passed. The check compares with the published
        # commit. So someone with merge rights can keep a ticket out, by deleting or
        # editing its file, only before the ticket is first published.
        had = {TIXS.objs[t].tid for t in P.tix}
        must = tuple(t for t in elig if TIXS.objs[t].tid in had)
        choices = [tuple(sorted(must + sub)) for sub in subsets(t for t in elig if TIXS.objs[t].tid not in had)]
    else:
        # Draft 3: a ticket's file can be deleted at any time, and put back.
        choices = list(subsets(elig))
    mainline = lineset(st.main)
    seen = tuple(
        s for s, _ in st.snaps if s not in mainline and (did(S := SNAPS.objs[s], "add") or did(S, "reinst"))
    )
    for tix in choices:
        left = tuple(sorted(TIXS.objs[t].tid for t in live if t not in tix))
        B = Bundle(M.epoch, serial, st.clock, M.under, st.main, msig, tix, st.files, keys, "ci", seen, left)
        if (B.head, B.snap, B.tix, B.owners, B.issued) == (P.head, P.snap, P.tix, P.owners, P.issued):
            continue  # nothing new to publish at this moment
        b = BUNDLES.put(B)
        lab = "CI publishes a bundle: " + describe_bundle(B)
        if left:
            lab += " (mallory took out or edited the file of ticket %s)" % ",".join(map(str, left))
        pubs = tuple(sorted(set(st.pubs) | {b})) if C.replay else ()
        yield lab, st._replace(pub=b, pubs=pubs)


def with_host(st: State, hi: int, h: Host) -> State:
    return st._replace(hosts=st.hosts[:hi] + (h,) + st.hosts[hi + 1 :])


def world_moves(st: State):
    if st.clock < C.T:
        now = st.clock + 1
        hosts = tuple(
            h._replace(revmem=tuple(x for x in h.revmem if x[1] > now)) if h.revmem else h
            for h in st.hosts
        )
        yield "the clock moves to %d" % now, st._replace(clock=now, hosts=hosts)
    if "dir" in C.moves:
        for p in C.people:
            bit = PERSON[p]
            who = "mallory, in the unsigned files," if C.attacker in MERGERS else "the directory"
            if st.files & bit:
                yield "%s marks %s removed" % (who, p), st._replace(files=st.files & ~bit)
            else:
                yield "%s shows %s as active again" % (who, p), st._replace(files=st.files | bit)
    yield from fetch_moves(st)
    yield from reset_moves(st)
    yield from (sign_moves4(st) if D4 else sign_moves3(st))
    yield from ticket_moves(st)
    yield from build_moves(st)
    pub = BUNDLES.objs[st.pub]
    for hi in range(len(st.hosts)):
        h = offer(st, hi, pub)
        if h is not None:
            yield (
                "%s fetches and commits the published bundle (serial %d)" % (HOSTS[hi], pub.serial),
                with_host(st, hi, h),
            )
    yield from enroll_moves(st)


# ----------------------------------------------------------------------------------------
# Attackers.


def replay_moves(st: State):
    """Whoever controls the publishing location hands a host any bundle ever published."""
    for b in st.pubs:
        if b == st.pub:
            continue
        B = BUNDLES.objs[b]
        for hi in range(len(st.hosts)):
            h = offer(st, hi, B)
            if h is not None:
                yield (
                    "mallory replays an old published bundle to %s: %s" % (HOSTS[hi], describe_bundle(B)),
                    with_host(st, hi, h._replace(flags=h.flags | 2)),
                )


def forged_objects(st: State, head: int):
    """Attacker 4: what a stolen admin key (priya's) can sign alone, on top of what exists.

    Yields (snapshots, tickets): extra choices for a bundle under `head`. Nothing is
    added to the world: the key can sign at any moment, so nothing needs to be kept.
    """
    snaps, tix = [], []
    if "ticket" in C.forge:
        for a in C.accounts:
            tix.append(
                TIXS.put(Tix(90, head, RECS.objs[head].epoch, a, "tag", 1, st.clock, st.clock + C.TLEN, PRIYA, "forged"))
            )
    if "snapshot" in C.forge:
        for s, _ in st.snaps:
            Bs = SNAPS.objs[s]
            if Bs.ps >= C.PS:
                continue
            ps = Bs.ps + 1
            accts = tuple(sorted((a, ps, ("km",)) for a in C.accounts))
            f = Snap(ps, head, RECS.objs[head].epoch, accts, tuple(sorted(C.accounts)), (), s, (("forged", ""),))
            snaps.append((SNAPS.put(f), PRIYA))
    return snaps, tix


def forged_heads(st: State, heads):
    """Attacker 4: admins records signed with the stolen key alone, after any known record."""
    out = []
    if "record" in C.forge:
        for p in heads:
            P = RECS.objs[p]
            if P.ver >= C.VER + 1:
                continue
            # a record that lists a bundle key of mallory's and asks for one signature
            R = P._replace(
                ver=P.ver + 1, prev=p, created=st.clock, qa=1, qp=1, qt=1,
                keys=tuple(sorted(P.keys + (("km", st.clock + C.KEY_LIFE),))), sig=PRIYA, how="forged",
            )  # fmt: skip
            out.append(RECS.put(R))
    return out


def mallory_bundles(st: State, me: str, pin: int, retired: tuple, h_epoch: int, h_serial: int, cur_ps: int):
    """Every outer payload attacker 1 can build for a host with this pinned record and these counters.

    Three choices are fixed, because the other values give the attacker nothing more:
    the serial is the lowest the host takes (a higher one only shuts out later bundles,
    which this attacker can withhold anyway), or the highest allowed when `poison` is
    set; issued_at is the current time (an earlier one only shortens the windows); and
    the bundle carries every ticket the host could honour under it (a ticket left out
    only takes a source away, and the host keeps nothing from a ticket).
    """
    heads = sorted({SNAPS.objs[s].under for s, _ in st.snaps})
    if C.attacker == 4:
        heads += forged_heads(st, heads)
    for head in heads:
        if walk(pin, head, retired) is None:
            continue
        H = RECS.objs[head]
        hk = rec_keys(head)
        mk = C.mallory_keys + (("km",) if C.attacker == 4 else ())
        keys = tuple(k for k in mk if hk.get(k, -1) > st.clock)
        if not keys or H.epoch < h_epoch:
            continue
        low = (h_serial if H.epoch == h_epoch else 0) + 1
        serials = [low] if low <= C.SER else []
        if C.poison and low < C.SER:
            serials.append(C.SER)
        if not serials:
            continue
        snaps, tixs = list(st.snaps), list(st.tix)
        if C.attacker == 4:
            # The stolen key also co-signs whatever exists (one more signature never hurts).
            snaps = [(s, sig | PRIYA) for s, sig in snaps]
            tixs = [TIXS.put(T._replace(sig=T.sig | PRIYA)) for T in map(TIXS.objs.__getitem__, tixs)]
            fs, ft = forged_objects(st, head)
            snaps += fs
            tixs += ft
        for s, sig in snaps:
            S = SNAPS.objs[s]
            if S.ps < cur_ps or (BIND and S.under != head) or S.epoch != H.epoch:
                continue
            acc, revoked_ids, _ = sinfo(s)
            usable = [
                t
                for t in tixs
                if ticket_passes_1_2(T := TIXS.objs[t], head, H)
                and (st.clock < T.expires or not WINDOW)
                and T.tid not in revoked_ids
                and (T.acct in acc or not TACCT)
                and T.min_ps <= S.ps
                and (T.target in ("tag", me) or not TARGET)
            ]
            owners_shown = sorted({PERSON[OWNER[a]] for a in acc})
            for shown in subsets(owners_shown):
                owners = sum(shown)
                for serial in serials:
                    yield Bundle(H.epoch, serial, st.clock, head, s, sig, tuple(sorted(usable)), owners, keys, "mallory")


def deliver_moves(st: State):
    """Attacker 1 builds any outer payload around signed objects it has seen, and delivers it."""
    for hi, h in enumerate(st.hosts):
        me = HOSTS[hi]
        cur_ps = SNAPS.objs[BUNDLES.objs[h.cp].snap].ps
        for B in mallory_bundles(st, me, h.pin, h.retired, h.epoch, h.serial, cur_ps):
            nh = offer(st, hi, B)
            if nh is not None:
                yield (
                    "mallory delivers to %s a bundle of her own: %s" % (me, describe_bundle(B)),
                    with_host(st, hi, nh),
                )


def enroll_moves(st: State):
    """C2 "Enrollment": a host that lost its state, or that is stuck, is enrolled again.

    It is given an anchor: the head and the snapshot that the admins' own last signing
    on the main branch printed (the newest), or what the tool of an admin who is behind
    remembers (an older one). Its first bundle is the published one, or one that an
    attacker hands it at that moment. Once a host in a run.
    """
    if "enroll" not in C.moves:
        return
    known = {st.hm}
    if MEM:
        known |= {at_of(st, a) for a in bits(C.admins)}
    pub = BUNDLES.objs[st.pub]
    for hi, h in enumerate(st.hosts):
        if h.flags & 64:
            continue
        me = HOSTS[hi]
        for snap in sorted(known):
            anchor = (SNAPS.objs[snap].under, snap)
            cands = [("the published one", pub)]
            if C.replay:
                cands += [("an old published one that mallory replays", BUNDLES.objs[b]) for b in st.pubs if b != st.pub]
            if C.attacker in DELIVERERS:
                aps = SNAPS.objs[snap].ps
                cands += [("one of mallory's", B) for B in mallory_bundles(st, me, anchor[0], (), 0, 0, aps)]
            for words, B in cands:
                nh = offer(st, hi, B, anchor)
                if nh is not None:
                    yield (
                        "the admins enroll %s again with %s anchor (%s); its first bundle is %s: %s"
                        % (
                            me,
                            "the newest" if snap == st.hm else "an older",
                            sname(snap),
                            words,
                            describe_bundle(B),
                        ),
                        with_host(st, hi, nh),
                    )


def merge_any_moves(st: State):
    """Attacker 2 changes what is on the main branch, with merge rights and no admin key.

    Draft 4. She can put any signed snapshot there: one that was never merged, or an
    older one of the main branch. The checks on a proposed change do not stop her (with
    Cfg.gate they do, as another reading). What binds her is the release check that the
    builder runs against the published commit, and the honest tools, which sign only on
    top of a main branch they accept.

    Draft 3. She merges any signed snapshot that the release check lets the builder
    publish. A main branch that the builder refuses gave her nothing there, because
    admins could sign on top of any signed snapshot anyway.
    """
    pool = dict(st.snaps)
    if not D4:
        base = BUNDLES.objs[st.pub].snap
        for s, sig in st.snaps:
            if s != st.main and st.main not in lineset(s) and release_check(s, sig, base, st.clock, pool):
                # Bound: what this leaves off the main line must still fit the branch budget.
                if sum(1 for x in pool if x not in lineset(s)) > C.BR:
                    continue
                yield (
                    "mallory merges a branch that was never merged, with %s" % sname(s),
                    st._replace(main=s),
                )
        return
    mainline = lineset(st.main)
    for s, sig in st.snaps:
        if s == st.main or not full(s, sig):
            continue
        if C.gate and not release_check(s, sig, st.main, st.clock, pool, proposed=True):
            continue
        if sum(1 for x in pool if x not in lineset(s)) > C.BR:
            continue  # bound, as above
        if s in mainline:
            lab = "mallory sets the main branch back to %s"
        elif SNAPS.objs[s].parent == st.main:
            lab = "mallory merges the branch with %s, which the admins had not merged"
        else:
            lab = "mallory replaces the main branch's snapshot with %s, which was never merged"
        yield lab % sname(s), st._replace(main=s)


def file_moves(st: State):
    """Draft 3 approvals, with Cfg.edit: someone with merge rights edits a ticket's file, or puts it back.

    The edited file keeps the id and shows an expiry that has already passed. It no
    longer verifies, so the builder leaves it out. In draft 4 nothing reads the file for
    a revocation, and an edit does what a deletion does; build_moves covers both.
    """
    if RFIX or not C.edit:
        return
    for t in st.tix:
        T = TIXS.objs[t]
        if T.tid in st.edits:
            yield (
                "mallory puts the signed file of ticket %d back" % T.tid,
                st._replace(edits=tuple(x for x in st.edits if x != T.tid)),
            )
        elif st.clock < T.expires:
            yield (
                "mallory edits the file of ticket %d: its expires_at now reads %d" % (T.tid, T.issued),
                st._replace(edits=tuple(sorted(st.edits + (T.tid,)))),
            )


def step(st: State):
    yield from world_moves(st)
    a = C.attacker
    if a in DELIVERERS:
        yield from deliver_moves(st)
    if a in MERGERS:
        yield from merge_any_moves(st)
        yield from file_moves(st)
    if C.replay:
        yield from replay_moves(st)


# ----------------------------------------------------------------------------------------
# Rendering, for traces.


def render(st: State) -> str:
    M = SNAPS.objs[st.main]
    out = ["t=%d  main: %s under R%d  files: %s active" % (st.clock, sname(st.main), M.under, people_names(st.files))]
    for hi, h in enumerate(st.hosts):
        B = BUNDLES.objs[h.cp]
        act = active(st, hi)
        bits_ = ["%s holds %s" % (HOSTS[hi], describe_bundle(B))]
        if h.holds:
            bits_.append("holds on " + ", ".join("%s (number %d)" % x for x in h.holds))
        bits_.append("active: " + (", ".join(sorted(act)) or "none"))
        out.append("  " + "; ".join(bits_))
    if st.at:
        out.append(
            ("  tools remember: " if MEM else "  admins last fetched: ")
            + ", ".join("%s S%d" % (ADMIN_NAME[a], at_of(st, a)) for a in bits(C.admins))
            + ("; last honest merge: S%d" % st.hm if st.hm != st.main else "")
        )
    return "\n     ".join(out)
