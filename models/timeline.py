"""Model 2: one host over time. What the agent grants, withdraws and tears down, and when.

Which text is checked
---------------------
By default the contracts as they stand: C3 "Reconcile", "Take-away mode" and "Time",
C1 "`approvals/`" and C2 "Approval ticket". Two earlier texts can be checked instead,
so that the findings made against them can be reproduced.

`--eight-days` checks the rule for revocations that the contracts had before: a line
of `approvals/revoked` carried `revoked_at`, and a revocation lived for 8 days from
it. See "The earlier rule for revocations".

`--draft3` checks the third draft of C2. What differs from the contracts as they stand:

- The commit (D10). Fourth: in step 12, an admin account whose recorded sources have
  ended by `now` gets an owed teardown, and the record is then rewritten from the new
  checkpoint. Third: the record is written only by a reconcile.
- The time floor (D9). Fourth: the highest `issued_at` accepted, raised only at a
  commit. Third: it also moves forward while the agent runs.
- A clock fault. Now: the wall clock is more than 600 seconds behind the floor; the
  agent is in take-away mode and withdraws every sudo rule, every key and every local
  group membership it wrote. Third: it removes sudo rules and still grants.
- Two orders are fixed in the fourth draft and were open in the third: a thing is
  withdrawn before sessions are ended, and a record stops saying "in place" before the
  thing is removed. With either turned round the checker finds the known attack.

What is modelled
----------------
One host, a clock that ticks in whole steps, and the agent of C3 "Reconcile", written
out as single durable writes with a crash possible between any two.

- Bundles are built at any time from a small menu of contents, and reach the host at
  once, late or never (it takes any bundle with a higher serial; a bundle is never
  refused for being old). A commit (step 12) is one atomic write.
- A reconcile runs on every start, on every tick while the agent runs, and after every
  commit. It resolves afresh from the checkpoint and the time, records as owed the
  teardowns that time created, withdraws, tears down, grants, and records completion.
  Time does not pass inside a reconcile unless the agent crashes in it.
- Each thing the host puts in place has a record (none, entered, done) and the thing
  itself. A grant is: enter, write, mark done. A withdrawal is: mark as not done,
  remove, clear the record. A teardown is: end the account's sessions, then clear the
  owed entry.
- Keys and sudo rules carry their deadline and stop working at it with no agent. A
  local group, a managed group membership and a delivered secret have none: only the
  agent takes them away.
- Take-away mode (a stale checkpoint, or a clock fault): nothing is added that is not
  recorded as in place, and no deadline of something in place is moved later. A secret
  recorded as in place is put back after a reboot.
- A clock fault ends no session and leaves delivered secrets and managed group
  memberships. When it ends, the next reconcile writes again what the checkpoint
  still grants.
- Sessions start whenever the account's keys work, also in the middle of a reconcile,
  and never end by themselves.

Configurations:

- "admin": protected host `inf-1`, admin account `sarah-admin` with a standing entry
  and two tickets, A = [1,2) and B = [3,5). `ttl.privileged` 4, `ttl.login` 5.
- "delegated": delegated host `dev-1`, normal account `sarah` with login keys, sudo
  and the local group `docker`. `ttl.privileged` 2, `ttl.login` 3.
- "stale": the same host and account with login keys, membership of a managed reader
  group and a secret for that group, with a reboot, which loses the secret file.
- With a wrong wall clock (delegated and stale only). A step is 300 seconds here, so
  step 7 lets a bundle be dated one step ahead of the wall clock and a clock fault is a
  wall clock more than two steps behind the floor. The wall clock can be set back 300
  seconds at a time or 1200 at once, or be 1200 ahead while a bundle is dated that far
  ahead, and can be corrected at any moment. sudo and the key lookup read the wall
  clock; the agent reads `now`. At a commit `now` is read after the floor is raised.
- "probe": a fresh bundle is published at every step and offered at once, the agent
  never stops, and only the wall clock is against the host.
- A second, small model for a revoked ticket: one ticket, its file and its line in
  `approvals/`, the admins records as versions that only go up, and what the host
  remembers. A step is one day, and the wall clock can be 10 days ahead or 3 behind.
  A ticket counts only under the admins record it names. A line of
  `approvals/revoked` is the ID alone and stays until a change whose snapshot names a
  later admins record; `bunkhouse sign` then empties the file. The host forgets a
  revocation only when it commits a bundle with a later admins record. A ticket's
  file may be deleted when its ID is on a line, when it names an admins record that
  is not the last one, or when it has expired. The honest builder publishes the
  ticket only while its file is in the directory, its ID is on no line and it names
  the last record. A bundle or an admins record can be dated 10 days ahead, and the
  host can be enrolled again. Three more people can be switched on: someone with a
  bundle key who kept every signed snapshot and a copy of the ticket, someone with
  write access who kept a copy, and admins who sign a snapshot that drops the line
  under the same admins record, against C1.

The earlier rule for revocations (`--eight-days`)
-------------------------------------------------
The same small model with no admins records. A line is `<approval_id> <revoked_at>`.
It may be deleted once `revoked_at` plus 8 days has passed and the ticket's file is
gone, and a host forgets a revocation when its time floor has passed `revoked_at` plus
8 days. The laptop that signs the revocation can have a slow clock, and the ticket can
be dated ahead. Kept to reproduce the three leaks that made the contracts drop it.

Ghost state, which the agent never reads, is the ground truth for the rules:

- A session is *doomed* when its account loses the thing by policy while the session
  is open: an accepted bundle no longer grants it, or a ticket that was the account's
  last source reaches its `expires_at`. A session is also doomed if it starts while
  something already lost by policy is still usable. A session is *late* if it starts
  while a teardown for its account is still pending.
- `gin` is what the agent itself has put in place and not taken away. A reboot does
  not take a secret out of it.

Rules
-----
A1  when a reconcile completes, no doomed session is left (R14).
A2  the agent ends a session only if it is doomed or late: never for a lapse, and
    never for nothing.
B   the agent never writes an admin account's keys and sudo rule while a doomed
    session of that account is open (R14 item 3).
C   no key and no sudo rule works at or after its deadline, agent running or not.
    With a right wall clock this holds by the way a deadline is written; the switch
    `notafter_inclusive` shows it is not empty. Not checked while the wall clock is
    behind: that is a stated limit (L33, L36).
D   every grant the agent writes is granted by the checkpoint it holds, inside its
    window by the true time and with that window's deadline, and when the checkpoint
    is past `issued_at + ttl.login` it is something the agent already had in place.
    While the wall clock is behind by X this is checked only as far as the limit goes:
    the window is honoured X longer, and not more (L33).
E   an owed teardown disappears only when the agent has carried it out.
F   from the start of any reconcile, a crash after any write (or after any two; one in
    the clock runs), followed by a restart with no new bundle and no time passing, ends
    in the same state as no crash. A reconcile left alone always completes.
G   when a reconcile completes, everything in place is granted by the checkpoint the
    host holds, inside its window by `now`, with that window's deadline.
H   no grant is written outside its window as the time floor measures it.
K   when a reconcile completes in a clock fault, no sudo rule, no key and no local
    group membership is left (third draft: no sudo rule).
KL  once a reconcile has completed in a clock fault, no login is accepted while the
    fault lasts.
K2  in a clock fault the agent adds nothing that was not in place.
TL  in take-away mode the agent moves no deadline of something in place later.
FL  the floor moves only at a commit, and never down.
FE  with a right wall clock nothing starts a clock fault, and nothing moves the floor
    while one lasts: so the fault runs out by itself.
S   probe only: while the clock is at most 300 seconds behind, every reconcile ends on
    the newest bundle.
R   revocation model: a ticket is never honoured once the host accepted its revocation.
R2  revocation model: a ticket is never honoured under a snapshot signed after its
    revocation went.
RB  revocation model: a ticket in a bundle that the honest builder built after its
    revocation was signed is never honoured. R2 and RB leave aside a snapshot that
    admins signed against C1, which R covers on a host that saw the line.
X   revocation model: a ticket is never honoured after its `expires_at`, once the host
    accepted a bundle dated at or after it.
With `--eight-days` the rules are R, X, and R2 in this form: never honoured under a
snapshot that dropped the revocation as the 8-day rule allows.

Stated limits (security-model.md L33, L34, L36, L37, L38) are witnesses, not rules: each
must be reached, and is printed with its shortest trace. They do not make the script
fail. The script exits 0 when every rule holds, every witness and limit is reached and
every known attack is found.

Switches (each turns one protection off, so that the checker finds the known attack)
----------------------------------------------------------------------------------
`stored_plan`, `owed_replaced`, `no_gap_teardown`, `stale_adds`, `owed_in_memory`,
`notafter_inclusive`, `lapse_tears_down`, `mark_done_first`, `teardown_first`,
`withdraw_record_last`, `sources="record"` (the commit does not record what ended),
`no_fault`, `fault_takeaway=False` (a clock fault still grants), `floor_monotonic`,
`no_floor`, `fault_withdraws=("sudo",)` (a clock fault leaves keys and local groups),
`takeaway_no_later=False`, and in the revocation model `no_memory`, `any_head` (a
ticket counts under any admins record), `drop_same_head` (a line may go with no later
admins record), `head_back` (a host goes back to an earlier admins record and
snapshot), `no_floor` and `reset` (an operator may set the floor back). The earlier
rule for revocations has `no_memory`, `wall_forget`, `no_floor`, `reset` and
`line_before_file` (a line may be deleted while the ticket's file is still there).
On the delegated host the floor only matters after a bundle that was dated ahead, and
there it fails closed; what it protects is a time that admins signed, so `no_floor`
and `reset` are shown on a ticket's `expires_at`. `takeaway_no_later=False` breaks TL
only together with `fault_withdraws=("sudo",)`: see "What the runs show".

Readings chosen
---------------
- Take-away mode: "grants nothing" is read as "adds nothing that was not in place". A
  secret recorded as in place is delivered again after a reboot. `takeaway_strict`
  (nothing is written at all) is run beside it.
- A clock fault is exactly "more than 600 seconds behind the floor", so it ends while
  the wall clock is still up to 600 seconds behind the floor.
- In a clock fault a managed group membership stays: it is not a local group.
- Revocation model: C1 says when a line may go, and does not say that it must. So a
  line can also stay across a new admins record, put back by hand after `bunkhouse
  sign` emptied the file. At a commit with a later admins record the host first
  forgets what it remembered and then adds what the bundle brings. A ticket's file may
  be added again once its ID is on no line (C1: "an ID whose file was deleted and
  that has no line is unknown" to the check), by someone with write access. A host is
  enrolled again with today's bundle from the honest builder.
- With `--eight-days`, "has passed" means strictly later, in whole days.
- `commit_when_due`: a bundle may be committed after a start or a tick and before the
  reconcile. Third-draft readings of step 3 (`sources`) are kept for `--draft3`.

Left out
--------
- Signatures, serial and epoch checks, holds, suspensions, bindings and clashes. A
  ticket is a time window and nothing else. A revocation exists only in the small
  second model.
- A teardown that cannot finish. Here ending sessions always works.
- A wrong clock on the protected host, in the main model: an admin account's keys in
  a clock fault, tickets that seem to start early, and what `now` at the commit decides
  for an admin account's recorded sources when the clock is behind. The small second
  model has one ticket and no sessions. Clock errors under 300 seconds.
- In the revocation model: an ID that a later ticket uses again, an epoch change, a
  fork of the admins chain, a retired bundle key, and an enrollment from an anchor
  with a bundle that is not today's. A bundle is committed in the move that builds
  it; a late one is played by the person with a bundle key.
- Several accounts, several hosts, a host that becomes admin-only or leaves the list.
- A shortened TTL. A bundle with a higher serial and an older `issued_at` appears only
  after a bundle that was dated ahead.
- Sessions that end by themselves, and root processes that left their session.

Bounds
------
One account, session flags as a set (two sessions with the same flags are one).
"admin": time 0 to 6, the first bundle and two more. "delegated" and "stale": time 0
to 5, the first bundle and two more. Wrong-clock runs: time 0 to 4 or 5, the first
bundle and one or two more, a wall clock at most 1500 seconds behind. Probe: 9 steps.
Revocation model: days 0 to 14, or 0 to 9 where the ticket ends on day 7 and more is
switched on (no rule counts days), three commits or enrollments, one or two new admins
records. The known-attack runs, and every run under `--quick`, use smaller bounds. Each
run prints its bounds. Within them the search is exhaustive.

What the runs show
------------------
The contracts as they stand (default): every rule holds, and the script exits 0.
- Finding 2 of the third draft is closed by the commit: A1, A2 and B hold on the
  protected host, and come back when the commit no longer records what ended.
- Finding 3 is closed by the fixed floor and the clock fault: in a fault nothing is
  added (K2) and nothing with a deadline is left (K, KL), and outside one the agent
  is late by at most what the wall clock is behind (L33).
- The two orders are fixed, and each turned round is found as an attack.
- A clock fault seen with a right wall clock ends by itself (FE), and the key, the
  sudo rule and `docker` come back. It never ended while the floor followed the
  monotonic clock.
- What the simpler floor costs is reached as stated limits L33, L34 and L37. A wall
  clock more than 300 seconds behind makes every fresh bundle fail step 7, and a clock
  stepped back 300 seconds at a time is then never a clock fault: a window is stretched
  for as long as the clock is held.
- With "a clock fault withdraws the sudo rules only", a login is accepted in a fault
  the agent has seen, in 5 moves, and past the key's deadline in 8.
- TL holds with or without the bullet "no later deadline for something in place": in
  a stale checkpoint every deadline has passed, and in a clock fault everything with a
  deadline is withdrawn, so nothing with a deadline is ever written in take-away mode.
- A reboot in take-away mode: putting back what was in place breaks no rule, and
  neither does writing nothing at all.
- A revoked ticket: R, R2, RB and X hold with every actor at once, with the ticket
  dated 3 or 6 days ahead, with admins records dated ahead and with two new records.
  R, R2 and RB also hold with no time floor at all: no clock is involved.
- Revoke, new admins record, list emptied, file added again: the honest builder
  leaves the ticket out, and a host drops it from anyone else's bundle, because it
  names the earlier record. That one check carries the rule: with `any_head` R2 and RB
  break in 3 moves and R in 4.
- A bundle under the earlier record is refused by a host that holds the new one. With
  `head_back` R breaks in 5 moves.
- The host's memory is needed only against a snapshot that admins signed against C1
  under the same record: without such a snapshot every rule holds with no memory.
  Enrolling a host again loses that memory: after such a snapshot it honours the
  ticket again, in 4 moves. C3 says of enrollment that the current snapshot still
  carries every revocation that can matter, which is so only while C1 is kept.
- A line, and the host's memory of it, live until the next admins record.

The earlier rule for revocations (`--eight-days`): with right clocks nobody brings a
revoked ticket back. Three leaks, each a shortest trace that breaks R and R2: after a
ticket dated 3 days ahead, or a revocation signed on a laptop 3 days slow, someone
with a bundle key who kept a copy presents the ticket once the revocation is
forgotten; and with either, someone with write access adds the ticket's file again
once its line is gone, and the honest builder publishes it. It exits 1 by design.

Third draft (`--draft3`): findings 2 and 3 and the two orders, as first reported. It
exits 1 by design.

Run `python3 models/timeline.py` (all runs), `--quick`, `--draft3` or `--eight-days`.
`--trace` adds the traces of the known attacks, `--show TEXT` those of witnesses.
"""

from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ProcessPoolExecutor
from typing import NamedTuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mc  # noqa: E402

INF = 99
MAX_WRITES = 60  # a reconcile left alone must complete within this many writes
NONE, ENTERED, DONE = 0, 1, 2
STOPPED, DUE, RUN, IDLE, RUN_A = 0, 1, 2, 3, 4  # RUN_A: in a reconcile, before step 3
OK, LATE, DOOMED = 0, 1, 2
FLAG = {OK: "ok", LATE: "late", DOOMED: "doomed"}


class Bundle(NamedTuple):
    serial: int
    issued: int
    grants: frozenset


class St(NamedTuple):
    t: int  # the time
    bundles: tuple  # every bundle built so far; the index is the serial
    cp: int  # checkpoint: serial of the newest bundle the host accepted
    owed: bool  # a teardown of the account is owed (durable)
    rec: tuple  # in place, per item: NONE, ENTERED or DONE
    src_end: int  # admin: "when the account's sources end", as last written; -1 if none
    phys: tuple  # per item: None, or its deadline (INF when it has none)
    plan: tuple  # only with stored_plan: grants still to be finished
    mem_owed: bool  # only with owed_in_memory: a teardown remembered in memory
    watch_from: int  # since when the checkpoint has been watched: the later of the
    # last completed reconcile and the commit (kept only if a reading needs it)
    phase: int  # STOPPED, DUE (running, reconcile due), RUN_A and RUN (in a reconcile), IDLE
    recovering: bool  # this reconcile began with unfinished work on disk
    sess: frozenset  # open sessions: (holds the local group, flag)
    pending: bool  # ghost: a loss by policy that no teardown has answered yet
    gin: frozenset  # ghost: items the agent put in place and has not taken away
    skew: int  # only with clock: the wall clock is this far behind the true time
    floor: int  # only with clock: the time floor, durable
    faulted: int  # ghost, only with track_fault: 0 no reconcile has seen a clock fault,
    # 1 one has, 2 one has while the wall clock was right
    fdone: int  # ghost, only with track_fault: 1 a reconcile has completed in the clock
    # fault that is going on, 2 such a fault has ended since, 0 neither


class Cfg:
    def __init__(self, **kw):
        self.name = "?"
        self.kind = "contract"  # contract | attack | reading | repair | probe
        # 4: the fourth drafts (brief D9 and D10, C3). 3: the third draft of C2.
        self.draft = draft = kw.get("draft", 4)
        self.world = "admin"
        self.max_bundles = 3  # the first one and two more
        self.reboot = False
        self.max_states = 4_000_000
        self.check_crash = True  # rule F
        self.crash_depth = 2  # rule F: how many crashes in one reconcile
        # protections
        self.stored_plan = False
        self.owed_replaced = False
        self.no_gap_teardown = False
        self.stale_adds = False
        self.owed_in_memory = False
        self.notafter_inclusive = False
        self.lapse_tears_down = False
        self.mark_done_first = False
        self.no_floor = False
        self.no_fault = False
        # the wall clock can be wrong, and the agent keeps a time floor
        self.clock = False
        self.floor_monotonic = draft == 3  # third draft: the floor follows the monotonic clock
        self.fault_margin = 0 if draft == 3 else 2  # fault: wall clock more than this behind the floor
        self.ahead_ok = 0 if draft == 3 else 1  # step 7: issued_at at most this far ahead of the wall clock
        self.fault_takeaway = draft != 3  # D9: a clock fault puts the agent in take-away mode
        self.back_steps = (3,) if draft == 3 else (1, 3)  # by how much the wall clock can be set back
        self.skew_max = 3 if draft == 3 else 4
        self.ahead = 0  # above 0: the wall clock can be this far ahead, and a bundle can be dated so
        self.steady = False  # a fresh bundle is published at every step and offered at once
        self.removal_at = 0  # with steady: from this time on the bundles grant the login only
        self.no_stop = False  # the agent never stops and never crashes
        self.track_fault = False
        # readings
        self.sources = "record" if draft == 3 else "atomic"
        self.teardown_first = False
        self.withdraw_record_last = False
        self.commit_when_due = True
        # third draft only: a possible repair for finding 3
        self.fault_writes_nothing = False
        # the stricter reading of take-away mode: nothing is written at all, also not a
        # secret that was in place before a reboot
        self.takeaway_strict = False
        # C3 "Take-away mode", last bullet: no later deadline for something in place
        self.takeaway_no_later = draft != 3
        # C3 "Clock fault": what a fault withdraws at once. Everything the agent wrote
        # that ends at a deadline; in the third draft the sudo rules only.
        self.fault_withdraws = ("sudo",) if draft == 3 else ("sudo", "keys", "docker")
        # expectations
        self.must_break = ()
        self.findings = {}
        self.want = ()
        self.never = ()  # witnesses that must not be reached
        self.limits = ()  # stated limits: witnesses that must be reached, printed with a trace
        self.probes = ()  # witnesses that are only reported, reached or not
        self.limit_rules = {}  # rules whose break is itself a stated limit: rule -> limit
        self.__dict__.update(kw)
        w = WORLDS[self.world]
        self.admin = w["admin"]
        self.host = w["host"]
        self.account = w["account"]
        self.items = w["items"]
        self.P = w["P"]
        self.L = w["L"]
        self.T = kw.get("T", w["T"])
        self.tickets = w.get("tickets", {})
        self.menu = kw.get("menu", w["menu"])
        self.init = kw.get("init", w["init"])
        self.sensitive = w["sensitive"]
        self.deadline_items = w["deadline_items"]

    def but(self, **kw):
        keep = ("T", "menu", "init")
        d = {k: v for k, v in self.__dict__.items() if k in DEFAULT_KEYS or k in keep}
        if "world" in kw:
            for k in keep:
                d.pop(k, None)
        if kw.get("draft", self.draft) != self.draft:
            for k in DRAFT_KEYS:
                d.pop(k, None)
        d.update(kw)
        return Cfg(**d)

    def bounds(self) -> str:
        return (
            f"time 0..{self.T}, ttl.privileged {self.P}, ttl.login {self.L}, "
            f"bundles {self.max_bundles}"
        )


def fs(*xs):
    return frozenset(xs)


WORLDS = {
    "admin": {
        "admin": True,
        "host": "inf-1",
        "account": "sarah-admin",
        "items": ("keys and sudo rule",),
        "P": 4,
        "L": 5,
        "T": 6,
        "tickets": {"A": (1, 2), "B": (3, 5)},
        "menu": (fs(), fs("standing"), fs("A", "B"), fs("B")),
        "init": (fs("standing"), fs("A", "B"), fs("A")),
        "sensitive": ("keys and sudo rule",),
        "deadline_items": ("keys and sudo rule",),
    },
    "delegated": {
        "admin": False,
        "host": "dev-1",
        "account": "sarah",
        "items": ("keys", "sudo", "docker"),
        "P": 2,
        "L": 3,
        "T": 5,
        "menu": (fs(), fs("keys"), fs("keys", "sudo"), fs("keys", "sudo", "docker")),
        "init": (fs("keys", "sudo", "docker"), fs("keys")),
        "sensitive": ("keys", "sudo", "docker"),
        "deadline_items": ("keys", "sudo"),
    },
    "stale": {
        "admin": False,
        "host": "dev-1",
        "account": "sarah",
        "items": ("keys", "member", "secret"),
        "P": 2,
        "L": 3,
        "T": 5,
        "menu": (fs("keys"), fs("keys", "member"), fs("keys", "member", "secret")),
        "init": (fs("keys"), fs("keys", "member", "secret")),
        "sensitive": ("keys", "member"),
        "deadline_items": ("keys",),
    },
}
DRAFT_KEYS = ("sources", "floor_monotonic", "fault_margin", "ahead_ok", "fault_takeaway",
              "back_steps", "skew_max", "takeaway_no_later", "fault_withdraws")
DEFAULT_KEYS = set(Cfg().__dict__) - {
    "admin", "host", "account", "items", "P", "L", "T", "tickets", "menu", "init",
    "sensitive", "deadline_items",
}

# ----------------------------------------------------------------------------------
# What a bundle grants


def policy(cfg: Cfg, b: Bundle, t: int, item: str) -> bool:
    """Granted by the bundle's content at time t, freshness windows aside."""
    if cfg.admin:
        if "standing" in b.grants:
            return True
        return any(cfg.tickets[k][0] <= t < cfg.tickets[k][1] for k in b.grants)
    return item in b.grants and "keys" in b.grants  # R15: no login, nothing else


def window(cfg: Cfg, b: Bundle, t: int, item: str):
    """The deadline of the grant under this bundle at time t; None when it has none."""
    if cfg.admin:  # W, "The window"
        ends = [b.issued + cfg.P] if "standing" in b.grants else []
        for k in b.grants:
            if k in cfg.tickets and cfg.tickets[k][0] <= t < cfg.tickets[k][1]:
                ends.append(min(cfg.tickets[k][1], b.issued + cfg.P))
        return max(ends) if ends else None
    if item == "keys":
        return b.issued + cfg.L
    if item in ("sudo", "docker"):
        return b.issued + cfg.P
    return None


def sources_end(cfg: Cfg, b: Bundle, t: int) -> int:
    """When the admin account's sources end under this bundle, seen from time t."""
    if "standing" in b.grants:
        return INF
    end, grew = t, True
    while grew:
        grew = False
        for k in b.grants:
            s, e = cfg.tickets[k]
            if s <= end < e:
                end, grew = e, True
    return end


def wall(s) -> int:
    return s.t - s.skew


def agent_now(cfg: Cfg, s) -> int:
    """`now`: the later of the wall clock and the time floor."""
    if not cfg.clock:
        return s.t
    return wall(s) if cfg.no_floor else max(wall(s), s.floor)


def fault(cfg: Cfg, s) -> bool:
    """Clock fault: the wall clock is more than 600 seconds behind the floor.

    Fourth draft: a step is 300 seconds, so more than two steps. Third draft: a step is
    far over 600 seconds, so any step.
    """
    return (cfg.clock and not cfg.no_floor and not cfg.no_fault
            and s.floor - wall(s) > cfg.fault_margin)


def takeaway(cfg: Cfg, s, now: int) -> bool:
    """Take-away mode: a stale checkpoint or, from the fourth draft on, a clock fault."""
    if stale(cfg, s.bundles[s.cp], now) and not cfg.stale_adds:
        return True
    return cfg.fault_takeaway and fault(cfg, s)


def stale(cfg: Cfg, b: Bundle, now: int) -> bool:
    return now >= b.issued + cfg.L


def works(cfg: Cfg, item: str, p, wall: int, sudo: bool = False) -> bool:
    """Does the thing in place work now? Keys and sudo read the wall clock."""
    if p is None:
        return False
    if item not in cfg.deadline_items:
        return True
    if cfg.notafter_inclusive and (sudo or item == "sudo"):
        return wall <= p  # NOTAFTER includes the second it names (S1)
    return wall < p


def usable_though_lost(cfg: Cfg, s: St) -> bool:
    b = s.bundles[s.cp]
    return any(
        works(cfg, it, s.phys[i], wall(s)) and not policy(cfg, b, s.t, it)
        for i, it in enumerate(cfg.items)
        if it in cfg.sensitive
    )


def allowed(cfg: Cfg, s: St, i: int, now: int) -> bool:
    """May the agent have item i in place now, under its checkpoint?"""
    b, it = s.bundles[s.cp], cfg.items[i]
    if not policy(cfg, b, now, it):
        return False
    w = window(cfg, b, now, it)
    if w is not None and now >= w:
        return False
    if takeaway(cfg, s, now) and s.rec[i] != DONE:
        return False  # take-away mode adds nothing that is not already in place
    if fault_removes(cfg, it) and fault(cfg, s):
        return False  # clock fault: what ends at a deadline is withdrawn
    return True


def fault_removes(cfg: Cfg, it: str) -> bool:
    return it in cfg.fault_withdraws


def put(t: tuple, i: int, x) -> tuple:
    return t[:i] + (x,) + t[i + 1 :]


# ----------------------------------------------------------------------------------
# The agent


def commit(cfg: Cfg, s: St, k: int):
    """Steps 11 and 12 for bundle k. One atomic write."""
    old, new = s.bundles[s.cp], s.bundles[k]
    if cfg.clock and cfg.draft != 3:  # item 4: `now` is read after item 1 raised the floor
        now = agent_now(cfg, s._replace(floor=max(s.floor, new.issued)))
    else:
        now = agent_now(cfg, s)
    lost = [
        it for it in cfg.sensitive if policy(cfg, old, now, it) and not policy(cfg, new, now, it)
    ]
    event = bool(lost)
    owed, mem, src_end = s.owed, s.mem_owed, s.src_end
    if cfg.owed_in_memory:
        mem = mem or event
    elif cfg.owed_replaced:
        owed = event
    else:
        owed = owed or event
    note = []
    if cfg.sources == "atomic" and cfg.admin and s.rec[0] != NONE:
        if s.src_end <= now and not owed:
            owed = True
            note.append("its recorded sources had ended")
        if policy(cfg, new, now, cfg.items[0]):
            src_end = sources_end(cfg, new, now)
    plan = s.plan
    if cfg.stored_plan:
        plan = []
        for i, it in enumerate(cfg.items):
            w = window(cfg, new, now, it)
            if policy(cfg, new, now, it) and (w is None or now < w):
                val = w if it in cfg.deadline_items else INF
                if s.phys[i] != val:
                    plan.append((i, val))
        plan = tuple(plan)
    sess, pending = s.sess, s.pending
    if event:
        sess = frozenset((d, DOOMED) for d, _ in sess)
        pending = True
        note.append(f"{cfg.account} loses {' and '.join(lost)} by policy, a teardown is owed")
    label = f"agent commits bundle {k} (issued at {new.issued}: {say(new.grants)})"
    if note:
        label += ": " + "; ".join(note)
    return label, s._replace(
        cp=k, owed=owed, mem_owed=mem, src_end=src_end, plan=plan, phase=DUE,
        sess=sess, pending=pending, watch_from=now if watches(cfg) else 0,
        floor=max(s.floor, new.issued) if cfg.clock else 0,
    )


def watches(cfg: Cfg) -> bool:
    return cfg.admin and cfg.sources in ("checkpoint", "union")


def say(grants: frozenset) -> str:
    return "+".join(sorted(grants)) if grants else "nothing"


def micro(cfg: Cfg, s: St):
    """The next durable write of a reconcile, as (label, new state)."""
    now, b, acct = agent_now(cfg, s), s.bundles[s.cp], cfg.account
    owed_any = s.owed or s.mem_owed

    # Only with stored_plan: finish what was planned at commit.
    if s.plan:
        i, val = s.plan[0]
        return (
            f"agent finishes its stored plan: writes {cfg.items[i]}",
            s._replace(phys=put(s.phys, i, val), rec=put(s.rec, i, DONE), plan=s.plan[1:],
                       gin=s.gin | {cfg.items[i]}),
        )

    # Step 3, once in each reconcile: teardown events that time created.
    if s.phase == RUN_A:
        s = s._replace(phase=RUN)
        if cfg.track_fault and fault(cfg, s):
            s = s._replace(faulted=max(s.faulted, 2 if s.skew == 0 else 1))
        if cfg.admin and not owed_any:
            it = cfg.items[0]
            ended = s.rec[0] != NONE and not policy(cfg, b, now, it)
            if not cfg.no_gap_teardown:
                if cfg.sources in ("record", "union", "atomic"):
                    # the in-place record of when the account's sources end
                    ended = ended or (s.rec[0] != NONE and s.src_end <= now)
                if cfg.sources in ("checkpoint", "union"):
                    # a last source that ended, under the checkpoint held, since it was watched
                    ended = ended or any(
                        policy(cfg, b, m - 1, it) and not policy(cfg, b, m, it)
                        for m in range(s.watch_from + 1, now + 1)
                    )
            if ended:
                label = f"agent records that the sources of {acct} ended: a teardown is owed"
                if cfg.owed_in_memory:
                    return label + " (in memory)", s._replace(mem_owed=True)
                return label, s._replace(owed=True)

    def withdrawals():
        for i, it in enumerate(cfg.items):
            r, p = s.rec[i], s.phys[i]
            pol = policy(cfg, b, now, it)
            w = window(cfg, b, now, it)
            lapsed = pol and w is not None and now >= w
            if cfg.admin:
                if not (owed_any or not pol):
                    if lapsed and p is not None:
                        return (
                            f"agent removes {it} of {acct} (lapse: the window passed)",
                            s._replace(phys=put(s.phys, i, None), gin=s.gin - {it}),
                        )
                    continue
                why = "policy"
            else:
                if allowed(cfg, s, i, now):
                    continue
                why = ("policy" if not pol else "lapse: the window passed" if lapsed
                       else "lapse: clock fault" if fault(cfg, s) and fault_removes(cfg, it)
                       else "take-away mode: it was not yet in place")
                if cfg.lapse_tears_down and lapsed and r == DONE and not owed_any:
                    return (f"agent treats the lapse of {it} as a loss: a teardown is owed",
                            s._replace(owed=True))
            if cfg.withdraw_record_last:
                if p is not None:
                    return (f"agent removes {it} of {acct} ({why})",
                            s._replace(phys=put(s.phys, i, None), gin=s.gin - {it}))
                if r != NONE:
                    return (f"agent clears its record of {it}",
                            s._replace(rec=put(s.rec, i, NONE),
                                       src_end=-1 if cfg.admin else s.src_end))
                continue
            if r == DONE:
                return (f"agent marks {it} as no longer in place ({why})",
                        s._replace(rec=put(s.rec, i, ENTERED)))
            if p is not None:
                return (f"agent removes {it} of {acct} ({why})",
                        s._replace(phys=put(s.phys, i, None), gin=s.gin - {it}))
            if r == ENTERED:
                return (f"agent clears its record of {it}",
                        s._replace(rec=put(s.rec, i, NONE),
                                   src_end=-1 if cfg.admin else s.src_end))
        return None

    def teardown():
        if not owed_any:
            return None
        if s.sess:
            return (f"agent ends every session and process of {acct} (teardown)",
                    s._replace(sess=frozenset()))
        return ("agent marks the teardown done",
                s._replace(owed=False, mem_owed=False, pending=False,
                           watch_from=now if watches(cfg) else 0))

    for stage in ((teardown, withdrawals) if cfg.teardown_first else (withdrawals, teardown)):
        move = stage()
        if move is not None:
            return move

    # Step 5: grants.
    for i, it in enumerate(cfg.items):
        if cfg.fault_writes_nothing and fault(cfg, s):
            break
        if cfg.takeaway_strict and takeaway(cfg, s, now):
            break
        r, p = s.rec[i], s.phys[i]
        pol = policy(cfg, b, now, it)
        se = sources_end(cfg, b, now) if cfg.admin and pol else s.src_end
        if not allowed(cfg, s, i, now):
            if cfg.admin and pol and r != NONE and s.src_end != se:
                return (f"agent updates its record of when the sources of {acct} end ({se})",
                        s._replace(src_end=se))
            continue
        w = window(cfg, b, now, it)
        val = w if it in cfg.deadline_items else INF
        if r == NONE:
            first = DONE if cfg.mark_done_first else ENTERED
            return (f"agent enters {it} in its record" + (" as done" if first == DONE else ""),
                    s._replace(rec=put(s.rec, i, first), src_end=se))
        if cfg.admin and s.src_end != se:
            return (f"agent updates its record of when the sources of {acct} end ({se})",
                    s._replace(src_end=se))
        if (cfg.takeaway_no_later and p is not None and val > p
                and takeaway(cfg, s, now)):
            continue  # the deadline in place stays
        if p != val:
            dl = f", deadline {val}" if val != INF else ""
            return (f"agent writes {it} for {acct}{dl}",
                    s._replace(phys=put(s.phys, i, val), gin=s.gin | {it}))
        if r == ENTERED:
            return f"agent marks {it} as done", s._replace(rec=put(s.rec, i, DONE))

    # Step 6.
    sess = frozenset((d, OK if f == LATE else f) for d, f in s.sess)
    done = "reconcile completes" + (" (recovery after a crash)" if s.recovering else "")
    return done, s._replace(phase=IDLE, recovering=False, sess=sess, pending=False,
                            watch_from=now if watches(cfg) else 0)


def unfinished(s: St) -> bool:
    return s.owed or ENTERED in s.rec or bool(s.plan)


# ----------------------------------------------------------------------------------
# Everything that can happen


def secs(cfg: Cfg, k: int) -> str:
    """How a clock amount is printed: a step is 300 seconds in the fourth-draft clock runs."""
    return f"{k * 300} seconds" if cfg.draft != 3 else f"{k} steps"


def offers(cfg: Cfg, s: St) -> list:
    """The bundles the host could commit now."""
    if not (s.phase == IDLE or (s.phase == DUE and cfg.commit_when_due)):
        return []
    ks = list(range(s.cp + 1, len(s.bundles)))
    if cfg.steady:  # the publishing location serves the newest bundle only
        ks = [k for k in ks if k == len(s.bundles) - 1]
    # step 7: a candidate dated too far ahead of the wall clock is rejected
    return [k for k in ks if not cfg.clock or s.bundles[k].issued <= wall(s) + cfg.ahead_ok]


def make_step(cfg: Cfg):
    acct = cfg.account

    def step(s: St):
        for label, n in moves(s):
            if cfg.track_fault:
                if fault(cfg, n):
                    done = label.startswith("reconcile completes")
                    fd = 1 if s.fdone == 1 or done else n.fdone
                else:
                    fd = 2 if s.fdone else 0
                if fd != n.fdone:
                    n = n._replace(fdone=fd)
            yield label, n

    def moves(s: St):
        running = s.phase != STOPPED
        b = s.bundles[s.cp]
        ready = offers(cfg, s)

        # the agent
        if s.phase in (RUN, RUN_A):
            yield micro(cfg, s)
        if s.phase == DUE and not (cfg.steady and ready):
            note = ""
            if cfg.steady and len(s.bundles) - 1 > s.cp:
                note = (" (the newest bundle is refused at step 7: it is dated more than 300 "
                        "seconds ahead of the wall clock)")
            yield "agent begins a reconcile" + note, s._replace(phase=RUN_A)
        if s.phase == STOPPED:
            yield ("agent starts" + (", with unfinished work on disk" if unfinished(s) else ""),
                   s._replace(phase=DUE, recovering=unfinished(s)))
        if running and not cfg.no_stop:
            word = "crashes" if s.phase in (RUN, RUN_A) else "is stopped"
            yield f"agent {word}", s._replace(phase=STOPPED, mem_owed=False, recovering=False)

        # a bundle reaches the host
        for k in ready:
            label, s2 = commit(cfg, s, k)
            late = stale(cfg, s.bundles[k], s.t)
            yield label + (" [it arrives after its login window]" if late else ""), s2

        # time
        if s.t < cfg.T and s.phase in (STOPPED, IDLE):
            t2 = s.t + 1
            sess, pending, note = s.sess, s.pending, ""
            if cfg.admin and policy(cfg, b, s.t, cfg.items[0]) and not policy(
                cfg, b, t2, cfg.items[0]
            ):
                sess = frozenset((d, DOOMED) for d, _ in sess)
                pending = True
                note = f": the last source of {acct} ends"
            bundles = s.bundles
            if cfg.steady:  # the builder publishes a fresh bundle at every step
                g = cfg.menu[-1] if t2 < cfg.removal_at else cfg.menu[0]
                bundles += (Bundle(len(bundles), t2, g),)
                if t2 == cfg.removal_at:
                    note += f": the bundles published from now on grant {say(g)} only"
            # third draft only: the floor follows the monotonic clock while the agent runs
            up = 1 if cfg.clock and cfg.floor_monotonic and s.phase == IDLE else 0
            yield (f"time passes to {t2}{note}",
                   s._replace(t=t2, sess=sess, pending=pending, floor=s.floor + up,
                              bundles=bundles, phase=DUE if s.phase == IDLE else STOPPED))

        # the wall clock
        if cfg.clock and s.phase in (STOPPED, IDLE):
            for k in cfg.back_steps:
                if s.skew >= 0 and s.skew + k <= cfg.skew_max:
                    yield (f"the wall clock is set back by {secs(cfg, k)}",
                           s._replace(skew=s.skew + k))
            if cfg.ahead and s.skew == 0:
                yield (f"the wall clock is set ahead by {secs(cfg, cfg.ahead)}",
                       s._replace(skew=-cfg.ahead))
            if s.skew != 0:
                yield "the wall clock is corrected", s._replace(skew=0)

        # the builder
        if not cfg.steady and len(s.bundles) < cfg.max_bundles:
            for g in cfg.menu:
                nb = Bundle(len(s.bundles), s.t, g)
                yield (f"bundle {nb.serial} is built at {s.t}: {say(g)}",
                       s._replace(bundles=s.bundles + (nb,)))
            if cfg.ahead:  # a builder with a fast clock, or someone with a bundle key
                nb = Bundle(len(s.bundles), s.t + cfg.ahead, cfg.menu[-1])
                yield (f"bundle {nb.serial} is built at {s.t}, dated {secs(cfg, cfg.ahead)} "
                       f"ahead: {say(nb.grants)}",
                       s._replace(bundles=s.bundles + (nb,)))

        # a login
        if works(cfg, cfg.items[0], s.phys[0], wall(s)):
            lost = usable_though_lost(cfg, s)
            flag = DOOMED if lost else (LATE if s.pending else OK)
            holds = (not cfg.admin) and "docker" in cfg.items and s.phys[
                cfg.items.index("docker")] is not None
            new = (holds, flag)
            if new not in s.sess:
                extra = " and gets docker" if holds else ""
                why = {OK: "", LATE: " (a teardown is pending)",
                       DOOMED: " (something lost by policy is still usable)"}[flag]
                yield (f"{acct} logs in{extra}{why}",
                       s._replace(sess=s.sess | {new}, pending=s.pending or lost))

        # a reboot: sessions end, the secret file (under /run) is gone
        if cfg.reboot and "secret" in cfg.items:
            i = cfg.items.index("secret")
            s2 = s._replace(phase=STOPPED, mem_owed=False, recovering=False,
                            sess=frozenset(), phys=put(s.phys, i, None))
            if s2 != s:
                yield "the host reboots", s2

    return step


def initial(cfg: Cfg):
    n = len(cfg.items)
    for g in cfg.init:
        s = St(0, (Bundle(0, 0, g),), 0, False, (NONE,) * n, -1, (None,) * n, (), False, 0,
               RUN_A, False, frozenset(), False, frozenset(), 0, 0, 0, 0)
        for _ in range(MAX_WRITES):  # the host starts settled under its first bundle
            if s.phase in (RUN, RUN_A):
                _, s = micro(cfg, s)
        assert s.phase == IDLE, "the first reconcile does not complete"
        yield s


# ----------------------------------------------------------------------------------
# Rules


def crash_finals(cfg: Cfg, s: St, crashes: int) -> set:
    """Every state a reconcile can end in, with up to `crashes` crashes and restarts."""
    out = set()
    cur, steps = s, 0
    while cur.phase in (RUN, RUN_A):
        if crashes:
            again = cur._replace(phase=RUN_A, mem_owed=False, recovering=unfinished(cur))
            out |= crash_finals(cfg, again, crashes - 1)
        _, cur = micro(cfg, cur)
        steps += 1
        if steps > MAX_WRITES:
            return out | {"a reconcile that never completes"}
    out.add(cur._replace(recovering=False))
    return out


def make_rules(cfg: Cfg):
    def a1(a, label, b):
        return not (label.startswith("reconcile completes") and any(f == DOOMED for _, f in b.sess))

    def a2(a, label, b):
        if "ends every session" not in label:
            return True
        return all(f != OK for _, f in a.sess)

    def rule_b(a, label, b):
        if not cfg.admin or "writes" not in label:
            return True
        return not any(f == DOOMED for _, f in a.sess)

    def rule_c(s):
        if s.skew > 0:
            return True  # stated limit: sudo and the key lookup know only the wall clock
        for i, it in enumerate(cfg.items):
            p = s.phys[i]
            if p is None or it not in cfg.deadline_items:
                continue
            if works(cfg, it, p, s.t) and s.t >= p:
                return False
            if cfg.admin and works(cfg, it, p, s.t, sudo=True) and s.t >= p:
                return False
        return True

    def rule_d(a, label, b):
        if "writes" not in label:
            return True
        cp = a.bundles[a.cp]
        if cfg.draft == 3 and a.skew and a.floor <= wall(a):
            return True  # third draft, stated limit: clock behind, floor no later, fails open
        if cfg.draft != 3 and a.skew > 0:
            # stated limit (L32): a clock that is behind by X honours every window X
            # longer. Checked here: by X, and not by more.
            for i, it in enumerate(cfg.items):
                w = window(cfg, cp, wall(a), it)
                if b.phys[i] != a.phys[i] and b.phys[i] is not None and w is not None:
                    if wall(a) >= w:
                        return False
            return True
        for i, it in enumerate(cfg.items):
            if b.phys[i] == a.phys[i] or b.phys[i] is None:
                continue
            if not policy(cfg, cp, a.t, it):
                return False
            w = window(cfg, cp, a.t, it)
            if w is not None and a.t >= w:
                return False
            if b.phys[i] != (w if it in cfg.deadline_items else INF):
                return False
            if stale(cfg, cp, a.t) and it not in a.gin:
                return False
        return True

    def rule_g(a, label, b):
        # after a completed reconcile, whatever still works is granted by the checkpoint
        if not label.startswith("reconcile completes"):
            return True
        cp, now = b.bundles[b.cp], agent_now(cfg, b)
        for i, it in enumerate(cfg.items):
            if b.phys[i] is None:
                continue
            w = window(cfg, cp, now, it)
            if not policy(cfg, cp, now, it) or (w is not None and now >= w):
                return False
            want = w if it in cfg.deadline_items else INF
            if b.phys[i] != want and not (
                ((cfg.fault_writes_nothing and fault(cfg, b))
                 or ((cfg.takeaway_strict or cfg.takeaway_no_later)
                     and takeaway(cfg, b, now))) and b.phys[i] < want
            ):
                return False
            if it == "sudo" and fault(cfg, b):
                return False
        return True

    def rule_e(a, label, b):
        if (a.owed or a.mem_owed) and not (b.owed or b.mem_owed):
            return label == "agent marks the teardown done" and not b.sess
        return True

    def rule_f(a, label, b):
        if not label.startswith("agent begins a reconcile"):
            return True
        return len(crash_finals(cfg, b, cfg.crash_depth)) == 1

    def rule_h(a, label, b):
        # the floor: no grant outside its window as the floor measures it
        if "writes" not in label:
            return True
        cp = a.bundles[a.cp]
        for i, it in enumerate(cfg.items):
            if b.phys[i] == a.phys[i] or b.phys[i] is None:
                continue
            w = window(cfg, cp, a.floor, it)
            if w is not None and a.floor >= w:
                return False
            if stale(cfg, cp, a.floor) and it not in a.gin:
                return False
        return True

    def rule_k(a, label, b):
        # clock fault: after a completed reconcile nothing that a fault withdraws is left
        in_fault = b.floor - wall(b) > cfg.fault_margin
        if not label.startswith("reconcile completes") or not in_fault:
            return True
        gone = ("sudo",) if cfg.draft == 3 else ("sudo", "keys", "docker")
        return all(b.phys[i] is None for i, it in enumerate(cfg.items) if it in gone)

    def rule_kl(a, label, b):
        # once a reconcile has completed in a clock fault, no login is accepted while
        # the fault lasts
        return not ("logs in" in label and a.fdone == 1)

    def rule_tl(a, label, b):
        # take-away mode moves no deadline of something in place later
        if "writes" not in label or not takeaway(cfg, a, agent_now(cfg, a)):
            return True
        return not any(a.phys[i] is not None and b.phys[i] is not None
                       and b.phys[i] > a.phys[i] for i in range(len(cfg.items)))

    def rule_k2(a, label, b):
        # clock fault (D9): the agent adds nothing that was not already in place
        if "writes" not in label or not (a.floor - wall(a) > cfg.fault_margin):
            return True
        return all(b.phys[i] == a.phys[i] or b.phys[i] is None or it in a.gin
                   for i, it in enumerate(cfg.items))

    def rule_fl(a, label, b):
        # the floor is raised only at a commit, and never lowered
        if b.floor == a.floor:
            return True
        return label.startswith("agent commits") and b.floor > a.floor

    def rule_fe(a, label, b):
        # with a right wall clock a clock fault can only run out: nothing starts one and
        # nothing moves the floor while one lasts
        if a.skew != 0 or b.skew != 0:
            return True
        if fault(cfg, a):
            return b.floor == a.floor
        return not fault(cfg, b)

    def rule_s(a, label, b):
        # bundles arrive normally: with the clock at most 300 seconds behind, every
        # reconcile ends on the newest bundle
        if not label.startswith("reconcile completes") or b.skew > cfg.ahead_ok:
            return True
        return b.cp == len(b.bundles) - 1

    rules = {
        "A1 no doomed session after a completed reconcile": a1,
        "A2 a session is ended only after a loss by policy": a2,
        "B no admin grant while a doomed session is open": rule_b,
        "D every grant is inside its window and not from a stale checkpoint": rule_d,
        "E an owed teardown is never lost": rule_e,
        "G after a completed reconcile only what the checkpoint grants is in place": rule_g,
    }
    if cfg.check_crash:
        rules["F a crash and a restart reach the same state"] = rule_f
    if cfg.draft != 3:
        rules["TL take-away mode moves no deadline later"] = rule_tl
    if cfg.clock:
        rules["H no grant outside its window as the time floor measures it"] = rule_h
        if cfg.draft == 3:
            rules["K in a clock fault no sudo rule is left after a reconcile"] = rule_k
        else:
            rules["K in a clock fault nothing with a deadline is left after a reconcile"] = rule_k
            if cfg.track_fault:
                rules["KL no login is accepted after a reconcile in a clock fault, "
                      "while the fault lasts"] = rule_kl
    if cfg.clock and cfg.draft != 3:
        rules["K2 in a clock fault nothing is added that was not in place"] = rule_k2
        rules["FL the floor moves only at a commit and never down"] = rule_fl
        rules["FE with a right wall clock nothing starts a clock fault or prolongs one"] = rule_fe
    if cfg.steady:
        rules["S with the clock at most 300 seconds behind the newest bundle is applied"] = rule_s
    return {"C no key or sudo rule works past its deadline": rule_c}, rules


def make_witnesses(cfg: Cfg):
    def ticket_active(s):
        b = s.bundles[s.cp]
        return cfg.admin and "standing" not in b.grants and works(cfg, cfg.items[0], s.phys[0], s.t)

    def survives_lapse(s):
        # an open session that nothing doomed, while the thing it started under has lapsed
        if s.phase != IDLE or not any(f == OK for _, f in s.sess):
            return False
        b = s.bundles[s.cp]
        for i, it in enumerate(cfg.items):
            w = window(cfg, b, s.t, it)
            if (it in cfg.sensitive and policy(cfg, b, s.t, it) and w is not None
                    and s.t >= w and s.phys[i] is None):
                return True
        return False

    def works_after_removal(s):
        # stated limit: "A removal needs the agent". Something still works although the
        # checkpoint the host holds no longer grants it, because the agent is not running.
        b = s.bundles[s.cp]
        return s.phase == STOPPED and any(
            it in cfg.deadline_items and works(cfg, it, s.phys[i], wall(s))
            and not policy(cfg, b, s.t, it)
            for i, it in enumerate(cfg.items)
        )

    def late_by_truth(a, i, it):
        w = window(cfg, a.bundles[a.cp], a.t, it)
        return (w is not None and a.t >= w) or (stale(cfg, a.bundles[a.cp], a.t) and it not in a.gin)

    def row2(a, l, b):
        hidden = a.floor <= wall(a) if cfg.draft == 3 else not fault(cfg, a)
        return ("writes" in l and a.skew > 0 and hidden and any(
            b.phys[i] != a.phys[i] and late_by_truth(a, i, it) for i, it in enumerate(cfg.items)))

    def has(s, it):
        return it in cfg.items and s.phys[cfg.items.index(it)] is not None

    def past_window(s, it):
        w = window(cfg, s.bundles[s.cp], s.t, it)
        return w is not None and s.t >= w

    def stretched(k):
        # bundles arrive normally: k steps after the removal was published the sudo rule
        # still works and `docker` is still in place, and no reconcile saw a clock fault
        def pred(s):
            return (cfg.steady and s.phase == IDLE and s.t == cfg.removal_at + k
                    and s.faulted == 0 and has(s, "docker")
                    and works(cfg, "sudo", s.phys[cfg.items.index("sudo")], wall(s)))
        return pred

    def key_late(s):
        return any(it in cfg.deadline_items and works(cfg, it, s.phys[i], wall(s)) and s.t >= s.phys[i]
                   for i, it in enumerate(cfg.items))

    state = {
        W_FAULT_RIGHT: lambda s: cfg.clock and s.skew == 0 and fault(cfg, s),
        W_KEYLATE: key_late,
        W_LIMIT: works_after_removal,
        "the admin account is active through a ticket": ticket_active,
        "a session outlives a lapse": survives_lapse,
        "a secret is in place": lambda s: "secret" in cfg.items
        and s.phys[cfg.items.index("secret")] is not None and s.t > 0,
    }
    if cfg.steady:
        for k in range(1, cfg.T - cfg.removal_at + 1):
            state[w_stretch(k)] = stretched(k)
    done = "reconcile completes"
    move = {
        W_ROW2: row2,
        W_BEHIND: row2,
        W_FAULT_KEEPS: lambda a, l, b: l.startswith(done) and fault(cfg, b)
        and has(b, "docker") and past_window(b, "docker"),
        W_FLOOR_AHEAD: lambda a, l, b: l.startswith(done) and b.skew == 0 and not fault(cfg, b)
        and b.floor > b.t and "sudo" in cfg.items
        and policy(cfg, b.bundles[b.cp], b.t, "sudo") and not past_window(b, "sudo")
        and not has(b, "sudo"),
        W_AHEAD: lambda a, l, b: l.startswith("agent commits") and b.bundles[b.cp].issued > b.t,
        W_SELF_END: lambda a, l, b: "writes" in l and a.faulted == 2 and a.skew == 0
        and not fault(cfg, a),
        W_REBOOT_FAULT: lambda a, l, b: "writes secret" in l and fault(cfg, a)
        and "secret" in a.gin,
        W_REBOOT_STALE: lambda a, l, b: "writes secret" in l and "secret" in a.gin
        and stale(cfg, a.bundles[a.cp], agent_now(cfg, a)),
        W_BACK: lambda a, l, b: l.startswith(done) and b.fdone == 2 and not fault(cfg, b)
        and all(has(b, it) for it in ("keys", "sudo", "docker")),
        W_SELF_BACK: lambda a, l, b: l.startswith(done) and b.fdone == 2 and b.faulted == 2
        and b.skew == 0 and not fault(cfg, b)
        and all(has(b, it) for it in ("keys", "sudo", "docker")),
        W_LOGIN_FAULT: lambda a, l, b: "logs in" in l and a.fdone == 1,
        W_LOGIN_FAULT_LATE: lambda a, l, b: "logs in" in l and a.fdone == 1
        and a.t >= a.phys[0],
        W_STAYS_AWAY: lambda a, l, b: l.startswith(done) and "secret" in b.gin
        and not has(b, "secret") and takeaway(cfg, b, agent_now(cfg, b)),
        "a clock fault: the agent removes the sudo rule":
            lambda a, l, b: "clock fault)" in l,
        "the clock is corrected after a fault and the sudo rule is written again":
            lambda a, l, b: "writes sudo" in l and a.skew == 0 and a.faulted >= 1,
        "a lapse: the agent removes something whose window passed":
            lambda a, l, b: "(lapse: the window" in l,
        "a teardown is carried out on an open session":
            lambda a, l, b: "ends every session" in l and bool(a.sess),
        "a crash in a reconcile, and a recovery that completes":
            lambda a, l, b: "recovery after a crash" in l,
        "a bundle arrives after its login window":
            lambda a, l, b: "after its login window" in l,
        "a ticket starts and is honoured with no new bundle":
            lambda a, l, b: cfg.admin and "writes" in l and a.t >= 3
            and a.bundles[a.cp].issued == 0 and "standing" not in a.bundles[a.cp].grants,
        "a stale checkpoint keeps what was in place and adds nothing":
            lambda a, l, b: l.startswith("reconcile completes")
            and stale(cfg, a.bundles[a.cp], a.t) and a.cp > 0
            and any(policy(cfg, a.bundles[a.cp], a.t, it) and a.phys[i] is None
                    for i, it in enumerate(cfg.items) if it not in cfg.deadline_items)
            and any(a.phys[i] is not None for i, it in enumerate(cfg.items)
                    if it not in cfg.deadline_items),
        "the host reboots and the secret is delivered again":
            lambda a, l, b: "writes secret" in l and "secret" in a.gin,
    }
    return state, move


# ----------------------------------------------------------------------------------
# Running. mc.py has witnesses over states only; a witness over a move is passed to it
# as a step rule that "breaks" when the move is seen, and is filed under witnesses here.

W = "witness: "


def report(cfg, names: list, res, start_of) -> dict:
    """Turn a search result into one summary record, and compare it with what was expected."""
    traces = dict(res.witnessed)
    traces.update({n[len(W):]: t for n, t in res.broken.items() if n.startswith(W)})
    broken = {n: t for n, t in res.broken.items() if not n.startswith(W)}
    short = {n: n.split()[0] for n in names}

    def pack(t):
        return (len(t.labels), t.labels, start_of(t.states[0]))

    out = {
        "name": cfg.name,
        "kind": cfg.kind,
        "bounds": cfg.bounds(),
        "states": res.states,
        "depth": res.depth,
        "seconds": res.seconds,
        "complete": res.complete,
        "held": sorted(short[n] for n in names if n not in broken),
        "broken": {short[n]: (n,) + pack(t) for n, t in broken.items()
                   if short[n] not in cfg.limit_rules},
        "missing": [w for w in tuple(cfg.want) + tuple(cfg.limits) if w not in traces],
        "must_break": list(cfg.must_break),
        "limits": {w: pack(traces[w]) for w in cfg.limits if w in traces},
        "wants": {w: pack(traces[w]) for w in cfg.want if w in traces},
        "probes": {w: pack(traces[w]) if w in traces else None for w in cfg.probes},
    }
    for n, t in broken.items():  # a rule whose break is itself a stated limit
        if short[n] in cfg.limit_rules:
            out["limits"][f"{cfg.limit_rules[short[n]]} (rule {short[n]})"] = pack(t)
    problems = []
    for r in cfg.limit_rules:
        if not any(short[n] == r for n in broken):
            problems.append(f"stated limit not reached: {r} held")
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
    for w in cfg.never:
        if w in traces:
            problems.append(f"reached, and must not be: {w}")
    out["problems"] = problems
    return out


def run(cfg) -> dict:
    if isinstance(cfg, RevCfg):
        return run_revocation(cfg)
    state_w, move_w = make_witnesses(cfg)
    inv, step_rules = make_rules(cfg)
    names = list(inv) + list(step_rules)
    step_rules = dict(step_rules)
    step_rules.update({W + n: (lambda a, l, b, f=f: not f(a, l, b)) for n, f in move_w.items()})
    res = mc.check(
        list(initial(cfg)),
        make_step(cfg),
        invariants=inv,
        step_rules=step_rules,
        witnesses=state_w,
        max_states=cfg.max_states,
    )
    return report(cfg, names, res, lambda s: render(cfg, s))


def render(cfg: Cfg, s: St) -> str:
    b = s.bundles[s.cp]
    return f"{cfg.host} holds bundle 0 (issued at {b.issued}: {say(b.grants)}), agent running"


def line(o: dict) -> str:
    head = (
        f"[{o['kind']:8}] {o['name']:<62} {o['states']:>9,} states, depth {o['depth']:>2}, "
        f"{o['seconds']:6.1f}s, {'complete' if o['complete'] else 'STOPPED EARLY'}"
    )
    if o["kind"] == "attack":
        found = [f"{r} in {o['broken'][r][1]} moves" for r in o["must_break"] if r in o["broken"]]
        lost = [r for r in o["must_break"] if r not in o["broken"]]
        tail = "attack found: " + ", ".join(found) if found else "attack: nothing to break"
        if lost:
            tail += " ATTACK NOT FOUND: " + ", ".join(lost)
    else:
        tail = "holds: " + (",".join(o["held"]) or "-")
        if o["broken"]:
            tail += " | BROKEN: " + ", ".join(
                f"{r} in {o['broken'][r][1]} moves" for r in sorted(o["broken"])
            )
    if o["limits"]:
        tail += f" | stated limits reached: {len(o['limits'])}"
    if o["missing"]:
        tail += " | WITNESS MISSING: " + "; ".join(o["missing"])
    bad = [p for p in o["problems"] if p.startswith("reached, and must not be")]
    if bad:
        tail += " | " + "; ".join(bad)
    return head + " | " + tail


def show(title: str, bounds: str, n: int, labels: list, start: str) -> str:
    out = [f"  {title}, in {n} moves ({bounds})", f"    start: {start}"]
    out += [f"    {k}. {l}" for k, l in enumerate(labels, 1)]
    return "\n".join(out)


def show_trace(o: dict, rule: str) -> str:
    full, n, labels, start = o["broken"][rule]
    return show(f"{o['name']}: {full}, broken", o["bounds"], n, labels, start)


# ----------------------------------------------------------------------------------
# A second, small model: a revoked ticket, the admins record it names, and the time floor.
#
# One ticket, its file and its line in `approvals/`, the admins records, and one host
# whose agent always runs. A step is one day. From C1 "`approvals/`" and C2 "Approval
# ticket":
# - a ticket counts only under the admins record it names, so a new record ends it;
# - a line of `approvals/revoked` is the ID alone. A line that is present at the base
#   stays, unless the change's snapshot names a later admins record than the base's.
#   `bunkhouse sign` empties the file when it writes a new record, and C1 does not
#   forbid a line that stays;
# - a host remembers every revoked ID it accepted, and forgets them only when it
#   commits a bundle with a later admins record. It first forgets and then adds what
#   the bundle brings;
# - a ticket's file is never edited. It may be deleted when its ID is on a line, when
#   it names an admins record that is not the last one, or when it has expired. A file
#   that is new may not have an ID that is on a line;
# - a host takes no bundle under an earlier admins record than the one it holds, and
#   no earlier snapshot.
# The wall clock can be `ahead` days ahead or `back` days behind. The honest builder
# builds from the newest snapshot. The date it writes, and the date of an admins
# record, can be `ahead` days ahead. A bundle is committed in the move that builds it.
# The host can be enrolled again, with today's bundle. Three more people can be
# switched on: someone with a bundle key who kept every signed snapshot and a copy of
# the ticket, someone with write access to the policy directory who kept a copy of the
# ticket, and admins who sign a snapshot that leaves the line out under the same admins
# record, against C1, which then gets published. The traces number admins records from
# 1, and the ticket is signed under record 1.


class RevCfg:
    def __init__(self, **kw):
        self.name = "?"
        self.kind = "contract"
        # "admins": the contracts as they stand, a revocation lasts as long as the admins
        # record the ticket names. "days": the earlier reading, a fixed life of 8 days.
        self.rule = "admins"
        self.post = 0  # the ticket's issued_at is this many days after the day it was signed
        self.length = 7  # days from issued_at to expires_at: the longest a ticket may run
        self.T = 14
        self.ahead = 10
        self.back = 3
        self.max_commits = 3
        self.records = 1  # at most this many new admins records are signed
        self.record_ahead = False  # an admins record can be dated `ahead` days ahead
        # who else acts
        self.keeper = ()  # "bundle": a bundle key and a copy; "write": write access and a copy
        self.mistakes = False  # a snapshot that drops the line against C1 is published
        # protections
        self.no_memory = False  # the host remembers no revocation
        self.any_head = False  # a ticket counts under any admins record
        self.drop_same_head = False  # a line may go with no later admins record
        self.head_back = False  # a host goes back to an earlier admins record and snapshot
        self.no_floor = False  # `now` is the wall clock alone, and no clock fault is seen
        self.reset = False  # an operator can set the floor back to the wall clock
        # the earlier reading only
        self.slow = 0  # the clock of the laptop that signs the revocation is this far behind
        self.memory = 8  # days a revocation stayed in the directory and in the host's memory
        self.wall_forget = False  # a revocation is dropped when `now` has passed its life
        self.line_before_file = False  # the line may be deleted while the ticket's file is there
        # expectations
        self.only = ()  # check only these rules, by short name; empty: all of them
        self.must_break = ()
        self.findings = {}
        self.limit_rules = {}
        self.want = ()
        self.never = ()
        self.limits = ()
        self.probes = ()
        self.max_states = 4_000_000
        self.__dict__.update(kw)

    def but(self, **kw):
        d = dict(self.__dict__)
        d.update(kw)
        return RevCfg(**d)

    def bounds(self) -> str:
        if self.rule == "admins":
            return (f"days 0..{self.T}, ticket signed on day 0 under admins record 1 for day "
                    f"{self.post} to day {self.post + self.length}, at most {self.records} new "
                    f"admins record{'s' if self.records > 1 else ''}, {self.max_commits} "
                    "commits or enrollments")
        slow = f", the revoking laptop's clock {self.slow} days slow" if self.slow else ""
        return (f"days 0..{self.T}, ticket signed on day 0 for day {self.post} to day "
                f"{self.post + self.length}, a revocation lives {self.memory} days{slow}")


def rev_now(cfg: RevCfg, s) -> int:
    return s.t - s.skew if cfg.no_floor else max(s.t - s.skew, s.floor)


RW_HONOURED = "the ticket is honoured before it is revoked"
RW_REFUSED = ("a bundle carries the ticket under a snapshot that leaves the revocation out, "
              "and the host still refuses it")
RW_ENROLLED = "the host is enrolled again and the revoked ticket stays refused"
RW_FORGOT = "the host commits a bundle with a later admins record and drops the revocation"
RW_DEAD = ("a bundle under the new admins record carries the kept ticket inside its times, "
           "and the host does not honour it")
RW_READDED = ("revoked, a new admins record, the list emptied, the file added again: the "
              "host that had the revocation commits the honest builder's next bundle, and "
              "the ticket is not in it")
RW_LEFT_OUT = ("the list is emptied at a new admins record with the ticket's file still "
               "there and the ticket inside its times: the honest builder leaves it out")
RW_OLD_HEAD = ("a bundle under the earlier admins record is offered to a host that holds "
               "the new one, and is refused")
RW_MISSED = "a host that was away for the revocation goes straight to the new admins record"
RW_KEPT = ("the line is kept across a new admins record, and the host remembers the "
           "revocation under the new record")
RW_LATE = ("a host is enrolled after the new admins record, the file added again and the "
           "ticket inside its times: its bundle has no ticket")
RW_UNSEEN = "a host that has not accepted the revocation still honours the ticket"
RW_ENROL_LOST = ("a host that accepted the revocation is enrolled again after a snapshot "
                 "signed against C1 left it out, and honours the ticket again")
RW_STILL = ("the floor is more than 8 days past the revocation and the host still "
            "remembers it")
RW_AHEAD = "a bundle under an admins record dated ahead is refused by a host whose clock is right"
RW_GONE_OLD = ("the ticket's file is deleted because it names an admins record that is not "
               "the last one")


class AdmSt(NamedTuple):
    t: int  # the day
    skew: int  # the wall clock is this far behind (negative: ahead)
    floor: int
    hist: tuple  # the directory: every snapshot signed so far, oldest first. Each is
    # (the admins record it names, counted from 0; the ticket's ID is on a line)
    made: tuple  # the directory: created_at of each admins record after the first, where
    # it was dated ahead (otherwise 0). Empty unless `record_ahead`.
    line: object  # None while the ticket is not revoked, otherwise the admins record the
    # line was written under
    gone: int  # the line is gone: 1 as C1 allows, 2 against it
    file: int  # the ticket's file in approvals/: 1 there, 0 deleted, 2 added again from a copy
    cp: tuple  # the checkpoint: (issued_at, the place of its snapshot in hist, the bundle
    # carries the ticket, ghost: the honest builder built it after the revocation was signed)
    mem: object  # the host: the admins record under which it accepted the revocation that
    # it remembers, or None
    seen: bool  # ghost: this host has committed a snapshot that revokes the ticket
    top: int  # ghost: the highest issued_at this host has accepted
    commits: int


def adm_head(s: AdmSt) -> int:
    """The admins record the host holds: the one its snapshot names."""
    return s.hist[s.cp[1]][0]


def adm_honoured(cfg: RevCfg, s: AdmSt) -> bool:
    """Rules 1, 3 and 4 under "Approval ticket": the ticket's `admins_head` names the head
    (it was signed under the first record), it is in the bundle the host holds, inside
    its times and not revoked. In a clock fault (a day is far over 600 seconds) every
    key is withdrawn."""
    if not cfg.no_floor and s.t - s.skew < s.floor:
        return False
    head, listed = s.hist[s.cp[1]]
    return (s.cp[2] and not listed and s.mem is None and (head == 0 or cfg.any_head)
            and cfg.post <= rev_now(cfg, s) < cfg.post + cfg.length)


def adm_dropped(s: AdmSt):
    """The place in hist of the first snapshot signed after the line went, or None."""
    listed = False
    for i, (_, on) in enumerate(s.hist):
        if on:
            listed = True
        elif listed:
            return i
    return None


def adm_step(cfg: RevCfg):
    end = cfg.post + cfg.length

    def words(s: AdmSt, i: int) -> str:
        head, listed = s.hist[i]
        return (f"snapshot {i + 1} (admins record {head + 1}, "
                f"{'the ticket revoked' if listed else 'no revocation'})")

    def step(s: AdmSt):
        wall = s.t - s.skew
        last = len(s.hist) - 1
        head, listed = s.hist[last]
        held = adm_head(s)
        # the policy directory
        if s.line is None:
            yield ("an admin revokes the ticket: its ID is written to approvals/revoked",
                   s._replace(line=head, hist=s.hist + ((head, True),)))
        if s.file and (listed or head > 0 or s.t >= end):
            why = ("its ID is on a line of approvals/revoked" if listed
                   else "it names an admins record that is not the last one" if head > 0
                   else "it has expired")
            yield f"the ticket's file is deleted from approvals/ ({why})", s._replace(file=0)
        if head < cfg.records:
            for d in ((0, cfg.ahead) if cfg.record_ahead else (0,)):
                if cfg.record_ahead and s.made and s.t + d < s.made[-1]:
                    continue  # link rule 3: created_at never goes down along the chain
                # A date that is not ahead is stored as 0: a host whose clock is behind it
                # refuses the bundle at step 7 anyway.
                made = s.made + (s.t + d if d else 0,) if cfg.record_ahead else s.made
                sign = f"admins sign admins record {head + 2}" + (
                    f", dated {d} days ahead" if d else "")
                if listed:
                    yield (f"{sign}: `bunkhouse sign` empties approvals/revoked, as C1 allows",
                           s._replace(hist=s.hist + ((head + 1, False),), made=made, gone=1))
                    yield (f"{sign}: the line is put back by hand and stays",
                           s._replace(hist=s.hist + ((head + 1, True),), made=made))
                else:
                    yield sign, s._replace(hist=s.hist + ((head + 1, False),), made=made)
        if listed:
            if cfg.drop_same_head:
                yield ("the line is deleted from approvals/revoked with no later admins record, "
                       "and a snapshot without it is signed",
                       s._replace(hist=s.hist + ((head, False),), gone=1))
            elif cfg.mistakes:
                yield ("a snapshot that leaves the revocation out is signed under the same "
                       "admins record and published, against C1",
                       s._replace(hist=s.hist + ((head, False),), gone=2))
        if "write" in cfg.keeper and not s.file and not listed:
            yield ("someone with write access adds the ticket's file again from a copy: its "
                   "ID is on no line, so the check passes", s._replace(file=2))
        # The honest builder: the newest snapshot, and the ticket only if its file is in
        # the directory, it is not revoked and it names the last admins record.
        tk = bool(s.file) and not listed and (head == 0 or cfg.any_head)
        built = {(last, tk): ("", s.line is not None)}
        if "bundle" in cfg.keeper:  # every snapshot ever signed, and the kept ticket
            for i in range(0 if cfg.head_back else s.cp[1], last + 1):
                built.setdefault((i, not s.hist[i][1]),
                                 (", built by someone with a bundle key", False))

        def ahead_of_clock(i: int) -> bool:  # step 3: the head's created_at
            h = s.hist[i][0]
            return cfg.record_ahead and h > 0 and s.made[h - 1] > wall

        # the host
        if s.commits < cfg.max_commits:
            for (i, carried), (who, late) in sorted(built.items()):
                h, on = s.hist[i]
                if ahead_of_clock(i):
                    if not who:
                        yield (f"the host refuses the builder's bundle: admins record {h + 1} "
                               "is dated ahead of its clock", s)
                    continue
                for dated in (s.t, s.t + cfg.ahead):
                    if dated > wall:
                        continue  # step 7: dated ahead of the wall clock
                    mem = s.mem
                    if mem is not None and h > mem:
                        mem = None  # a later admins record: remembered revocations go
                    if on and not cfg.no_memory:
                        mem = h
                    ahead = "" if dated == s.t else f", dated {cfg.ahead} days ahead"
                    yield (f"the host commits a bundle issued on day {dated}{ahead} with "
                           f"{words(s, i)} and {'the ticket' if carried else 'no ticket'}{who}",
                           s._replace(floor=max(s.floor, dated), top=max(s.top, dated),
                                      cp=(dated, i, carried, late), mem=mem,
                                      seen=s.seen or on, commits=s.commits + 1))
            if "bundle" in cfg.keeper and held > 0 and not cfg.head_back:
                yield ("someone with a bundle key offers the host a bundle under admins "
                       f"record {held} with the ticket: refused, the host holds record "
                       f"{held + 1}", s)
            if s.skew <= 0 and s.cp[:3] != (s.t, last, tk) and not ahead_of_clock(last):
                # Enrolled again from an anchor and today's bundle: it knows what that
                # snapshot says and nothing else.
                mem = head if listed and not cfg.no_memory else None
                yield (f"the host is enrolled again, with today's bundle: {words(s, last)} "
                       f"and {'the ticket' if tk else 'no ticket'}",
                       s._replace(floor=s.t, top=s.t, cp=(s.t, last, tk, s.line is not None),
                                  mem=mem, seen=listed, commits=s.commits + 1))
        if cfg.reset and s.floor > wall:
            yield ("an operator resets the time floor to the wall clock",
                   s._replace(floor=wall))
        # the clock
        if s.skew == 0:
            yield f"the wall clock is set ahead by {cfg.ahead} days", s._replace(skew=-cfg.ahead)
            yield f"the wall clock is set back by {cfg.back} days", s._replace(skew=cfg.back)
        else:
            yield "the wall clock is corrected", s._replace(skew=0)
        if s.t < cfg.T:
            yield f"day {s.t + 1} begins", s._replace(t=s.t + 1)

    return step


def run_revocation(cfg: RevCfg) -> dict:
    if cfg.rule == "days":
        return run_eight_days(cfg)
    end = cfg.post + cfg.length
    hon = lambda s: adm_honoured(cfg, s)  # noqa: E731
    live = lambda s: cfg.post <= rev_now(cfg, s) < end  # noqa: E731
    in_times = lambda s: cfg.post <= s.t < end and s.skew == 0 and s.floor <= s.t  # noqa: E731

    def mistaken(s: AdmSt) -> bool:  # the host is under a snapshot signed against C1
        return s.gone == 2 and adm_head(s) == s.line

    def after_drop(s: AdmSt) -> bool:
        d = adm_dropped(s)
        return d is not None and s.cp[1] >= d

    rules = {
        "R a ticket is never honoured once the host accepted its revocation":
            lambda s: not (s.seen and hon(s)),
        "R2 a ticket is never honoured under a snapshot signed after its revocation went "
        "(a snapshot signed against C1 apart)":
            lambda s: not (hon(s) and after_drop(s) and not mistaken(s)),
        "RB a ticket in a bundle that the honest builder built after its revocation was "
        "signed is never honoured (a snapshot signed against C1 apart)":
            lambda s: not (s.cp[3] and hon(s) and not mistaken(s)),
        "X a ticket is never honoured after its expires_at, once the host accepted a bundle "
        "dated at or after it": lambda s: not (s.t >= end and s.top >= end and hon(s)),
    }
    if cfg.only:
        rules = {n: f for n, f in rules.items() if n.split()[0] in cfg.only}
    state_w = {
        RW_HONOURED: lambda s: not s.seen and s.line is None and hon(s),
        RW_REFUSED: lambda s: s.seen and s.cp[2] and not s.hist[s.cp[1]][1]
        and s.mem is not None and adm_head(s) == 0 and live(s),
        RW_FORGOT: lambda s: s.seen and s.mem is None and s.line is not None
        and adm_head(s) > s.line,
        RW_DEAD: lambda s: s.cp[2] and adm_head(s) > 0 and not s.hist[s.cp[1]][1]
        and s.mem is None and in_times(s) and not hon(s),
        RW_KEPT: lambda s: s.line == 0 and s.mem is not None and s.mem > 0,
        RW_UNSEEN: lambda s: not s.seen and s.line is not None and hon(s),
        RW_STILL: lambda s: s.mem is not None and s.floor > s.t + cfg.memory and s.t < end,
    }
    commit, enrol = "the host commits", "the host is enrolled again"
    move_w = {
        RW_ENROLLED: lambda a, l, b: l.startswith(enrol) and a.seen and b.hist[b.cp[1]][1]
        and in_times(b),
        RW_LATE: lambda a, l, b: l.startswith(enrol) and a.gone == 1 and a.file == 2
        and adm_head(b) > 0 and in_times(b) and not b.cp[2],
        RW_READDED: lambda a, l, b: l.startswith(commit) and b.cp[3] and a.seen
        and a.gone == 1 and a.file == 2 and in_times(b) and not b.cp[2],
        RW_LEFT_OUT: lambda a, l, b: l.startswith(commit) and b.cp[3] and a.gone == 1
        and a.file == 1 and in_times(b) and not b.cp[2],
        RW_MISSED: lambda a, l, b: l.startswith(commit) and not a.seen and a.commits == 0
        and a.line == 0 and a.gone == 1 and adm_head(b) > 0,
        RW_OLD_HEAD: lambda a, l, b: l.startswith("someone with a bundle key offers"),
        RW_AHEAD: lambda a, l, b: l.startswith("the host refuses the builder's bundle")
        and a.skew == 0,
        RW_GONE_OLD: lambda a, l, b: l.startswith("the ticket's file is deleted")
        and "not the last one" in l,
        RW_ENROL_LOST: lambda a, l, b: l.startswith(enrol) and a.seen and a.gone == 2
        and hon(b),
    }
    step_rules = {W + n: (lambda a, l, b, f=f: not f(a, l, b)) for n, f in move_w.items()}
    init = AdmSt(0, 0, 0, ((0, False),), (), None, 0, 1, (0, 0, True, False), None, False, 0, 0)
    res = mc.check([init], adm_step(cfg), invariants=rules, step_rules=step_rules,
                   witnesses=state_w, max_states=cfg.max_states)
    return report(cfg, list(rules), res,
                  lambda s: "the host holds a bundle issued on day 0 with snapshot 1 (admins "
                            "record 1, no revocation) and the ticket; the ticket's file is in "
                            "approvals/")


# ----------------------------------------------------------------------------------
# The earlier reading of the same model, `rule="days"` (`--eight-days`): a revocation
# with a fixed life.
#
# A line was `<approval_id> <revoked_at>`. It could be deleted once `revoked_at` plus 8
# days had passed and the ticket's file was gone. A host forgot a revocation when its
# time floor had passed `revoked_at` plus 8 days. A new ticket could not be dated more
# than 300 seconds ahead of the checking machine's clock. There are no admins records
# here. Kept so that the three leaks can be reproduced: a ticket dated far ahead, a
# revocation signed on a laptop whose clock is more than a day slow, and a ticket's
# file added again by someone with write access after its line had gone.


class DaySt(NamedTuple):
    t: int  # the day
    skew: int  # the wall clock is this far behind (negative: ahead)
    floor: int
    line: object  # the repo: None while the ticket is not revoked, otherwise revoked_at
    gone: int  # the repo: a snapshot without the line is signed. 1 as C1 allows, 2 against it
    file: bool  # the repo: the ticket's file is in approvals/
    cp: tuple  # the checkpoint: (issued_at, snapshot, the bundle carries the ticket).
    # Snapshot 0 is from before the revocation, 1 carries the line, 2 leaves it out again.
    mem: object  # the host: the revoked_at it remembers, or None
    seen: bool  # ghost: this host has committed a snapshot that revokes the ticket
    top: int  # ghost: the highest issued_at this host has accepted
    commits: int


def days_honoured(cfg: RevCfg, s: DaySt) -> bool:
    """Rules 3 and 4 under "Approval ticket": in the bundle the host holds, inside its
    times and not revoked. In a clock fault (a day is far over 600 seconds) every key is
    withdrawn."""
    if not cfg.no_floor and s.t - s.skew < s.floor:
        return False
    return (s.cp[2] and s.cp[1] != 1 and s.mem is None
            and cfg.post <= rev_now(cfg, s) < cfg.post + cfg.length)


def days_settle(cfg: RevCfg, s: DaySt) -> DaySt:
    """The agent drops a revocation whose life is over. By the floor, never by the wall clock."""
    clock = rev_now(cfg, s) if cfg.wall_forget else s.floor
    if s.mem is not None and clock > s.mem + cfg.memory:
        return s._replace(mem=None)
    return s


def days_step(cfg: RevCfg):
    what = {0: "the snapshot from before the revocation",
            1: "the snapshot that revokes the ticket",
            2: "the snapshot that leaves the revocation out"}
    end = cfg.post + cfg.length

    def step(s: DaySt):
        wall = s.t - s.skew
        on_line = s.line is not None and not s.gone
        # the policy directory
        if s.line is None:
            at = s.t - cfg.slow
            note = f", from a laptop whose clock is {cfg.slow} days slow" if cfg.slow else ""
            yield (f"an admin revokes the ticket: the line says revoked_at day {at}{note}",
                   s._replace(line=at))
        if s.file and (on_line or s.t >= end):
            why = "its ID is on a line of approvals/revoked" if on_line else "it has expired"
            yield f"the ticket's file is deleted from approvals/ ({why})", s._replace(file=False)
        if on_line:
            old = s.t > s.line + cfg.memory
            if old and (not s.file or cfg.line_before_file):
                yield ("the line is deleted from approvals/revoked, as the rule allows: revoked_at "
                       f"plus {cfg.memory} days has passed"
                       + ("" if s.file else " and the ticket's file is gone")
                       + ". A snapshot without it is signed", s._replace(gone=1))
            elif cfg.mistakes:
                yield ("a snapshot that leaves the revocation out is signed and published, "
                       "against C1", s._replace(gone=2))
        if "write" in cfg.keeper and not s.file and not on_line and cfg.post <= s.t:
            yield ("someone with write access adds the ticket's file again from a copy: its "
                   "ID is on no line, so check 14 passes", s._replace(file=True))
        newest = 2 if s.gone else 0 if s.line is None else 1
        # The honest builder: the newest snapshot, and the ticket only if its file is in
        # the directory and it is not revoked.
        built = {(newest, s.file and newest != 1): ""}
        if "bundle" in cfg.keeper:
            for snap in range(s.cp[1], newest + 1):  # policy_serial never goes down
                built.setdefault((snap, snap != 1), ", built by someone with a bundle key")
        # the host
        if s.commits < cfg.max_commits:
            for (snap, tk), who in sorted(built.items()):
                for dated in (s.t, s.t + cfg.ahead):
                    if dated > wall:
                        continue  # step 7: dated ahead of the wall clock
                    mem = s.line if snap == 1 and not cfg.no_memory else s.mem
                    ahead = "" if dated == s.t else f", dated {cfg.ahead} days ahead"
                    yield (f"the host commits a bundle issued on day {dated}{ahead} with "
                           f"{what[snap]} and {'the ticket' if tk else 'no ticket'}{who}",
                           days_settle(cfg, s._replace(
                               floor=max(s.floor, dated), top=max(s.top, dated),
                               cp=(dated, snap, tk), mem=mem, seen=s.seen or snap == 1,
                               commits=s.commits + 1)))
            tk = s.file and newest != 1
            if s.skew <= 0 and s.cp != (s.t, newest, tk):
                # No reset command: a host whose floor is wrong is enrolled again, from
                # an anchor and a fresh bundle. It then knows what that snapshot says.
                mem = s.line if newest == 1 and not cfg.no_memory else None
                yield (f"the host is enrolled again, with today's bundle and {what[newest]}",
                       s._replace(floor=s.t, top=s.t, cp=(s.t, newest, tk), mem=mem,
                                  seen=newest == 1, commits=s.commits + 1))
        if cfg.reset and s.floor > wall:
            yield ("an operator resets the time floor to the wall clock",
                   s._replace(floor=wall))
        # the clock
        if s.skew == 0:
            yield (f"the wall clock is set ahead by {cfg.ahead} days",
                   days_settle(cfg, s._replace(skew=-cfg.ahead)))
            yield f"the wall clock is set back by {cfg.back} days", s._replace(skew=cfg.back)
        else:
            yield "the wall clock is corrected", s._replace(skew=0)
        if s.t < cfg.T:
            yield f"day {s.t + 1} begins", days_settle(cfg, s._replace(t=s.t + 1))

    return step


DW_FORGOT = "the host drops the revocation, its floor having passed revoked_at plus its life"
DW_EARLY = "a bundle dated ahead raises the floor and the revocation is dropped early by true time"
DW_GONE_LIVE = "the line is deleted as the rule allows while the ticket is still inside its times"
DW_NO_TICKET = ("the host holds the snapshot without the line while the ticket is inside its "
                "times, and its bundle does not carry the ticket")


def run_eight_days(cfg: RevCfg) -> dict:
    end = cfg.post + cfg.length
    live = lambda s: cfg.post <= rev_now(cfg, s) < end  # noqa: E731
    rules = {
        "R a ticket is never honoured once the host accepted its revocation":
            lambda s: not (s.seen and days_honoured(cfg, s)),
        "R2 a ticket is never honoured under a snapshot that dropped its revocation as the "
        "8-day rule allows":
            lambda s: not (s.gone == 1 and s.cp[1] == 2 and days_honoured(cfg, s)),
        "X a ticket is never honoured after its expires_at, once the host accepted a bundle "
        "dated at or after it": lambda s: not (s.t >= end and s.top >= end and days_honoured(cfg, s)),
    }
    witnesses = {
        RW_HONOURED: lambda s: not s.seen and s.line is None and days_honoured(cfg, s),
        RW_REFUSED: lambda s: s.seen and s.cp[1] == 2 and s.cp[2] and s.mem is not None
        and live(s),
        DW_FORGOT: lambda s: s.seen and s.mem is None and s.cp[1] == 2,
        DW_EARLY: lambda s: s.seen and s.mem is None and s.line is not None
        and s.t <= s.line + cfg.memory and s.floor > s.t,
        RW_ENROLLED: lambda s: s.seen and s.floor == s.t and s.top == s.t and s.commits > 1
        and s.cp[1] == 1 and s.t - s.skew >= cfg.post and s.t < end,
        DW_GONE_LIVE: lambda s: s.gone == 1 and cfg.post <= s.t < end,
        DW_NO_TICKET: lambda s: s.gone == 1 and s.cp[1] == 2 and not s.cp[2] and s.skew == 0
        and s.mem is None and cfg.post <= s.t < end and live(s),
    }
    init = DaySt(0, 0, 0, None, 0, True, (0, 0, True), None, False, 0, 0)
    res = mc.check([init], days_step(cfg), invariants=rules, witnesses=witnesses,
                   max_states=cfg.max_states)
    return report(cfg, list(rules), res,
                  lambda s: "the host holds a bundle issued on day 0 with the ticket, not "
                            "revoked; the ticket's file is in approvals/")


# ----------------------------------------------------------------------------------
# The runs

W_TICKET = "the admin account is active through a ticket"
W_LAPSE = "a lapse: the agent removes something whose window passed"
W_OUTLIVES = "a session outlives a lapse"
W_TEARDOWN = "a teardown is carried out on an open session"
W_CRASH = "a crash in a reconcile, and a recovery that completes"
W_LATE = "a bundle arrives after its login window"
W_START = "a ticket starts and is honoured with no new bundle"
W_STALE = "a stale checkpoint keeps what was in place and adds nothing"
W_REBOOT = "the host reboots and the secret is delivered again"
W_SECRET = "a secret is in place"
W_FAULT = "a clock fault: the agent removes the sudo rule"
W_CORRECTED = "the clock is corrected after a fault and the sudo rule is written again"
W_AHEAD = "a bundle dated ahead is accepted while the wall clock is ahead"
W_FAULT_RIGHT = "a clock fault while the wall clock is right: the floor is ahead"
W_SELF_END = "a clock fault seen with a right wall clock ends by itself, and a grant is written"
W_REBOOT_FAULT = "a reboot in a clock fault: the secret that was in place is delivered again"
W_REBOOT_STALE = "a reboot under a stale checkpoint: the secret that was in place is delivered again"
W_STAYS_AWAY = "after a reboot in take-away mode the secret stays away"
W_BACK = ("a clock fault ends and a reconcile completes with the key, the sudo rule and "
          "`docker` in place again")
W_SELF_BACK = ("a clock fault seen with a right wall clock ends by itself, and the key, the "
               "sudo rule and `docker` are in place again")
W_LOGIN_FAULT = "a login is accepted after a reconcile has completed in a clock fault"
W_LOGIN_FAULT_LATE = ("a login is accepted after a reconcile has completed in a clock fault, "
                      "past the key's deadline by the true time")

# Stated limits, by their number in security-model.md. Each is a witness that must be reached,
# and is printed with its shortest trace.
W_LIMIT = ("limit L38: a key still works after a commit took it away, the agent being "
           "stopped: a removal needs the agent")
W_KEYLATE = ("limit L33, L36: a key or sudo rule works past its deadline while the wall "
             "clock is behind")
W_ROW2 = "limit: clock behind and the floor no later, a grant is made outside its window"
W_BEHIND = ("limit L33: the clock is behind and there is no fault: a grant is written after "
            "its window has truly ended")
W_FAULT_KEEPS = ("in a clock fault that the agent has seen: after a completed reconcile "
                 "`docker` is still in place past its window by the true time")
W_FLOOR_AHEAD = ("limit L37: the floor is ahead of the true time and there is no fault: a "
                 "grant is withheld inside its true window")
LEAK = {
    "bundle": ("the 8-day rule: after a clock was badly wrong, someone with a bundle key who "
               "kept a copy of the ticket presents it once its revocation is forgotten"),
    "write": ("the 8-day rule: after a clock was badly wrong, someone with write access who "
              "kept a copy adds the ticket's file again once its line is gone, and the honest "
              "builder publishes it"),
}


def w_stretch(k: int) -> str:
    return (f"limit L34: {k} steps ({k * 300} seconds) after its removal was published the "
            f"sudo rule still works and `docker` is in place, with no clock fault seen")


STALE_RECORD = "finding 2: the record of when an admin account's sources end goes stale at a commit"
ORDER = "ambiguity: step 4 does not say that the withdrawal comes before the sessions are ended"
RECORD_ORDER = "ambiguity: a withdrawal's record is not ordered against the removal"
BEHIND = "finding 3: with the wall clock behind the floor, `now` is behind by the agent's downtime"



def contract_runs(quick: bool) -> list:
    """The contracts as they stand: C3 "Reconcile", "Take-away mode" and "Time", C1
    "`approvals/`" and C2 "Approval ticket"."""
    runs = []
    k2 = (fs("keys"), fs("keys", "sudo", "docker"))
    admin = Cfg(world="admin", limits=(W_LIMIT,),
                want=(W_TICKET, W_LAPSE, W_OUTLIVES, W_TEARDOWN, W_CRASH, W_START))
    deleg = Cfg(world="delegated", limits=(W_LIMIT,),
                want=(W_LAPSE, W_OUTLIVES, W_TEARDOWN, W_CRASH, W_LATE))
    stl = Cfg(world="stale", reboot=True,
              want=(W_TEARDOWN, W_CRASH, W_LATE, W_STALE, W_REBOOT, W_SECRET))
    # Smaller bounds: for --quick, and always for the known attacks, which only have to
    # be found.
    admin2 = admin.but(max_bundles=2)
    deleg2 = deleg.but(max_bundles=2, T=4)
    stl2 = stl.but(max_bundles=2, T=4)
    if quick:
        admin, deleg, stl = admin2, deleg2, stl2

    # 1. The rules as the fourth drafts state them, with a right wall clock.
    runs.append(admin.but(name="admin account"))
    runs.append(admin.but(name="admin account, no new bundle", max_bundles=1, limits=()))
    runs.append(deleg.but(name="delegated host"))
    runs.append(stl.but(name="stale checkpoint, with a reboot",
                        want=stl.want + (W_REBOOT_STALE,)))

    # 2. A wrong wall clock on the delegated host. A step is 300 seconds here.
    clk = Cfg(world="delegated", clock=True, track_fault=True, max_bundles=2, crash_depth=1,
              T=4, menu=k2, init=k2, back_steps=(1, 4), skew_max=5)
    clk2 = clk.but(T=3, back_steps=(1, 3), skew_max=3)  # for --quick and the known attacks
    if quick:
        clk = clk2
    runs.append(clk.but(name="wall clock set back",
                        want=(W_FAULT, W_CORRECTED, W_BACK, W_LAPSE, W_CRASH, W_TEARDOWN),
                        limits=(W_KEYLATE, W_BEHIND), never=(W_FAULT_KEEPS,)))
    ahead = clk.but(ahead=4, back_steps=(), T=4 if quick else 5,
                    want=(W_AHEAD, W_FAULT_RIGHT, W_FAULT, W_SELF_END, W_SELF_BACK))
    runs.append(ahead.but(name="wall clock ahead, a bundle dated ahead, then corrected"))
    runs.append(ahead.but(name="the same, the agent never stops, one more bundle",
                          no_stop=True, max_bundles=3, limits=(W_FLOOR_AHEAD,)))

    # 3. A reboot in take-away mode, under both readings of "grants nothing".
    boot = Cfg(world="stale", reboot=True, clock=True, track_fault=True, max_bundles=2,
               crash_depth=1, T=3 if quick else 4, back_steps=(1, 4), skew_max=5,
               menu=(fs("keys", "member"), fs("keys", "member", "secret")),
               init=(fs("keys", "member", "secret"),))
    runs.append(boot.but(name="reboot in take-away mode: what was in place is put back",
                         want=(W_REBOOT_FAULT, W_REBOOT_STALE, W_CRASH)))
    runs.append(boot.but(name="reboot in take-away mode: nothing is written at all",
                         kind="reading", takeaway_strict=True, want=(W_STAYS_AWAY, W_CRASH),
                         never=(W_REBOOT_FAULT, W_REBOOT_STALE)))
    # The bullet "no later deadline for something in place" has nothing to act on once a
    # clock fault withdraws everything with a deadline: without it the rule still holds.
    runs.append(clk2.but(name="take-away mode without the bullet on later deadlines",
                         kind="reading", takeaway_no_later=False))

    # 4. Bundles arrive normally and only the clock is against the host: it is stepped
    #    back 300 seconds at a time. How long does a removal stay unapplied?
    far = 5 if quick else 8
    probe = Cfg(
        kind="probe", world="delegated", clock=True, track_fault=True, steady=True,
        no_stop=True, check_crash=False, removal_at=1, T=1 + far, menu=k2,
        init=(fs("keys", "sudo", "docker"),), back_steps=(1,), skew_max=far + 3)
    runs.append(probe.but(
        name="probe: fresh bundle every step, clock stepped back 300 s at a time",
        want=tuple(w_stretch(k) for k in range(1, far)), limits=(w_stretch(far),)))

    # 5. A revoked ticket (C1 "`approvals/`", C2 "Approval ticket"), and the floor.
    #    Every actor at once: a bundle key and a kept copy, write access and a kept
    #    copy, a snapshot signed against C1, bundles dated ahead, a wall clock ahead or
    #    behind, a host that is away, a host that is enrolled again.
    every = (RW_HONOURED, RW_REFUSED, RW_ENROLLED, RW_FORGOT, RW_DEAD, RW_READDED,
             RW_LEFT_OUT, RW_OLD_HEAD, RW_MISSED, RW_KEPT, RW_LATE, RW_UNSEEN, RW_STILL,
             RW_GONE_OLD, RW_ENROL_LOST)
    rev = RevCfg(keeper=("bundle", "write"), mistakes=True, want=every)
    short = rev.but(T=9)  # the ticket runs from day 0 to day 7, and no rule counts days
    rev1 = short if quick else rev
    two = dict(max_commits=2) if quick else {}  # every witness is still reached with two
    runs.append(rev1.but(name="revocation: every actor, right signers' clocks"))
    runs.append(rev.but(name="revocation: every actor, the ticket dated 3 days ahead",
                        post=3, T=11 if quick else 14))
    runs.append(rev.but(name="revocation: every actor, the ticket dated 6 days ahead",
                        post=6, **two))
    runs.append(short.but(name="revocation: every actor, admins records dated 10 days ahead",
                          record_ahead=True, want=every + (RW_AHEAD,), **two))
    runs.append(rev1.but(name="revocation: every actor, two new admins records", records=2,
                         max_states=8_000_000, **two))
    #    Nothing about a revocation reads a clock: with no floor at all the three hold.
    runs.append(rev1.but(name="revocation: every actor, no time floor and no clock fault",
                         no_floor=True, only=("R", "R2", "RB")))
    #    One more person at a time, on an order that leaked under the 8-day rule.
    for who, label, seen in (
            ("bundle", "a bundle key", (RW_HONOURED, RW_FORGOT, RW_DEAD, RW_OLD_HEAD)),
            ("write", "write access", (RW_HONOURED, RW_FORGOT, RW_READDED, RW_LATE))):
        runs.append(RevCfg(name=f"revocation: dated 3 days ahead, a kept copy and {label}",
                           keeper=(who,), post=3, want=seen))
    runs.append(RevCfg(name="revocation, honest path",
                       want=(RW_HONOURED, RW_FORGOT, RW_LEFT_OUT, RW_MISSED, RW_KEPT,
                             RW_UNSEEN, RW_STILL, RW_GONE_OLD)))
    #    What the host's memory is for: only a snapshot signed against C1.
    runs.append(rev1.but(name="revocation: no host memory, no snapshot signed against C1",
                         kind="reading", no_memory=True, mistakes=False, want=()))

    # 6. Known attacks: one protection off.
    atk = dict(kind="attack", want=(), limits=(), probes=())
    runs.append(deleg2.but(name="a stored plan of grants is finished later", stored_plan=True,
                           must_break=("D",), **atk))
    runs.append(admin2.but(name="a stored plan of grants is finished later (admin)",
                           stored_plan=True, must_break=("D",), **atk))
    runs.append(deleg2.but(name="a newer bundle replaces the owed teardowns", max_bundles=3,
                           menu=k2, init=(fs("keys", "sudo", "docker"),), T=3,
                           owed_replaced=True, must_break=("E", "A1"), **atk))
    runs.append(admin2.but(name="ticket ended unseen, newer ticket honoured without teardown",
                           no_gap_teardown=True, max_bundles=1, must_break=("B", "A1"), **atk))
    runs.append(admin2.but(name="the commit does not record what ended (third draft)",
                           sources="record", must_break=("A1", "A2", "B"), **atk))
    runs.append(stl2.but(name="a stale checkpoint adds a secret and a membership",
                         stale_adds=True, must_break=("D",), **atk))
    runs.append(deleg2.but(name="teardown events kept in memory only", owed_in_memory=True,
                           must_break=("F", "E", "A1"), **atk))
    runs.append(deleg2.but(name="sudo rule names the deadline itself", notafter_inclusive=True,
                           must_break=("C",), **atk))
    runs.append(admin2.but(name="sudo rule names the deadline itself (admin)", max_bundles=1,
                           notafter_inclusive=True, must_break=("C",), **atk))
    runs.append(deleg2.but(name="a lapse is treated as a loss", lapse_tears_down=True,
                           must_break=("A2",), **atk))
    runs.append(stl2.but(name="a grant is marked done before it is written",
                         mark_done_first=True, must_break=("D",), **atk))
    runs.append(deleg2.but(name="sessions are ended before the withdrawal",
                           teardown_first=True, must_break=("A1",), **atk))
    runs.append(stl2.but(name="a record is cleared after the thing is removed", max_bundles=3,
                         menu=(fs("keys", "member"), fs("keys", "member", "secret")),
                         init=(fs("keys", "member", "secret"),),
                         withdraw_record_last=True, must_break=("D",), **atk))
    runs.append(clk2.but(name="a clock fault is ignored", no_fault=True, must_break=("K",),
                         **atk))
    runs.append(clk2.but(name="a clock fault withdraws the sudo rules only (as first drafted)",
                         fault_withdraws=("sudo",), back_steps=(1, 6), skew_max=7,
                         must_break=("K", "KL"),
                         **dict(atk, want=(W_FAULT_KEEPS, W_LOGIN_FAULT, W_LOGIN_FAULT_LATE))))
    runs.append(clk2.but(name="a deadline may move later, and a fault withdraws sudo rules only",
                         takeaway_no_later=False, fault_withdraws=("sudo",),
                         must_break=("TL",), **atk))
    runs.append(boot.but(name="a clock fault still grants (third draft)", fault_takeaway=False,
                         init=(fs("keys", "member"),), must_break=("K2",), **atk))
    runs.append(ahead.but(name="the floor follows the monotonic clock (third draft)",
                          floor_monotonic=True, no_stop=True, must_break=("FL", "FE"),
                          never=(W_SELF_END,), **atk))
    runs.append(probe.but(name="probe with the third draft's floor: the agent counts time",
                          floor_monotonic=True, must_break=("FL",),
                          never=tuple(w_stretch(k) for k in range(1, far + 1)), **atk))
    runs.append(ahead.but(name="no time floor, after a bundle dated ahead", no_floor=True,
                          no_stop=True, max_bundles=3, must_break=("H",), **atk))
    # Under D9 the floor is the date of the newest bundle, so on the delegated host it
    # changes no window check. What it protects is a time that admins signed: see the
    # revocation model.
    ratk = rev1.but(kind="attack", want=())
    runs.append(ratk.but(name="revocation: the host remembers nothing", no_memory=True,
                         must_break=("R",), **two))
    runs.append(ratk.but(name="revocation: a ticket counts under any admins record",
                         any_head=True, must_break=("R", "R2", "RB"), **two))
    runs.append(ratk.but(name="revocation: a line may go with no later admins record",
                         drop_same_head=True, must_break=("R2", "RB"), **two))
    runs.append(ratk.but(name="revocation: a host goes back to an earlier admins record",
                         head_back=True, must_break=("R",)))  # needs three commits
    runs.append(ratk.but(name="ticket: no time floor, the clock set back after it expired",
                         no_floor=True, must_break=("X",), **two))
    runs.append(ratk.but(name="ticket: an operator may reset the floor", reset=True,
                         length=2, T=4, must_break=("X",)))
    return runs


def eight_day_runs(quick: bool) -> list:
    """The rule for revocations that the contracts had before, a fixed life of 8 days:
    `--eight-days`. Kept so that its three leaks can be reproduced."""
    runs = []
    # 1. With right clocks, nobody brings a revoked ticket back.
    rev = RevCfg(rule="days", keeper=("bundle", "write"), mistakes=True,
                 want=(RW_HONOURED, RW_REFUSED, DW_FORGOT, DW_EARLY, RW_ENROLLED),
                 never=(DW_GONE_LIVE,))
    runs.append(rev.but(name="8-day rule: right clocks, a kept copy, bundle key, write access"))
    runs.append(rev.but(name="8-day rule: the same, the ticket dated 2 days ahead", post=2))
    runs.append(rev.but(name="8-day rule: the same, the revoking laptop 2 days slow", slow=2))
    # 2. With a clock that was badly wrong, the honest path does not bring it back: the
    #    line goes only after the ticket's file, and the builder publishes files only.
    honest = RevCfg(rule="days",
                    want=(RW_HONOURED, DW_FORGOT, RW_ENROLLED, DW_GONE_LIVE, DW_NO_TICKET))
    runs.append(honest.but(name="8-day rule, honest path: the ticket dated 3 days ahead",
                           post=3))
    runs.append(honest.but(name="8-day rule, honest path: the revoking laptop 3 days slow",
                           slow=3))
    # 3. The leaks: a ticket dated far ahead, a revocation signed on a slow laptop, and
    #    with either, the file added again by someone with write access.
    for who, label in (("bundle", "a bundle key"), ("write", "write access")):
        kept = RevCfg(rule="days", keeper=(who,), findings={"R": LEAK[who], "R2": LEAK[who]})
        runs.append(kept.but(name=f"8-day rule: dated 3 days ahead, a kept copy and {label}",
                             post=3))
        runs.append(kept.but(name=f"8-day rule: laptop 3 days slow, a kept copy and {label}",
                             slow=3))
    # 4. Known attacks on the 8-day rule.
    ratk = dict(kind="attack", want=(), never=())
    runs.append(rev.but(name="8-day rule: the host remembers nothing", no_memory=True,
                        must_break=("R",), **ratk))
    runs.append(rev.but(name="8-day rule: dropped on the wall clock's word", wall_forget=True,
                        must_break=("R",), **ratk))
    runs.append(rev.but(name="8-day rule: no time floor, the clock set back after expiry",
                        no_floor=True, must_break=("X",), **ratk))
    runs.append(rev.but(name="8-day rule: an operator may reset the floor", reset=True,
                        T=3, must_break=("R",), **ratk))
    for what, kw in (("dated 3 days ahead", dict(post=3)), ("laptop 3 days slow", dict(slow=3))):
        runs.append(RevCfg(name=f"8-day rule: the line may go before the file, {what}",
                           rule="days", kind="attack", line_before_file=True,
                           must_break=("R2",), **kw))
    return runs


def third_draft_runs(quick: bool) -> list:
    """The third draft of C2, as first checked. Kept so that findings 2 and 3 and the two
    orders can be reproduced: `--draft3`."""
    runs = []
    admin = Cfg(draft=3, world="admin",
                want=(W_TICKET, W_LAPSE, W_OUTLIVES, W_TEARDOWN, W_CRASH, W_START, W_LIMIT))
    deleg = Cfg(draft=3, world="delegated",
                want=(W_LAPSE, W_OUTLIVES, W_TEARDOWN, W_CRASH, W_LATE, W_LIMIT))
    stl = Cfg(draft=3, world="stale", reboot=True,
              want=(W_TEARDOWN, W_CRASH, W_LATE, W_STALE, W_REBOOT, W_SECRET))
    admin2 = admin.but(max_bundles=2)
    deleg2 = deleg.but(max_bundles=2, T=4)
    stl2 = stl.but(max_bundles=2, T=4)
    if quick:
        admin, deleg, stl = admin2, deleg2, stl2

    # 1. The third draft as written (default readings).
    runs.append(admin.but(name="admin account, as written",
                          findings={r: STALE_RECORD for r in ("A1", "A2", "B")}))
    runs.append(admin.but(name="admin account, as written, no new bundle", max_bundles=1,
                          want=(W_TICKET, W_LAPSE, W_OUTLIVES, W_TEARDOWN, W_CRASH, W_START)))
    runs.append(deleg.but(name="delegated host, as written"))
    runs.append(stl.but(name="stale checkpoint, as written"))

    # 2. Other readings of the third draft's text.
    rd = dict(kind="reading")
    expect = {
        ("record", False): ("A1", "A2", "B"),
        ("checkpoint", True): ("A1", "B"),
        ("checkpoint", False): (),
        # with two commits and no reconcile between them (needs three bundles)
        ("union", True): ("A2",) if quick else ("A1", "A2", "B"),
        ("union", False): ("A2",),
    }
    for (src, when_due), rules in expect.items():
        runs.append(admin.but(
            name=f"admin: sources by {src}" + ("" if when_due else ", reconcile before commit"),
            sources=src, commit_when_due=when_due, findings={r: STALE_RECORD for r in rules},
            **rd))
    runs.append(deleg.but(name="delegated: sessions ended before the withdrawal",
                          teardown_first=True, findings={"A1": ORDER}, **rd))
    runs.append(stl.but(name="stale: record cleared after the removal",
                        withdraw_record_last=True,
                        findings={} if quick else {"D": RECORD_ORDER}, **rd))  # three bundles

    # 3. The repair for finding 2 that D10 adopted.
    runs.append(admin.but(name="repair: the commit settles and rewrites the record",
                          kind="repair", sources="atomic"))

    # 4. The third draft's clock: set back by three long steps, the floor follows the
    #    monotonic clock, a fault removes the sudo rule and still grants.
    clock = Cfg(draft=3, world="delegated", clock=True, track_fault=True, max_bundles=2,
                T=3 if quick else 4,
                menu=(fs("keys"), fs("keys", "sudo", "docker")),
                init=(fs("keys"), fs("keys", "sudo", "docker")),
                want=(W_FAULT, W_CORRECTED, W_ROW2, W_KEYLATE, W_LAPSE, W_CRASH, W_TEARDOWN))
    runs.append(clock.but(name="wall clock set back, as written", findings={"D": BEHIND}))
    runs.append(clock.but(name="no time floor", kind="attack", want=(), no_floor=True,
                          must_break=("H",)))
    runs.append(clock.but(name="a clock fault is ignored", kind="attack", want=(),
                          no_fault=True, must_break=("K",)))
    runs.append(clock.but(name="repair: in a clock fault the agent writes nothing",
                          kind="repair", fault_writes_nothing=True))
    return runs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true", help="smaller bounds, under two minutes")
    ap.add_argument("--draft3", action="store_true",
                    help="check the third draft of C2 instead, to reproduce its findings")
    ap.add_argument("--eight-days", action="store_true",
                    help="check the earlier rule for revocations instead, a fixed life of 8 "
                         "days, to reproduce its leaks")
    ap.add_argument("--trace", action="store_true",
                    help="also print a trace for every known attack and every probe")
    ap.add_argument("--show", default="", metavar="TEXT",
                    help="also print the trace of every witness whose name contains TEXT")
    ap.add_argument("--jobs", type=int, default=8, help="processes to use (at most 8)")
    ap.add_argument("--only", default="", help="run only the runs whose name contains this")
    ap.add_argument("--list", action="store_true", help="print every run with its bounds and stop")
    args = ap.parse_args()

    if args.eight_days and args.draft3:
        ap.error("--eight-days and --draft3 are two different texts: give one")
    if args.eight_days:
        every = eight_day_runs(args.quick)
    else:
        every = third_draft_runs(args.quick) if args.draft3 else contract_runs(args.quick)
    runs = [c for c in every if args.only in c.name]
    if args.list:
        for c in runs:
            print(f"[{c.kind:8}] {c.name}: {c.bounds()}")
        return 0
    jobs = max(1, min(8, args.jobs, len(runs)))
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        outs = list(ex.map(run, runs))

    which = ("the earlier rule for revocations, a fixed life of 8 days" if args.eight_days
             else "third draft of C2" if args.draft3 else "the contracts as they stand")
    print(f"Model 2: one host over time, {which}" + (" (quick)" if args.quick else ""))
    for o in outs:
        print(line(o))

    findings = [(o, r) for o in outs if o["kind"] != "attack" for r in sorted(o["broken"])]
    if findings:
        print("\nRules broken with every protection on (shortest trace for each):")
        for o, r in findings:
            print(show_trace(o, r))

    limits = {}
    for o in outs:
        for w, (n, labels, start) in o["limits"].items():
            if w not in limits or n < limits[w][1]:
                limits[w] = (o, n, labels, start)
    if limits:
        print("\nStated limits reached (shortest trace for each; these do not fail the run):")
        for w, (o, n, labels, start) in limits.items():
            print(show(f"{o['name']}: {w}", o["bounds"], n, labels, start))

    probes = [(o, w, t) for o in outs for w, t in o["probes"].items()]
    if probes:
        print("\nProbes (reported only):")
        for o, w, t in probes:
            if t is None:
                print(f"  {o['name']}: never reached: {w}")
            elif args.trace:
                print(show(f"{o['name']}: reached: {w}", o["bounds"], *t))
            else:
                print(f"  {o['name']}: reached in {t[0]} moves: {w}")

    if args.show:
        print(f"\nWitnesses that contain {args.show!r}:")
        for o in outs:
            for w, t in o["wants"].items():
                if args.show in w:
                    print(show(f"{o['name']}: {w}", o["bounds"], *t))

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
        print("RESULT: every rule held, every witness and every stated limit was reached, "
              "every known attack was found.")
        return 0
    for n, p in bad:
        print(f"RESULT: {n}: {p}")
    if not unexpected:
        print("RESULT: nothing unexpected. Non-zero exit because rules are broken with "
              "protections on (the findings above).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
