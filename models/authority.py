#!/usr/bin/env python3
"""Model 2: authority. Who can make an admin account work on a protected host.

Checks docs/contracts/C2-signed-envelopes.md, and the parts of
docs/contracts/C1-policy-repo.md it leans on, against their own promises, by exhaustive
search over small worlds. The default reading is the fourth drafts (the third drafts
with sections D3, D5, D6 and D14 of the fourth-draft brief applied) plus one candidate
rule: machines check the snapshot chain themselves. The fourth drafts as they stood are
kept behind Cfg(off=FOURTH), the third drafts behind Cfg(draft=3), and a few runs use
them to show what changed.

    python3 models/authority.py                  every run; about 12 minutes on 8 processes
    python3 models/authority.py --quick          smaller bounds; about 100 seconds
    python3 models/authority.py --list           every run with its bounds
    python3 models/authority.py --only a2 --trace   the runs whose name has "a2", with traces
    python3 models/authority.py --only branches --witnesses   a shortest trace to every witness

The candidate rule
------------------
Its parts carry the names of the brief that asked for it (H1 to H4). Each has a switch
in Cfg.off, and every part is on by default.

- H1. A host that holds snapshot S takes a bundle only if its snapshot is S, or was
  signed on top of S, directly or through a run of `prev` links. The bundle carries the
  links, and a link cannot be forged. Anything else is a policy fork. Switch
  "host_chain".
- H2. A host that enrolls holds no snapshot. It takes the anchor's snapshot, or one
  signed on top of it through `prev` links that the bundle carries. Switch
  "enroll_chain". The brief had it go by the anchor's number, as the fourth drafts say
  (the anchor's snapshot, or any snapshot with a higher number). That fails for a1+a2,
  so the default follows the chain.
- H3b. A tool remembers the newest snapshot of the accepted policy it has verified,
  and treats the base as a host treats a bundle. A person can replace the memory by
  hand with the builder's anchor, which trusts any snapshot at or after its own number.
  Switch "reset" takes that way out away.
- H3a. Switch "toolmem": the weakest tools, which remember nothing and sign on top of
  any base.
- H4. The builder's check is unchanged: lineage from the published snapshot. Switch
  "prev" (it also turns off the check on a proposed change).

What is modelled
----------------
- The policy repo: an admins chain, the privileged snapshot on the main branch, signed
  snapshots and admins records that were never merged, approval tickets, and each
  person's status in the unsigned files. Honest admins use the honest tools.
  - A snapshot names the one it replaces in `prev`: the main branch's snapshot when it
    was signed. Its `policy_serial` is that one's plus one. `since` is copied from
    there unless the signing adds or reinstates the account (D14).
  - Signing again on a branch replaces the earlier attempt: the same `prev`, the same
    number. The earlier attempt stays in the world, signed and abandoned (D14).
  - A tool signs from the base ref, the main branch as fetched. It remembers what it
    verified there, and nothing that it signed (D3). In the worlds named "stale-tools"
    an admin may also sign from an old fetch.
  - A new admins record always signs the snapshot again. A co-signer adds a signature
    and changes nothing.
  - The release check (C1 checks 8, 9, 10) gates every honest merge and every build.
    On a proposed change, `prev` is the base ref's snapshot. At a build, the `prev`
    links reach the published snapshot through snapshots that reached their quorum.
  - A revocation line is an id and `revoked_at`. It may be deleted, and a host forgets
    it, when `revoked_at` plus a fixed life has passed. The life is one tick more than
    a ticket's length, as 8 days are to 7. Nothing is read from the ticket's file (D5).
- The builder: the next `serial`, the main branch as it is, the tickets that pass
  under the head.
- One or two hosts on one protected tag. Each runs steps 2 to 12 of "How a host
  verifies a bundle", with its pinned head, counters, holds, retired bundle keys and
  remembered revocations. An admin account is active by the four conditions of
  "Active or locked". Its keys work until W ("The window").
- Enrolling again, in the world "strand" and the runs named "enrolling": the admins
  give a host an anchor: the newest (what their last signing on the main branch
  printed), or an older one that the tool of an admin who is behind remembers. The
  host forgets everything and takes the first bundle that the anchor accepts: the
  published one, or one an attacker hands it. Once a host in a run.
- Attackers, one per run, after the table under "Who signs what":
  a1 holds a bundle key and can deliver: any outer payload around any signed objects
     that exist, to any host, or nothing at all. Also run against one admin.
  a2 has merge rights and no admin key. She sets each person's status in the unsigned
     files. She puts any signed snapshot on the main branch, never merged or older,
     whatever the checks on a proposed change say; the builder's release check against
     the published commit is what binds her. She keeps a ticket's file out of the
     tree, by deleting or editing it, where check 10 lets the builder go on: before
     the ticket is first published. She cannot withhold and cannot choose a serial.
     A second reading, "checks kept", lets her merge only what passes the checks.
  a3 controls the publishing location: withholds, or replays any bundle ever published.
  a4 holds one admin's security key (priya's) and a1's bundle key.
  a1+a2 is one hand with a bundle key and merge rights. a1+a2+a3 has the publishing
     location as well: a hosted service. The admins stay honest, and sign on top of
     whatever main branch they are shown. The attacker shows them any signed snapshot
     by putting it on the main branch. When a tool refuses it, the admin may replace
     the tool's memory by hand. An admin still signs only the difference she means.
  a0 is nobody: the honest world alone. It is used for one limit.

The rules about the candidate
-----------------------------
- Removed stays removed (three rules: account, standing entry, key). Every removal in
  the history of a host's snapshot, and every removal the host accepted and then left
  behind, counts. The thing is active on that host again only if the history of the
  snapshot it holds has a signing, made on top of that removal, that put it back.
- A host that holds a never-accepted snapshot never moves onto the accepted line.
  Enrolling again is the way back, and a witness shows it.
- A host that holds a snapshot the builder published can always take what is published
  now. This is what the builder's lineage check still gives.
- A host that is enrolled again keeps every removal it had accepted that is in the
  history of its anchor. With "enroll_chain" off it holds for a1, a2 and a3 alone, and
  fails for a1+a2 (a finding).

How it is abstracted
--------------------
- A signature cannot be forged. A signed object is an immutable record that carries
  who signed it and what the contract puts inside the signed bytes. A hash is the
  object's identity. An object never loses a signature it has.
- Time is a small integer clock, and every clock is right. A reconcile is instant.
- The rules are written against ghost facts that no host code reads: what each
  signing changed, which signing deliberately added or reinstated an account, who
  built a bundle, which removals and revocations a host really accepted, what honest
  admins last put on the main branch. A rule never repeats a host's check.
- "Signed on top of" follows `prev`. In the fourth drafts that is a signed member; in
  the third it is a ghost. A host that checks the chain reads `prev` and nothing else
  of the snapshots in between.
- Three choices of attacker a1 are fixed, because the others give her nothing more:
  the lowest serial a host takes, the current time as `issued_at`, and every ticket
  the host could honour. The comment on deliver_moves says why.
- CI builds when it builds: the model does not force a build between a merge and the
  next move. Someone with merge rights can therefore act before a merged change is
  built. The runs named "checks kept" show what holds when she cannot.
- A tool learns of a snapshot when it next verifies the main branch, not when its own
  signing is merged. The builder's anchor is its first one, the weakest.

What is left out
----------------
Secrets and the secrets CLI's use of the tools' memory, wrong clocks and the time
floor, crash recovery, teardown order (other models). Normal accounts, delegated and
admin-only hosts, local groups, host bindings and skips (R2, R3, R5 to R9, R13, R15),
signed dotfiles (R16), changes to the host list or to a tag, TTL changes, SSHSIG
details, value rules and limits, the builder's own record of the last serial, a ticket
dated ahead (L42), the check that a new ticket's id is not on a revocation line,
rewriting the main branch's history. A host starts enrolled at version 1 of the chain;
enrolling again stands in for a new host's first enrollment.

Bounds
------
A run is one attacker in one small world. A world turns on the honest moves for one
part of the contract ("hold", "content", "ticket-revoke", "keys", "branches", ...),
and the world "all" has a little of everything. Across the runs: 1 or 2 hosts, 1 or 2
admins, 1 or 2 admin accounts, up to 4 admins records and 2 epochs, 2 or 3 bundle
keys, policy serials up to 3, 4 or 5, 1 or 2 tickets, a clock of 0 to 4 ticks, 1 to 5
bundles published in an epoch, 1 or 2 signed snapshots off the main branch at one
time, 1 or 2 changes on one branch. The runs with two or three attackers in one hand
use the smaller bounds of each world, also in the full run. `--list` prints the bounds
of every run. Within its bounds a search is complete, and the summary line says so. A
search that hits max_states says STOPPED EARLY and fails.

Four kinds of run
-----------------
rules    every protection on. Every rule must hold and every witness must be reached.
attack   one protection switched off. The checker must find the known attack.
limit    every protection on, and a rule stronger than what the rules give. The
         checker must find the trace. Each is named "limit" (the contract states it),
         "finding" (the contract says otherwise, or does not say), "fourth draft" or
         "third draft" (an older reading, for comparison).
recover  two searches. The first finds the shortest way to a state where what is
         published was never accepted and every tool has parted from it. The second
         starts there and must show that a new signing is published again, or, for
         the fourth drafts, that none ever is.

Exit status is non-zero if a rule is broken with every protection on, a witness is
missing, a search stopped early, or a known attack, limit or finding is not found.
"""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import authority_model as m  # noqa: E402
import mc  # noqa: E402

# Take this directory off the import path again. A neighbour here is named like a
# standard-library module (secrets.py), and the path of a script comes first.
sys.path[:] = [p for p in sys.path if os.path.abspath(p or ".") != _HERE]

import argparse  # noqa: E402
import time  # noqa: E402
from typing import NamedTuple  # noqa: E402

from authority_model import BUNDLES, HOSTS, OWNER, PERSON, PRIYA, RECS, SNAPS, TIM, Cfg  # noqa: E402

# ----------------------------------------------------------------------------------------
# Ground truth. Nothing below reads a host's holds, its remembered revocations, or a
# switch. It reads what was signed, by whom, under which record, and what happened.

SNAP_QUORUM = "snapshot: a quorum of the record it was signed under signed it"
SNAP_HEAD = "snapshot: the record it was signed under is the host's head"
SNAP_REVIVED = "snapshot: no later record on the host's path would have refused it"
CHAIN = "head: every record back to version 1 was signed by a quorum of the one before"
SOURCE = "active: admins signed a source for this account on this host"
HOLD = "hold: after a removal the host saw, active again only by a signed reinstatement or re-add"
HOLD_LATER = "hold: the signing that ends it was made after the removal was published"
T_QUORUM = "ticket: a quorum of the record it was signed under signed it"
T_HEAD = "ticket: the record it was signed under is the host's head"
T_REVIVED = "ticket: no later record on the host's path would have refused it"
T_WINDOW = "ticket: honoured only inside its window"
T_REVOKED = "ticket: never honoured after the host accepted its revocation"
T_HELD = "ticket: never honoured for an account under a suspension the host saw"
T_TARGET = "ticket: honoured only on a host it targets"
T_ACCOUNT = "ticket: honoured only while the account is in the snapshot"
MAIN_OK = "sanity: the main branch always passes the release check"
BUILT_BY_CI = "cannot: every bundle a host holds was built by the honest builder"
NO_FORGED_RECORD = "cannot: one admin key alone adds no admins record where quorum.admins is 2"
NO_FORGED_SNAPSHOT = (
    "cannot: one admin key alone gets no snapshot or ticket of its own onto a host whose head asks for two "
    "signatures or no longer lists the key"
)

BUNDLE_KEY = "bundle key: never accepted once expired or seen retired, even if listed again"
COUNTERS = "counters never go back, and no bundle is accepted twice"
ONE_NUMBER = "one policy_serial, one snapshot, over a host's life"
BACK_ACCOUNT = "revoked account: active again only by a signing made after the host accepted the revocation"
BACK_STANDING = "removed standing entry: works again only by a signing made after the host accepted the removal"
BACK_KEY = "removed key: works again only by a signing made after the host accepted the removal"
BACK_WEAK = "signed content comes back only by a later signing, or with a snapshot of a higher number"
BACK_DELIBERATE = "revoked account: comes back only where a signing with a higher number added or reinstated it"
LIM_ACCOUNT = "limit probe: an account revoked on the main branch is never active again through a never-merged snapshot"
LIM_STANDING = "limit probe: a standing entry removed on the main branch never works again through a never-merged snapshot"
LIM_KEY = "limit probe: a key removed on the main branch never works again through a never-merged snapshot"
# Draft 4. `prev` is a signed member, so "signed on top of" is a fact about the bytes.
HOST_LINE = "a host moves only to a snapshot signed on top of the one it holds"
MAIN_FORWARD = "a host that holds a snapshot of the main branch moves only to one signed on top of it"
PUB_LINE = "published: each published snapshot is the one before, or was signed on top of it"
PUB_REC = "published: a new admins record comes only with a snapshot signed on top of the published one"
MAIN_LINE = "main branch: it moves only to a snapshot signed on top of its own"
TOOL_LINE = "tools: an admin's tool never goes back or sideways from a main branch it has verified"
MAIN_MOVED = (
    "a never-merged snapshot is published only while the main branch's snapshot has not changed since it was signed"
)

# The candidate rule: hosts check the snapshot chain themselves. "Built on" follows `prev`.
GONE_ACCOUNT = (
    "removed stays removed: a deleted account is active again only through a snapshot, built on the removal, "
    "in which admins added it back"
)
GONE_STANDING = (
    "removed stays removed: a removed standing entry works again only through a snapshot, built on the "
    "removal, in which admins added it back"
)
GONE_KEY = (
    "removed stays removed: a removed key works again only through a snapshot, built on the removal, "
    "in which admins added it back"
)
GONE = (GONE_ACCOUNT, GONE_STANDING, GONE_KEY)
NO_RETURN = "a host that holds a never-accepted snapshot never moves onto the accepted line, short of enrolling again"
ENROLL_KEEPS = (
    "a host that is enrolled again keeps every removal it had accepted that is in the history of the anchor "
    "it is given"
)
PUB_FOLLOW = "a host that holds a snapshot the builder published can always move on to the one published now"

INVARIANTS = (
    SNAP_QUORUM, SNAP_HEAD, SNAP_REVIVED, CHAIN, SOURCE, HOLD, T_QUORUM, T_HEAD, T_REVIVED,
    T_WINDOW, T_REVOKED, T_HELD, T_TARGET, T_ACCOUNT, MAIN_OK, HOLD_LATER,
)  # fmt: skip
STEP_RULES = (
    BUNDLE_KEY, COUNTERS, ONE_NUMBER, BACK_ACCOUNT, BACK_STANDING, BACK_KEY, BACK_WEAK, BACK_DELIBERATE,
    HOST_LINE, MAIN_FORWARD, PUB_LINE, PUB_REC, MAIN_LINE, TOOL_LINE,
)  # fmt: skip
BUILT_AFTER_MERGE = "a bundle built after the admins merged a snapshot carries that snapshot, or one signed on top of it"
TOOLS_LIVE = "tools: at least one admin's tool can still sign on top of what is published"
LIMIT_PROBES = (LIM_ACCOUNT, LIM_STANDING, LIM_KEY, MAIN_MOVED, BUILT_AFTER_MERGE, TOOLS_LIVE, ENROLL_KEEPS)

_last_state = None
_last_bad: frozenset = frozenset()


def path_accepts(under: int, pin: int, sig: int, quorum: str) -> bool:
    """Would every record from `under` to the host's head count enough of these signers?

    Says nothing (True) when `under` is not on the host's chain; the HEAD rules cover that.
    """
    ch = m.rec_chain(pin)
    if under not in ch:
        return True
    for r in ch[ch.index(under) :]:
        R = RECS.objs[r]
        if (sig & R.admins).bit_count() < getattr(R, quorum):
            return False
    return True


def chain_true(pin: int) -> bool:
    for r in m.rec_chain(pin):
        R = RECS.objs[r]
        J = R if R.prev < 0 else RECS.objs[R.prev]
        if (R.sig & J.admins).bit_count() < J.qa:
            return False
    return True


def ticket_true(st, hi: int, T, S, acc) -> bool:
    """Is this ticket, in truth, a source on host hi now?"""
    h = st.hosts[hi]
    R = RECS.objs[T.under]
    return (
        (T.sig & R.admins).bit_count() >= R.qt
        and T.under == h.pin
        and T.issued <= st.clock < T.expires
        and T.tid not in h.grev
        and T.target in ("tag", HOSTS[hi])
        and T.acct in acc
    )


def judge(st) -> frozenset:
    """The invariants a state breaks."""
    global _last_state, _last_bad
    if st is _last_state:
        return _last_bad
    bad = set()
    for hi, h in enumerate(st.hosts):
        B = BUNDLES.objs[h.cp]
        S = SNAPS.objs[B.snap]
        acc = m.sinfo(B.snap)[0]
        Rs = RECS.objs[S.under]
        snap_quorum = (B.ssig & Rs.admins).bit_count() >= Rs.qp
        if not snap_quorum:
            bad.add(SNAP_QUORUM)
        if S.under != h.pin:
            bad.add(SNAP_HEAD)
        if snap_quorum and not path_accepts(S.under, h.pin, B.ssig, "qp"):
            bad.add(SNAP_REVIVED)
        if not chain_true(h.pin):
            bad.add(CHAIN)
        if B.by != "ci":
            bad.add(BUILT_BY_CI)
        if any(RECS.objs[r].how == "forged" and RECS.objs[RECS.objs[r].prev].qa >= 2 for r in m.rec_chain(h.pin)):
            bad.add(NO_FORGED_RECORD)
        Rh = RECS.objs[h.pin]
        if m.did(S, "forged") and (Rh.qp >= 2 or not Rh.admins & PRIYA):
            bad.add(NO_FORGED_SNAPSHOT)
        if h.flags & 4:
            bad.add(HOLD_LATER)
        hon = m.honoured(st, hi)
        suspended = {e[0] for e in h.sus}
        for T in hon:
            Rt = RECS.objs[T.under]
            quorum = (T.sig & Rt.admins).bit_count() >= Rt.qt
            if not quorum:
                bad.add(T_QUORUM)
            if T.under != h.pin:
                bad.add(T_HEAD)
            if quorum and not path_accepts(T.under, h.pin, T.sig, "qt"):
                bad.add(T_REVIVED)
            if not T.issued <= st.clock < T.expires:
                bad.add(T_WINDOW)
            if T.tid in h.grev:
                bad.add(T_REVOKED)
            if T.acct in suspended:
                bad.add(T_HELD)
            if T.target not in ("tag", HOSTS[hi]):
                bad.add(T_TARGET)
            if T.acct not in acc:
                bad.add(T_ACCOUNT)
            if T.how == "forged" and (Rh.qt >= 2 or not Rh.admins & PRIYA):
                bad.add(NO_FORGED_SNAPSHOT)
        gone = m.removals(B.snap) + h.rm  # every removal this host has accepted
        for a in m.active(st, hi, hon):
            if a in suspended:
                bad.add(HOLD)
            if a not in S.standing and not any(
                T.acct == a and ticket_true(st, hi, T, S, acc) for T in map(m.TIXS.objs.__getitem__, B.tix)
            ):
                bad.add(SOURCE)
            # Removed stays removed. The account is active here. Whatever of it some
            # accepted removal took away must have been put back by a signing that was
            # made on top of that removal and is part of this snapshot's history.
            for r in gone:
                for kind, x in SNAPS.objs[r].why:
                    if x != a or kind not in m.REMOVALS:
                        continue
                    if kind == "del" and not m.back_ok(B.snap, "add", a, r):
                        bad.add(GONE_ACCOUNT)
                    if kind in ("del", "unstand") and a in S.standing and not m.back_ok(B.snap, "stand", a, r):
                        bad.add(GONE_STANDING)
                    if kind in ("del", "unkey") and "kb" in acc[a][1] and not m.back_ok(B.snap, "key", a, r):
                        bad.add(GONE_KEY)
        if h.flags & 8:
            bad.add(NO_RETURN)
        if B.by == "ci" and B.snap not in m.lineset(BUNDLES.objs[st.pub].snap):
            bad.add(PUB_FOLLOW)
    if m.C.attacker not in m.MERGERS:
        P = BUNDLES.objs[st.pub]
        if not m.release_check(st.main, m.sig_of(st, st.main), P.snap, st.clock, dict(st.snaps)):
            bad.add(MAIN_OK)
    _last_state, _last_bad = st, frozenset(bad)
    return _last_bad


def true_expiry(head: int, key: str) -> int:
    """A bundle key has one expiry for the life of the chain: the first one it was listed with."""
    for r in m.rec_chain(head):
        na = m.rec_keys(r).get(key)
        if na is not None:
            return na
    return -1


def introducer(s: int, has) -> int:
    """Ghost: the signing that put something into the history of snapshot s, where it has stayed since."""
    while True:
        p = SNAPS.objs[s].parent
        if p < 0 or not has(SNAPS.objs[p]):
            return s
        s = p


_last_step = (None, None)
_last_step_bad: frozenset = frozenset()


def judge_step(a, label, b) -> frozenset:
    """The step rules a move breaks."""
    global _last_step, _last_step_bad
    if _last_step[0] is a and _last_step[1] is b:
        return _last_step_bad
    bad = set()
    if a.pub != b.pub:
        x, p = BUNDLES.objs[b.pub].snap, BUNDLES.objs[a.pub].snap
        if a.hm not in m.lineset(x):
            bad.add(BUILT_AFTER_MERGE)
        if x != p:
            if p not in m.lineset(x):
                bad.add(PUB_LINE)
                if BUNDLES.objs[b.pub].head != BUNDLES.objs[a.pub].head:
                    bad.add(PUB_REC)
            # Ghost: a.hm is the last snapshot that honest admins put on the main branch.
            # If x was never merged by them, look at the first snapshot of its history
            # that they did not merge: it must have been signed on top of a.hm itself.
            merged = m.lineset(a.hm)
            if x not in merged:
                first = next(z for z in m.line(x) if z not in merged)
                if SNAPS.objs[first].parent != a.hm:
                    bad.add(MAIN_MOVED)
    if m.MEM and b.at and (a.pub != b.pub or a.at != b.at):
        # A tool signs only on a successor of what it remembers, and the builder builds only
        # a successor of what is published. A tool that has parted from the published
        # snapshot can sign nothing that will be built, until its memory is replaced.
        x = BUNDLES.objs[b.pub].snap
        xl = m.lineset(x)
        if all(t not in xl and x not in m.lineset(t) for t in (m.at_of(b, k) for k in m.bits(m.C.admins))):
            bad.add(TOOLS_LIVE)
    if a.main != b.main and SNAPS.objs[b.main].parent != a.main:
        bad.add(MAIN_LINE)
    if a.at != b.at and "by hand" not in label:
        for t0, t1 in zip(a.at, b.at):
            if t0 != t1 and t0 not in m.lineset(t1):
                bad.add(TOOL_LINE)
    if a.hosts != b.hosts:
        for hi, (h0, h1) in enumerate(zip(a.hosts, b.hosts)):
            if h0.cp == h1.cp:
                continue
            B0, B1 = BUNDLES.objs[h0.cp], BUNDLES.objs[h1.cp]
            s0, s1 = B0.snap, B1.snap
            S0, S1 = SNAPS.objs[s0], SNAPS.objs[s1]
            if h1.flags & 64 and not h0.flags & 64:
                # Enrolled again: a new life for the host, and its counters start over.
                # The anchor is the admins' word for where the policy stands. A removal
                # that the host had accepted, and that the anchor's history holds, must
                # be in the history of the snapshot the host takes.
                anchor = int(label.split("anchor (snapshot S", 1)[1].split(" ", 1)[0])
                vouched, now_line = m.lineset(anchor), m.lineset(s1)
                if any(x in vouched and x not in now_line for x in set(h0.rm) | set(m.removals(s0))):
                    bad.add(ENROLL_KEEPS)
                continue
            if (
                (B1.epoch, B1.serial) <= (B0.epoch, B0.serial)
                or S1.ps < S0.ps
                or h0.pin not in m.rec_chain(h1.pin)
            ):
                bad.add(COUNTERS)
            if s1 != s0 and S1.ps <= S0.ps:
                bad.add(ONE_NUMBER)
            listed = m.rec_keys(B1.head)
            if not any(
                k in listed and b.clock < true_expiry(B1.head, k) and k not in h1.retired for k in B1.keys
            ):
                bad.add(BUNDLE_KEY)
            if s1 == s0:
                continue
            # Ghost: the main branch as honest admins made it. It is a.main unless someone
            # with merge rights has moved the branch since.
            mainline = m.lineset(a.hm)
            forked = s0 not in m.lineset(s1)  # not signed on top of the snapshot the host held
            unmerged = s0 in mainline and s1 not in mainline
            if forked:
                bad.add(HOST_LINE)
                if s0 in mainline:
                    bad.add(MAIN_FORWARD)
            if not (forked or unmerged):
                continue
            # Something that the old snapshot's history removed, and that the new one
            # has, "came back".
            # BACK_*: the host moved to a snapshot that was not signed on top of the one
            # it held. That is in order only if a signing deliberately put the thing
            # there after this host accepted the removal. The rules ask for more than
            # the content: the account is active on the host again, at once.
            # LIM_*: the host held a snapshot of the main branch, and the thing works
            # again through a snapshot that was never merged.
            acc0, acc1 = m.sinfo(s0)[0], m.sinfo(s1)[0]
            act = m.active(b, hi)

            def removed(has) -> bool:
                return any(has(SNAPS.objs[x]) for x in m.line(s0))

            def stale(i: int, has) -> bool:
                if i in m.lineset(s0):
                    return True  # inherited from before the two histories parted
                if not removed(has):
                    return False  # the old history never had it: nothing came back
                stamp = SNAPS.objs[i].stamp  # known only in runs with Cfg.stamp
                return bool(stamp) and stamp[hi] != s0  # signed before the host accepted the removal

            back = False
            for x in acc1:
                if x in acc0:
                    continue
                back = True

                def has_account(S, x=x):
                    return any(n == x for n, _, _ in S.accts)

                d = m.decider(s1, x)
                if x in act:
                    if forked and stale(d, has_account):
                        bad.add(BACK_ACCOUNT)
                    if unmerged and removed(has_account):
                        bad.add(LIM_ACCOUNT)
                # What check 9 asks of `since` at a merge: the account was added or
                # reinstated by a signing numbered above the snapshot that lacked it.
                if forked and SNAPS.objs[d].ps <= S0.ps:
                    bad.add(BACK_DELIBERATE)
            for x in set(S1.standing) - set(S0.standing):
                back = True
                if x not in acc0:
                    continue  # the whole account came back: the rule above

                def has_standing(S, x=x):
                    return x in S.standing

                if x in act:
                    if forked and stale(introducer(s1, has_standing), has_standing):
                        bad.add(BACK_STANDING)
                    if unmerged and removed(has_standing):
                        bad.add(LIM_STANDING)
            for x in acc1:
                if x not in acc0:
                    continue
                for k in set(acc1[x][1]) - set(acc0[x][1]):
                    back = True

                    def has_key(S, x=x, k=k):
                        return any(n == x and k in keys for n, _, keys in S.accts)

                    if x in act:
                        if forked and stale(introducer(s1, has_key), has_key):
                            bad.add(BACK_KEY)
                        if unmerged and removed(has_key):
                            bad.add(LIM_KEY)
            if forked and back and S1.ps <= S0.ps:
                bad.add(BACK_WEAK)
    _last_step, _last_step_bad = (a, b), frozenset(bad)
    return _last_step_bad


# ----------------------------------------------------------------------------------------
# Witnesses: states we expect to reach, so that the rules are not passing by default.

W_STANDING = "an admin account is active and usable through a standing entry"
W_TICKET = "an admin account is active and usable through a ticket alone"
W_HOLD = "a hold is recorded"
W_REINSTATED = "a hold ends through a reinstatement, and the account is active again"
W_ROTATED = "a bundle key is replaced and a host follows the chain"
W_REVOKED = "a host accepts the revocation of a ticket"
W_EPOCH = "the epoch is raised and a host follows"
W_STALE = "a host is left with a stale bundle: the account is active, its keys are past W"
W_ONE_HELD = "one admin account is reinstated and active while another stays held on the same host"

CAN_SUSPEND = "CAN suspend an admin account whose owner the files show as active"
CAN_UNSUSPEND = "CAN bring back, with her own bundle, a suspended account on a host that has no hold"
CAN_HOLD_ALL = "CAN leave a hold behind that honest bundles do not lift"
CAN_KEPT_TICKET = "CAN present a ticket that the main branch has revoked, on a host that has not seen the revocation"
CAN_OLD_HEAD = "CAN present a ticket after a new admins record is signed, on a host that has not seen the record"
CAN_UNMERGED = "CAN deliver a signed snapshot that was never merged"
CAN_LOCK_OUT = "CAN shut honest bundles out of a host with a high serial"
CAN_REPLAY = "CAN replay an old published bundle"
CAN_ROOT_ALONE = "CAN grant root alone with one admin key, where the quorums are 1"
CAN_FORK_CHAIN = "CAN make a host follow a never-merged admins record; it then refuses the main chain for good"
CAN_COSIGN = "CAN complete, with the stolen key, a change that an honest admin authored and that waits for a co-signer"

# Draft 4: honest flows under D14 and D3, and what is left to each attacker.
W_TWO_SIGNINGS = "an admin signs twice on one branch: the second snapshot replaces the first, and is merged"
W_CONCURRENT = "two admins sign on two branches at once: one is merged, the other is signed again on top and merged"
W_REFUSED = "a signed branch is refused by the release check, because the main branch's snapshot has changed"
W_TOOL_REFUSES = "a tool refuses the main branch: it remembers a snapshot that the main branch does not continue"
W_TOOL_BEHIND = "an admin's tool is behind the main branch, and a snapshot that the admin signed from the old base ref exists"
W_DROP = "a revocation line is deleted at the earliest moment allowed, and a host that accepted the revocation follows"
W_SECOND_BUMP = "a host that was given an abandoned snapshot is back on the main branch, once main's number has passed it"
CAN_STRAND = "CAN give a host an abandoned snapshot, so that it refuses the main branch's snapshot of the same number"
CAN_STRAND_RECORD = "CAN the same, and the host still refuses that number under a new admins record"
CAN_PUBLISH_UNMERGED = "CAN get a never-merged signed snapshot published, while the main branch has not moved"
CAN_PUBLISH_RECORD = "CAN get a never-merged admins record published, with the snapshot signed under it; a host follows"
CAN_KEEP_OUT = "CAN keep a ticket out of a bundle before it is first published; its revocation is accepted all the same"
CAN_PART = (
    "CAN get an admin's tool to accept a main branch that has parted from what is published; "
    "nothing that tool signs from then on can be built"
)


W_CATCH_UP = "a host that missed two snapshots catches up in one published bundle"
W_ENROLLED = "a host is enrolled again and takes the published bundle"
W_REENROLL_BACK = (
    "a host that held a never-accepted snapshot, with the accepted line two numbers ahead, is enrolled again "
    "with the newest anchor and is back on the accepted line"
)
CAN_STRAND_GOOD = (
    "CAN give a host a never-accepted snapshot: it then refuses the accepted line's snapshot, "
    "also when that one's number is two higher"
)


def can_strand_good(st):
    P = BUNDLES.objs[st.pub]
    mainline = m.lineset(st.main)
    if P.snap not in mainline:
        return False
    return any(
        B.snap not in mainline and SNAPS.objs[P.snap].ps >= S.ps + 2 and P.head == h.pin and m.offer(st, hi, P) is None
        for hi, h, B, S in _each_host(st)
    )


def _each_host(st):
    for hi, h in enumerate(st.hosts):
        B = BUNDLES.objs[h.cp]
        yield hi, h, B, SNAPS.objs[B.snap]


def w_standing(st):
    return any(
        a in S.standing and st.clock < w for hi, h, B, S in _each_host(st) for a, w in m.active(st, hi).items()
    )


def w_ticket(st):
    return any(
        a not in S.standing and st.clock < w for hi, h, B, S in _each_host(st) for a, w in m.active(st, hi).items()
    )


def w_reinstated(st):
    return any(h.flags & 1 and m.active(st, hi) for hi, h, B, S in _each_host(st))


def w_one_held(st):
    return any(h.flags & 1 and h.holds and m.active(st, hi) for hi, h, B, S in _each_host(st))


def w_rotated(st):
    return any(h.pin != 0 and m.rec_keys(h.pin) != m.rec_keys(0) for h in st.hosts)


def w_stale(st):
    return any(st.clock >= w for hi, h, B, S in _each_host(st) for w in m.active(st, hi).values())


def can_suspend(st):
    return any(
        B.by == "mallory" and st.files & PERSON[OWNER[a]] and not B.owners & PERSON[OWNER[a]]
        for hi, h, B, S in _each_host(st)
        for a, _, _ in S.accts
    )


def can_unsuspend(st):
    return any(
        B.by == "mallory" and not st.files & PERSON[OWNER[a]] and a not in dict(h.holds)
        for hi, h, B, S in _each_host(st)
        for a in m.active(st, hi)
    )


def can_hold_all(st):
    return any(
        B.by == "ci" and by == "mallory" and a in dict(h.holds) and B.owners & PERSON[OWNER[a]]
        for hi, h, B, S in _each_host(st)
        for a, _, by, _ in h.sus
    )


def can_kept_ticket(st):
    gone = m.sinfo(st.main)[1]
    return any(T.tid in gone for hi, h, B, S in _each_host(st) for T in m.honoured(st, hi))


def can_old_head(st):
    head = SNAPS.objs[st.main].under
    return any(T.under != head for hi, h, B, S in _each_host(st) for T in m.honoured(st, hi))


def can_unmerged(st):
    return any(B.snap not in m.lineset(st.main) for hi, h, B, S in _each_host(st))


def can_lock_out(st):
    P = BUNDLES.objs[st.pub]
    return any(B.by == "mallory" and h.epoch == P.epoch and h.serial > P.serial + 1 for hi, h, B, S in _each_host(st))


def can_fork_chain(st):
    mh = SNAPS.objs[st.main].under
    return any(h.pin not in m.rec_chain(mh) and mh not in m.rec_chain(h.pin) for h in st.hosts)


def can_cosign(st):
    return any(
        not m.did(S, "forged") and B.ssig & PRIYA and not m.sig_of(st, B.snap) & PRIYA
        for hi, h, B, S in _each_host(st)
    )


def can_root_alone(st):
    return any(
        (m.did(S, "forged") or any(T.how == "forged" for T in m.honoured(st, hi))) and m.active(st, hi)
        for hi, h, B, S in _each_host(st)
    )


def w_two_signings(st):
    M = SNAPS.objs[st.main]
    return len(M.why) >= 2 and any(
        x != st.main and SNAPS.objs[x].parent == M.parent and set(SNAPS.objs[x].why) < set(M.why) for x, _ in st.snaps
    )


def w_concurrent(st):
    """Main is P, then Y by one admin, then M by another; and X, the same change as M, signed on P, was left behind."""
    M = SNAPS.objs[st.main]
    if M.parent < 0:
        return False
    Y = SNAPS.objs[M.parent]
    pool = dict(st.snaps)
    return any(
        x != M.parent and X.parent == Y.parent and X.why == M.why and sig == pool[st.main] and not sig & pool[M.parent]
        for x, sig in st.snaps
        for X in (SNAPS.objs[x],)
    )


def w_refused(st):
    mainline = m.lineset(st.main)
    pool = dict(st.snaps)
    return any(
        x not in mainline
        and m.full(x, sig)
        and SNAPS.objs[x].parent in mainline
        and not m.release_check(x, sig, st.main, st.clock, pool, proposed=True)
        for x, sig in st.snaps
    )


def w_tool_behind(st):
    merged = m.lineset(st.hm)
    return any(
        t != st.hm and t in merged and x not in merged and SNAPS.objs[x].parent == t and sig & (1 << i)
        for i, t in enumerate(st.at)
        for x, sig in st.snaps
    )


def w_drop(st):
    for hi, h, B, S in _each_host(st):
        if not h.grev or B.snap not in m.lineset(st.main):
            continue
        listed = m.sinfo(B.snap)[1]
        for x in m.line(B.snap):
            X = SNAPS.objs[x]
            for kind, tid in X.why:
                if kind == "drop" and tid in h.grev and tid not in listed:
                    ln = next(ln for ln in SNAPS.objs[X.parent].revoked if ln[0] == tid)
                    if st.clock == m.line_end(ln):
                        return True
    return False


def _stranded(st, new_record: bool) -> bool:
    P = BUNDLES.objs[st.pub]
    mainline = m.lineset(st.main)
    if P.snap not in mainline:
        return False
    return any(
        B.snap not in mainline
        and S.ps == SNAPS.objs[P.snap].ps
        and (P.head != h.pin and h.pin in m.rec_chain(P.head) if new_record else P.head == h.pin)
        and m.offer(st, hi, P) is None
        for hi, h, B, S in _each_host(st)
    )


def can_publish_unmerged(st):
    x = BUNDLES.objs[st.pub].snap
    return x not in m.lineset(st.hm) and SNAPS.objs[x].parent == st.hm


def can_publish_record(st):
    x = BUNDLES.objs[st.pub].snap
    X = SNAPS.objs[x]
    return (
        x not in m.lineset(st.hm)
        and X.under not in m.rec_chain(SNAPS.objs[st.hm].under)
        and any(h.pin == X.under for h in st.hosts)
    )


def can_part(st):
    """The tool signs only on a successor of t; the builder builds only a successor of what is published."""
    x = BUNDLES.objs[st.pub].snap
    return any(t not in m.lineset(x) and x not in m.lineset(t) for t in st.at)


WITNESS = {
    W_STANDING: w_standing,
    W_TICKET: w_ticket,
    W_HOLD: lambda st: any(h.holds for h in st.hosts),
    W_REINSTATED: w_reinstated,
    W_ROTATED: w_rotated,
    W_REVOKED: lambda st: any(h.grev for h in st.hosts),
    W_EPOCH: lambda st: any(h.epoch >= 2 for h in st.hosts),
    W_STALE: w_stale,
    W_ONE_HELD: w_one_held,
    CAN_SUSPEND: can_suspend,
    CAN_UNSUSPEND: can_unsuspend,
    CAN_HOLD_ALL: can_hold_all,
    CAN_KEPT_TICKET: can_kept_ticket,
    CAN_OLD_HEAD: can_old_head,
    CAN_UNMERGED: can_unmerged,
    CAN_LOCK_OUT: can_lock_out,
    CAN_REPLAY: lambda st: any(h.flags & 2 for h in st.hosts),
    CAN_ROOT_ALONE: can_root_alone,
    CAN_FORK_CHAIN: can_fork_chain,
    CAN_COSIGN: can_cosign,
    W_TWO_SIGNINGS: w_two_signings,
    W_CONCURRENT: w_concurrent,
    W_REFUSED: w_refused,
    W_TOOL_REFUSES: lambda st: any(t not in m.lineset(st.main) for t in st.at),
    W_TOOL_BEHIND: w_tool_behind,
    W_DROP: w_drop,
    W_SECOND_BUMP: lambda st: any(h.flags & 8 for h in st.hosts),
    CAN_STRAND: lambda st: _stranded(st, False),
    CAN_STRAND_RECORD: lambda st: _stranded(st, True),
    CAN_PUBLISH_UNMERGED: can_publish_unmerged,
    CAN_PUBLISH_RECORD: can_publish_record,
    CAN_KEEP_OUT: lambda st: any(h.flags & 16 and h.grev for h in st.hosts),
    CAN_PART: can_part,
    W_CATCH_UP: lambda st: any(h.flags & 128 for h in st.hosts),
    W_ENROLLED: lambda st: any(h.flags & 64 and BUNDLES.objs[h.cp].by == "ci" for h in st.hosts),
    W_REENROLL_BACK: lambda st: any(h.flags & 32 for h in st.hosts),
    CAN_STRAND_GOOD: can_strand_good,
}

REQUIRED = (W_STANDING, W_TICKET, W_HOLD, W_REINSTATED, W_ROTATED, W_REVOKED, W_EPOCH)


# ----------------------------------------------------------------------------------------
# Runs.


class Run(NamedTuple):
    kind: str  # "rules", "attack", "limit" or "recover"
    name: str
    cfg: Cfg
    rules: tuple  # the rules checked
    witnesses: tuple
    expect: str = ""  # attack, limit: the rule that must be found broken. recover: RECOVERS or NEVER
    note: str = ""
    max_states: int = 4_000_000  # about 550 bytes a state: a little over 2 GB at the cap


def bounds(cfg: Cfg) -> str:
    qa, qp, qt = cfg.quorum
    parts = [
        "draft %d" % cfg.draft,
        "attacker %d" % cfg.attacker,
        "%d admin%s, quorums %d/%d/%d" % (cfg.admins.bit_count(), "s" if cfg.admins.bit_count() > 1 else "", qa, qp, qt),
        "%d host%s" % (cfg.hosts, "s" if cfg.hosts > 1 else ""),
        "accounts " + ",".join(cfg.accounts),
        "policy_serial<=%d" % cfg.PS,
        "version<=%d" % cfg.VER,
        "epoch<=%d" % cfg.EP,
        "tickets<=%d" % cfg.NTIX,
        "clock 0..%d" % cfg.T,
        "serial<=%d (published<=%d)" % (cfg.SER, cfg.PUB),
        "off-main snapshots<=%d" % cfg.BR,
        "moves " + ",".join(sorted(cfg.moves)),
    ]
    if cfg.draft == 4:
        parts.insert(-1, "changes on a branch<=%d" % cfg.CH)
        if cfg.NTIX:
            parts.insert(-1, "revocation life %d" % (cfg.TLEN + 1 if cfg.RLIFE is None else cfg.RLIFE))
    for flag, words in (
        ("stale", "tools may work from an old fetch"),
        ("gate", "merge rights cannot skip the checks"),
    ):
        if getattr(cfg, flag):
            parts.append(words)
    off = set(cfg.off)
    if cfg.draft == 4:
        parts.append("hosts compare numbers" if "host_chain" in off else "hosts check the chain")
        if "enroll" in cfg.moves:
            parts.append("enrolling by number" if "enroll_chain" in off else "enrolling by the chain")
        if "toolmem" in off:
            parts.append("tools remember nothing")
        elif "reset" in off:
            parts.append("tool memory with no way to replace it")
        else:
            parts.append("tool memory, replaceable by hand")
        off -= {"host_chain", "enroll_chain", "toolmem", "reset"}
    if off:
        parts.append("OFF " + ",".join(sorted(off)))
    return "; ".join(parts)


PARTED = "what is published was never accepted, and the accepted line and every tool's memory have parted from it"
RECOVERS = "afterwards a snapshot signed from then on is published"
NEVER = "afterwards nothing signed from then on is ever published"


def parted(st) -> bool:
    x = BUNDLES.objs[st.pub].snap
    if x in m.lineset(st.hm) or st.hm in m.lineset(x):
        return False
    if m.MEM:
        xl = m.lineset(x)
        return all(t not in xl and x not in m.lineset(t) for t in (m.at_of(st, k) for k in m.bits(m.C.admins)))
    return True


def execute_recover(run: Run) -> dict:
    """Two searches. The shortest way into a parted state; then, from that state, everything that can follow."""
    m.setup(run.cfg)
    one = mc.check(
        [m.initial_state()], m.step, invariants={PARTED: lambda st: not parted(st)},
        max_states=run.max_states, stop_at_first=True,
    )  # fmt: skip
    out = dict(
        kind=run.kind, name=run.name, states=one.states, moves=one.moves, depth=one.depth, seconds=one.seconds,
        complete=one.complete, broken={}, missing=[], witnessed={}, expect=run.expect, note=run.note, ok=False,
    )  # fmt: skip
    if PARTED not in one.broken:
        return out
    t = one.broken[PARTED]
    out["broken"][PARTED] = (len(t.labels), t.labels, m.render(t.states[-1]))
    start = t.states[-1]
    before = {x for x, _ in start.snaps}
    two = mc.check(
        [start], m.step, witnesses={RECOVERS: lambda st: BUNDLES.objs[st.pub].snap not in before},
        max_states=run.max_states,
    )  # fmt: skip
    out.update(states=one.states + two.states, moves=one.moves + two.moves, seconds=one.seconds + two.seconds)
    out["complete"] = two.complete
    if RECOVERS in two.witnessed:
        w = two.witnessed[RECOVERS]
        out["witnessed"][RECOVERS] = (len(w.labels), w.labels, m.render(w.states[-1]))
        out["ok"] = run.expect == RECOVERS
    else:
        out["ok"] = run.expect == NEVER and two.complete
    return out


def execute(run: Run) -> dict:
    """Run one search in this process. Returns plain data (object indexes mean nothing outside)."""
    if run.kind == "recover":
        return execute_recover(run)
    m.setup(run.cfg)
    stepwise = STEP_RULES + LIMIT_PROBES
    invariants = {n: (lambda st, n=n: n not in judge(st)) for n in run.rules if n not in stepwise}
    step_rules = {n: (lambda a, lab, b, n=n: n not in judge_step(a, lab, b)) for n in run.rules if n in stepwise}
    witnesses = {n: WITNESS[n] for n in run.witnesses}
    res = mc.check(
        [m.initial_state()],
        m.step,
        invariants=invariants,
        step_rules=step_rules,
        witnesses=witnesses,
        max_states=run.max_states,
        stop_at_first=run.kind != "rules",
    )
    out = dict(
        kind=run.kind,
        name=run.name,
        states=res.states,
        moves=res.moves,
        depth=res.depth,
        seconds=res.seconds,
        complete=res.complete,
        broken={n: (len(t.labels), t.labels, m.render(t.states[-1])) for n, t in res.broken.items()},
        missing=list(res.missing_witnesses),
        witnessed={n: (len(t.labels), t.labels, m.render(t.states[-1])) for n, t in res.witnessed.items()},
        expect=run.expect,
        note=run.note,
    )
    if run.kind == "rules":
        out["ok"] = res.complete and not res.broken and not res.missing_witnesses
    else:
        out["ok"] = run.expect in res.broken
    return out


def summary_line(r: dict) -> str:
    size = "%s states, %s moves, depth %d, %.0fs" % (
        format(r["states"], ","), format(r["moves"], ","), r["depth"], r["seconds"],
    )  # fmt: skip
    if r["kind"] == "rules":
        if r["ok"]:
            verdict = "every rule holds, %d witnesses reached" % len(r["witnessed"])
        else:
            bits = []
            if not r["complete"]:
                bits.append("STOPPED EARLY")
            bits += ["BROKEN: %s (%d moves)" % (n, v[0]) for n, v in r["broken"].items()]
            bits += ["NEVER REACHED: " + n for n in r["missing"]]
            verdict = "; ".join(bits)
        return "%-6s %-34s %s | %s | search complete: %s" % (
            "ok" if r["ok"] else "FAIL", r["name"], verdict, size, "yes" if r["complete"] else "NO",
        )  # fmt: skip
    if r["kind"] == "recover":
        if PARTED not in r["broken"]:
            verdict = "NOT FOUND: " + PARTED
        elif RECOVERS in r["witnessed"]:
            verdict = "parted in %d moves; %s, in %d more" % (r["broken"][PARTED][0], RECOVERS, r["witnessed"][RECOVERS][0])
        else:
            verdict = "parted in %d moves; %s" % (r["broken"][PARTED][0], NEVER)
            if not r["complete"]:
                verdict += " (STOPPED EARLY)"
        if not r["ok"]:
            verdict = "NOT AS EXPECTED: " + verdict
    elif r["ok"]:
        verdict = "found in %d moves: %s" % (r["broken"][r["expect"]][0], r["expect"])
    else:
        verdict = "NOT FOUND: " + r["expect"]
    return "%-6s %-34s %s | %s" % ("ok" if r["ok"] else "FAIL", r["name"], verdict, size)


# ----------------------------------------------------------------------------------------
# The configurations. Filled in by plan().

ALL_RULES = INVARIANTS + STEP_RULES


SOLO = dict(
    admins=TIM, quorum=(1, 1, 1), accounts=("tim-admin",), init_accts=("tim-admin",), init_standing=("tim-admin",)
)

def rules_for(cfg: Cfg) -> tuple:
    """The rules a configuration must keep with every protection on.

    Left out, and run as limit probes instead, are the rules that the contract's own
    stated limits break for that attacker.
    """
    d4 = cfg.draft == 4
    chain = d4 and "host_chain" not in cfg.off  # hosts check the snapshot chain themselves
    who = cfg.attacker
    merger, deliverer = who in m.MERGERS, who in m.DELIVERERS
    skip = {TOOL_LINE}
    if not d4:
        skip |= {HOST_LINE, MAIN_FORWARD, PUB_LINE, PUB_REC, MAIN_LINE}
    if deliverer and not chain:
        # Hosts that compare numbers. "A signature authorises, wherever the file is": a
        # host can be given an abandoned snapshot, and it leaves it again when the main
        # branch's number has passed it; what the abandoned one removed is then back.
        # BACK_WEAK is the rule weakened to that limit, and MAIN_FORWARD is what draft 4
        # adds for a host that holds a snapshot of the main branch.
        skip |= {BACK_ACCOUNT, BACK_STANDING, BACK_KEY, BACK_DELIBERATE, HOST_LINE}
        if who != 1:
            skip.add(MAIN_FORWARD)  # a snapshot of her own signing; a main branch she moved
    if merger:
        # She can put on the main branch what the release check refuses. What is
        # published is the subject of PUB_LINE.
        skip |= {MAIN_OK, MAIN_LINE}
        if not d4:
            skip |= {BACK_ACCOUNT, BACK_STANDING, BACK_KEY}  # draft 3: gap A
    if "branch" in cfg.moves:
        skip.add(HOLD_LATER)  # D6: a reinstatement signed earlier, published later, lifts a hold
    if "prev" in cfg.off:
        skip |= {PUB_LINE, PUB_REC}
    extra = []
    memory = d4 and (merger or cfg.stale) and not {"mem", "toolmem"} & cfg.off
    if memory:
        extra.append(TOOL_LINE)
    if who in (2, 3):
        extra.append(BUILT_BY_CI)
    if who == 4:
        extra += [NO_FORGED_RECORD, NO_FORGED_SNAPSHOT]
    if cfg.gate:
        extra += [MAIN_MOVED, BUILT_AFTER_MERGE]
        if memory:
            extra.append(TOOLS_LIVE)
    if chain:
        extra.append(NO_RETURN)
        if "prev" not in cfg.off:
            extra.append(PUB_FOLLOW)
        if not (who == 4 and cfg.quorum[1] < 2):  # one stolen key that meets the quorum signs anything
            extra += GONE
    if d4 and "enroll" in cfg.moves and (who not in (5, 6) or "enroll_chain" not in cfg.off):
        # With a bundle key and merge rights in one hand, and enrolling by number, it
        # fails. It is run as a finding.
        extra.append(ENROLL_KEEPS)
    return tuple(r for r in ALL_RULES if r not in skip) + tuple(extra)


def slices(quick: bool) -> dict:
    """The small worlds. Each one turns on the honest moves for one part of the contract."""
    q = quick
    return {
        # suspension, hold, reinstatement, revocation of the account
        "hold": Cfg(
            moves={"dir", "reinst", "bump", "add", "del", "branch", "merge"},
            PS=3, BR=1 if q else 2, T=1, TTL=1,
        ),
        # two hosts: one sees the removal, the other does not
        "hold-2-hosts": Cfg(moves={"dir", "reinst", "bump", "branch", "merge"}, hosts=2, PS=2 if q else 3, BR=1),
        # two admin accounts: what is signed for one must not touch the other's hold
        "hold-2-accounts": Cfg(
            moves={"dir", "reinst", "bump"}, accounts=("sarah-admin", "tim-admin"),
            init_accts=("sarah-admin", "tim-admin"), init_standing=("sarah-admin", "tim-admin"), PS=3,
        ),
        # accounts, standing entries and keys come and go
        "content": Cfg(
            moves={"add", "del", "stand", "key", "bump", "branch", "merge"},
            PS=3 if q else 4, BR=2,
        ),
        # tickets under changing admins records: quorums lowered and raised, an admin removed and restored
        "ticket-quorum": Cfg(
            moves={"approve", "qt", "rmadmin", "addadmin"}, quorum=(2, 1, 2), init_standing=(),
            tix_authors="any", PS=3 if q else 4, VER=2 if q else 3, NTIX=1 if q else 2, T=1, TLEN=1,
        ),
        # an admin is removed and listed again: what only that admin signed must not count again
        "admin-restored": Cfg(
            moves={"approve", "rmadmin", "addadmin"}, init_standing=(), tix_authors="any",
            PS=3 if q else 4, VER=3, NTIX=1 if q else 2, T=1, TLEN=1,
        ),
        # snapshots that wait for a co-signer, under a quorum.privileged that changes
        "snapshot-quorum": Cfg(
            moves={"bump", "stand", "qp", "rmadmin", "addadmin", "branch", "merge"}, quorum=(2, 2, 1),
            authors="any", PS=3 if q else 4, VER=2 if q else 3, BR=1,
        ),
        # a ticket revoked; the revocation line deleted at the earliest moment, which is
        # clock 4 for a line signed at 0: `revoked_at`, plus the life of 3, has passed.
        # (--quick: a ticket of one tick, a life of 2, clock 3.)
        "ticket-revoke": Cfg(
            moves={"approve", "revoke", "drop", "bump", "branch", "merge"}, init_standing=(),
            PS=3, BR=1, NTIX=1, T=3 if q else 4, TLEN=1 if q else 2,
        ),
        # two hosts, tickets for the tag and for one host's key
        "ticket-target": Cfg(
            moves={"approve", "revoke"}, init_standing=(), hosts=2, targets=("tag", "inf-1"),
            PS=2, NTIX=1 if q else 2, T=1, TLEN=1,
        ),
        # a ticket for an account that is suspended, held, reinstated, deleted, added again
        "ticket-hold": Cfg(
            moves={"approve", "dir", "reinst", "del", "add", "branch", "merge"}, init_standing=(),
            PS=3, BR=1, NTIX=1, T=1 if q else 2, TLEN=2,
        ),
        # bundle keys replaced, overlapping, expiring; the epoch raised; a retired key listed again by hand
        "keys": Cfg(
            moves={"rot", "addkey", "dropkey", "epoch", "branch"}, careless=True, replay=True,
            PS=3, VER=3, EP=2, BR=1, T=2, KEY_LIFE=2,
        ),
        # a little of everything, so that every required witness is reached in one world
        "all": Cfg(
            moves={"dir", "reinst", "stand", "approve", "revoke", "epoch", "rot"},
            init_standing=(), PS=3, VER=2, EP=2, NTIX=1, T=0 if q else 1, TLEN=2,
        ),
        # D14: two admins author on branches, and a branch can be signed twice
        "branches": Cfg(
            moves={"stand", "key", "bump", "branch", "merge"}, authors="any", CH=2, PS=3, BR=2,
        ),
        # D3: a tool may work from a main branch that its admin fetched earlier
        "stale-tools": Cfg(
            moves={"stand", "bump", "branch", "merge"}, authors="any", stale=True, PS=3, BR=1 if q else 2,
        ),
        # an abandoned snapshot, the main branch's number, and a new admins record
        # and a host that is enrolled again
        "strand": Cfg(
            moves={"stand", "bump", "branch", "merge", "rot", "epoch", "enroll"}, PS=4, VER=2, EP=2, BR=1, jump=True,
        ),
    }  # fmt: skip


SLICE_WITNESSES = {
    "hold": (W_STANDING, W_HOLD, W_REINSTATED, W_STALE),
    "hold-2-hosts": (W_STANDING, W_HOLD, W_REINSTATED),
    "hold-2-accounts": (W_STANDING, W_HOLD, W_REINSTATED, W_ONE_HELD),
    "content": (W_STANDING,),
    "ticket-quorum": (W_TICKET,),
    "admin-restored": (W_TICKET,),
    "snapshot-quorum": (W_STANDING,),
    "ticket-revoke": (W_TICKET, W_REVOKED, W_DROP),
    "ticket-target": (W_TICKET, W_REVOKED),
    "ticket-hold": (W_TICKET, W_HOLD, W_REINSTATED),
    "keys": (W_STANDING, W_ROTATED, W_EPOCH),
    "all": REQUIRED,
    "branches": (W_STANDING, W_TWO_SIGNINGS, W_CONCURRENT, W_REFUSED),
    "stale-tools": (W_STANDING, W_TOOL_BEHIND, W_REFUSED),
    "strand": (W_STANDING, W_ROTATED, W_CATCH_UP, W_ENROLLED),
}

CAN = {
    (1, "hold"): (CAN_SUSPEND, CAN_UNSUSPEND, CAN_HOLD_ALL, CAN_UNMERGED),
    (1, "ticket-revoke"): (CAN_KEPT_TICKET,),
    (1, "admin-restored"): (CAN_OLD_HEAD,),
    (1, "keys"): (CAN_LOCK_OUT, CAN_FORK_CHAIN),
    (1, "strand"): (CAN_UNMERGED, CAN_STRAND, CAN_STRAND_RECORD, CAN_STRAND_GOOD, W_REENROLL_BACK),
    (2, "hold"): (CAN_PUBLISH_UNMERGED,),
    (2, "content"): (CAN_PUBLISH_UNMERGED, W_TOOL_REFUSES, CAN_PART),
    (2, "branches"): (CAN_PUBLISH_UNMERGED, W_TOOL_REFUSES),
    (2, "stale-tools"): (CAN_PUBLISH_UNMERGED, W_TOOL_REFUSES, CAN_PART),
    (2, "keys"): (CAN_PUBLISH_RECORD,),
    (2, "strand"): (CAN_PUBLISH_UNMERGED, CAN_PUBLISH_RECORD),
    (2, "ticket-revoke"): (CAN_KEEP_OUT,),
    (3, "hold"): (CAN_REPLAY,),
    (3, "ticket-revoke"): (CAN_KEPT_TICKET,),
    (5, "hold"): (CAN_SUSPEND, CAN_UNMERGED, CAN_PUBLISH_UNMERGED),
    (5, "content"): (CAN_UNMERGED, CAN_PUBLISH_UNMERGED),
    (5, "branches"): (CAN_UNMERGED, CAN_PUBLISH_UNMERGED),
    (5, "stale-tools"): (CAN_UNMERGED, CAN_PUBLISH_UNMERGED, W_TOOL_REFUSES),
    (5, "strand"): (CAN_STRAND, CAN_STRAND_GOOD, W_REENROLL_BACK, CAN_PUBLISH_RECORD),
}
CAN.update({(6, name): wit for (who, name), wit in list(CAN.items()) if who == 5})


# The full run widens the bounds where a search stays small. Sizes were measured: every
# run finishes inside max_states, in a few minutes at most.
GROW = {
    (1, "keys"): dict(T=3),
    (1, "all"): dict(T=2),
    (2, "hold-2-hosts"): dict(BR=2),
    (2, "hold-2-accounts"): dict(PS=4, PUB=4),
    (2, "content"): dict(PS=5),
    (2, "ticket-revoke"): dict(PS=4, PUB=4),
    (2, "keys"): dict(PS=4, T=3, PUB=4),
    (2, "all"): dict(PS=4),
    (3, "hold"): dict(PUB=4),
    (3, "hold-2-hosts"): dict(PS=4, PUB=4),
    (3, "hold-2-accounts"): dict(PS=4, PUB=4),
    (3, "content"): dict(PS=5, PUB=5, SER=5),
    (3, "ticket-quorum"): dict(PS=5, VER=4, PUB=4),
    (3, "admin-restored"): dict(PS=5, VER=4, PUB=4),
    (3, "snapshot-quorum"): dict(PS=5, VER=4, PUB=4),
    (3, "ticket-revoke"): dict(PUB=4, hosts=2),
    (3, "ticket-target"): dict(PS=3, T=2, PUB=4),
    (3, "keys"): dict(T=3, PUB=4),
}


def shaped(name: str, cfg: Cfg, attacker: int, solo: bool, quick: bool = True) -> Cfg:
    kw: dict = dict(attacker=attacker)
    if not quick:
        kw.update(GROW.get((attacker, name), {}))
    if attacker in (3, 6):
        kw.update(replay=True)
    if attacker == 1:
        # Whatever CI can publish, this attacker can build herself while her key is
        # listed. One honest build is kept; the worlds where bundle keys change keep all.
        if name == "keys":
            kw.update(poison=True)
        elif name != "hold":
            kw.update(PUB=2)
        if name == "branches" and quick:
            kw.update(BR=1)
    if solo:
        kw.update(SOLO)
        if cfg.init_standing == ():
            kw.update(init_standing=())
    return cfg.but(**kw)


L7 = 'stated limit L7 (C2 "Privileged snapshot"): "A signature authorises, wherever the file is"'
D6 = (
    'stated limit (brief D6): "a reinstatement that was signed earlier than the suspension, and that this host '
    'had not yet seen, does lift it. So does one signed on a branch that never reached main."'
)
BUILD_FORM = (
    'new: the promise says "only while main\'s snapshot has not changed since that one was signed", and the '
    'check (brief D14) says "At a build ... following `prev` from the snapshot being built reaches the '
    'published snapshot". A change that is merged and not yet built is not in that comparison.'
)
GAP_A = 'third draft, gap A: "Who signs what" says merge rights cannot deliver a never-merged signed file'


# The fourth drafts as they stood: hosts and enrolling compare numbers, no way out for a tool.
FOURTH = frozenset({"host_chain", "enroll_chain", "reset"})
COMBINED = ((5, "a1+a2"), (6, "a1+a2+a3"))
COMBINED_WORLDS = ("hold", "content", "branches", "stale-tools", "strand")
BITES = (
    "the candidate rule off: a host that compares numbers takes a snapshot signed on top of an older base "
    "that the attacker showed an admin"
)


def plan(quick: bool) -> list:
    sl = slices(quick)
    slq = slices(True)
    runs = []

    def rules_run(
        label: str, name: str, attacker: int, solo: bool = False, wit: tuple | None = None, grow: bool = True, **kw
    ):
        if attacker in (5, 6):
            # Two or three attackers in one hand make large worlds. They start from the
            # quick bounds of each world, and --quick lowers the serials as well.
            b = dict(BR=1) if name == "branches" else {}
            if quick:
                b.update(SER=3, PUB=3 if attacker == 6 else 2)
                if name == "content":
                    b.update(BR=1)
                if name == "strand":
                    b.update(EP=1)
            c = shaped(name, slq[name], attacker, solo, True).but(**b).but(**kw)
        else:
            c = shaped(name, sl[name], attacker, solo, quick or not grow).but(**kw)
        if wit is None:
            wit = () if kw else CAN.get((attacker, name), ())
        runs.append(Run("rules", "%s %s" % (label, name), c, rules_for(c), SLICE_WITNESSES[name] + wit))

    for attacker in (1, 2, 3):
        for name in sl:
            rules_run("a%d" % attacker, name, attacker)
    for name in ("hold", "ticket-revoke", "ticket-target", "ticket-hold", "keys", "all"):
        if quick and name in ("ticket-revoke", "keys"):
            continue  # the same sizes as with two admins; the full run has them
        rules_run("a1 one admin,", name, 1, solo=True)
    # The combined attackers: a bundle key and merge rights in one hand, and those two with
    # the publishing location (a hosted service). An admin signs on top of whatever
    # snapshot the attacker has put on the main branch.
    for attacker, label in COMBINED:
        for name in COMBINED_WORLDS:
            if quick and attacker == 6 and name not in ("content", "branches"):
                continue  # --quick keeps two small worlds for the three in one hand
            rules_run(label, name, attacker)
    # Another reading of merge rights: the checks on a proposed change cannot be skipped.
    # Then the promise holds as it is worded: MAIN_MOVED, BUILT_AFTER_MERGE and TOOLS_LIVE
    # are among the rules.
    for name in ("hold", "content", "branches", "keys", "stale-tools"):
        rules_run("a2 checks kept,", name, 2, gate=True)
    # The weakest tools: they remember nothing and sign on top of whatever base they get.
    for attacker, label in ((2, "a2"),) + COMBINED:
        if quick and attacker == 6:
            continue
        for name in ("content", "stale-tools", "strand"):
            if quick and attacker == 5 and name == "stale-tools":
                continue  # the same states as with a memory: replacing it does what a fetch does
            rules_run(label + " no tool memory,", name, attacker, off={"toolmem"})
    # The builder's lineage check off, the host's on: the rules about hosts still hold.
    # The attack run "off builder lineage" shows what the builder's check is still for.
    for attacker, label in ((2, "a2"), (5, "a1+a2")):
        for name in ("content", "stale-tools"):
            if quick and attacker == 5 and name == "stale-tools":
                continue
            rules_run(label + " builder check off,", name, attacker, off={"prev"}, grow=False)

    # Attacker 4: priya's security key is stolen. Mallory also has attacker 1's bundle key.
    forge = ("ticket", "snapshot", "record")
    c = Cfg(
        attacker=4, quorum=(2, 2, 2), forge=forge, authors="any", PUB=2,
        moves={"dir", "reinst", "stand", "branch", "merge"}, init_standing=(), PS=3, BR=1,
    )  # fmt: skip
    runs.append(Run("rules", "a4 quorums 2/2/2, snapshots", c, rules_for(c), (W_STANDING, W_HOLD, CAN_COSIGN)))
    c = Cfg(
        attacker=4, quorum=(2, 2, 2), forge=forge, tix_authors="any", PUB=2,
        moves={"approve", "dir", "reinst"}, init_standing=(), PS=2 if quick else 3, NTIX=1, T=1, TLEN=2,
    )  # fmt: skip
    runs.append(Run("rules", "a4 quorums 2/2/2, tickets", c, rules_for(c), (W_TICKET, W_HOLD)))
    c = Cfg(attacker=4, quorum=(2, 1, 1), forge=forge, moves={"dir", "reinst", "bump", "rmadmin"}, PS=3, VER=2, T=1)
    runs.append(Run("rules", "a4 quorums 2/1/1", c, rules_for(c), (W_STANDING, W_HOLD, CAN_ROOT_ALONE)))
    c = sl["all"].but(attacker=4, forge=forge, PUB=2)
    runs.append(Run("rules", "a4 quorums 2/1/1, all", c, rules_for(c), REQUIRED + (CAN_ROOT_ALONE,)))

    # Known attacks: one protection off, in a world that is also run with everything on.
    def attack(name: str, world: str, attacker: int, off, rule: str, **kw):
        off = {off} if isinstance(off, str) else set(off)
        c = shaped(world, sl[world], attacker, False, quick).but(off=off, **kw)
        runs.append(Run("attack", name, c, (rule,), (), rule, "same world as 'a%d %s'" % (attacker, world)))

    attack("off admins_head: quorum lowered", "ticket-quorum", 1, "bind", T_QUORUM)
    attack("off admins_head: admin restored", "admin-restored", 1, "bind", T_REVIVED)
    attack("off admins_head: snapshot", "snapshot-quorum", 1, "bind", SNAP_QUORUM)
    attack("off admins_head: old snapshot", "admin-restored", 1, "bind", SNAP_REVIVED)
    attack("off since: bundle key", "hold", 1, "since", HOLD)
    attack("off since: merge rights", "hold", 2, "since", HOLD)
    attack("off hold: bundle key", "hold", 1, "hold", HOLD)
    attack("off hold: merge rights", "hold", 2, "hold", HOLD)
    attack("off retired-key memory", "keys", 1, "keys", BUNDLE_KEY)
    # The fourth drafts' own protections. Three switches only show on a host that compares
    # numbers: a host that checks the chain cannot move to a snapshot that lacks a
    # revocation line, a removal or a fork's other side, whatever else is off.
    attack("off revocation memory", "ticket-revoke", 1, FOURTH | {"revmem"}, T_REVOKED)
    attack("off policy-fork rejection", "content", 1, FOURTH | {"fork"}, ONE_NUMBER)
    attack("off prev rule (D14): merge rights", "stale-tools", 2, FOURTH | {"prev"}, BACK_STANDING)
    attack("off prev rule (D14): what is built", "stale-tools", 2, "prev", PUB_LINE)
    attack("off tool memory (D3)", "content", 2, "mem", TOOL_LINE)
    attack("off fixed revocation life (D5)", "ticket-revoke", 2, "rfix", T_REVOKED, edit=True)
    # The candidate rule off, and nothing else: the tools keep their memory and the way
    # to replace it. Then with the weakest tools.
    wide = dict(stamp=True, PS=4, BR=2, CH=2)  # the bounds a trace needs, also under --quick
    for attacker, label in COMBINED:
        attack("off host chain, %s: account" % label, "content", attacker, "host_chain", GONE_ACCOUNT, **wide)
        attack("off host chain, %s: standing" % label, "content", attacker, "host_chain", GONE_STANDING, **wide)
        attack("off host chain, %s: key" % label, "content", attacker, "host_chain", GONE_KEY, **wide)
    attack("off host chain, no memory, a1+a2", "content", 5, {"host_chain", "toolmem"}, GONE_STANDING, **wide)
    attack("off host chain, a1: left a removal", "content", 1, "host_chain", GONE_STANDING, **wide)
    # The shortest traces above need the bundle key only: the removal was never merged.
    # In a world without branches every signing is on the main branch, so every removal
    # is one that the admins accepted. There a bundle key alone breaks nothing, and the
    # two in one hand do: the attacker shows an admin an older base.
    main_only = dict(stamp=True, PS=4, BR=2, moves=sl["content"].moves - {"branch", "merge"})
    for attacker, label in COMBINED:
        attack(
            "off host chain, %s: accepted removal" % label, "content", attacker, "host_chain", GONE_ACCOUNT,
            **main_only,
        )  # fmt: skip
    for attacker in (1,) if quick else (1, 2):
        c = shaped("content", sl["content"], attacker, False, quick).but(off={"host_chain"}, **main_only)
        runs.append(Run("rules", "off host chain, a%d alone, no branches" % attacker, c, rules_for(c) + GONE, ()))
    # What the builder's lineage check is still for, once hosts check the chain.
    attack("off builder lineage, a2: stranded", "content", 2, "prev", PUB_FOLLOW)
    # Not asked for: more switches, to show that more rules can fail.
    attack("extra, revocation life too short", "ticket-revoke", 1, "rlife", T_REVOKED, T=4, TLEN=2)
    attack("extra, off ticket window", "ticket-revoke", 1, "window", T_WINDOW)
    attack("extra, off ticket target", "ticket-target", 1, "target", T_TARGET)
    attack("extra, off ticket account", "ticket-hold", 1, "tacct", T_ACCOUNT)
    attack("extra, off ticket hold rule", "ticket-hold", 1, "theld", T_HELD)
    attack("extra, off serial check", "hold", 3, "serial", COUNTERS)

    # Limits and findings: every protection on, a rule stronger than what the rules give.
    def limit(name: str, world: str, attacker: int, rule: str, note: str, **kw):
        c = shaped(world, sl[world], attacker, False).but(**kw)
        runs.append(Run("limit", name, c, (rule,), (), rule, note))

    limit("limit a1: revoked account back", "content", 1, LIM_ACCOUNT, L7, **wide)
    limit("limit a1: standing entry back", "content", 1, LIM_STANDING, L7, **wide)
    limit("limit a1: removed key back", "content", 1, LIM_KEY, L7, **wide)
    limit("limit a1: hold, older signing", "hold", 1, HOLD_LATER, D6, **wide)
    limit("limit a0: hold, older signing", "hold", 0, HOLD_LATER, D6 + " No attacker is needed.", **wide)
    limit("limit a2: hold, older signing", "hold", 2, HOLD_LATER, D6, **wide)
    limit("limit a3: hold, older signing", "hold", 3, HOLD_LATER, D6, **wide)
    limit("finding a2: built, main had moved", "content", 2, MAIN_MOVED, BUILD_FORM, **wide)
    limit("finding a2: record, main had moved", "keys", 2, MAIN_MOVED, BUILD_FORM)
    limit(
        "finding a2: merged, never built", "content", 2, BUILT_AFTER_MERGE,
        "the table says merge rights do not include withholding. A merged change that is not built yet can "
        "be taken off the main branch again; the builder then publishes the old snapshot in a fresh bundle "
        "('If the snapshot equals the base ref's ... there is nothing to follow').", **wide,
    )  # fmt: skip

    # A tool shut out of what is published: for good, or until its memory is replaced.
    def recover(name: str, attacker: int, expect: str, note: str, **kw):
        c = shaped("stale-tools", sl["stale-tools"], attacker, False).but(**kw)
        runs.append(Run("recover", name, c, (), (), expect, note))

    recover(
        "a2: shut out, memory replaced", 2, RECOVERS,
        'C2 "Where trust starts": "A person can replace the memory by hand with an anchor that came from '
        'outside the policy directory: the builder\'s anchor, or another admin."',
    )
    recover(
        "a2 no tool memory: displaced", 2, RECOVERS, "tools that remember nothing sign on top of any base",
        off={"toolmem"},
    )
    recover(
        "fourth draft, a2: shut out for good", 2, NEVER,
        "brief D3: 'There is no recovery command'. Nothing signed after the last move is ever published.",
        off=FOURTH,
    )

    # Enrolling again, with two admins whose tools have seen different states. The world
    # "strand" enrolls by the chain, the default, for every attacker. Here a host that
    # enrolls goes by the anchor's number, as the fourth drafts say. That holds for each
    # attacker alone, and fails for two in one hand.
    enrolling = sl["stale-tools"].moves | {"enroll"}
    for attacker in (1, 2, 3):
        rules_run(
            "a%d enrolling by number," % attacker, "stale-tools", attacker, wit=(W_ENROLLED,), moves=enrolling,
            off={"enroll_chain"},
        )  # fmt: skip
    # No branches here: the attacker's own moves of the main branch make the second line.
    small = dict(moves={"stand", "bump", "enroll"}, BR=2, SER=2, PUB=1)
    for attacker, label in COMBINED:
        limit(
            "finding %s: enrolled by number" % label, "stale-tools", attacker, ENROLL_KEEPS,
            'new. C2 "Where trust starts", rule 4: "A snapshot with a higher number is accepted on its own '
            'signatures." A host that accepted a removal is enrolled again with an anchor that has the removal '
            "in its history. Its first bundle carries a snapshot numbered above the anchor's, which an admin "
            "signed earlier, before the attacker set the main branch back.",
            off={"enroll_chain"}, **small,
        )  # fmt: skip
    # By the chain, the default, the same world holds for two and three in one hand.
    for attacker, label in COMBINED:
        if not quick:  # large: the full run has them
            rules_run(label + " enrolling,", "stale-tools", attacker, wit=(W_ENROLLED,), **small)

    # The fourth drafts as they stood (hosts compare numbers, nothing replaces a tool's
    # memory), for comparison: what the candidate rule answers.
    def fourth(name: str, world: str, attacker: int, wit: tuple):
        c = shaped(world, sl[world], attacker, False, quick).but(off=FOURTH)
        runs.append(Run("rules", name, c, rules_for(c), SLICE_WITNESSES[world] + wit))

    fourth("fourth draft, a1 strand", "strand", 1, (CAN_UNMERGED, CAN_STRAND, CAN_STRAND_RECORD, W_SECOND_BUMP))
    fourth("fourth draft, a1 content", "content", 1, ())
    fourth("fourth draft, a2 content", "content", 2, (CAN_PUBLISH_UNMERGED, W_TOOL_REFUSES, CAN_PART))
    fourth("fourth draft, a2 stale-tools", "stale-tools", 2, (CAN_PUBLISH_UNMERGED, W_TOOL_REFUSES, CAN_PART))
    limit(
        "fourth draft, a1: off abandoned", "content", 1, HOST_LINE,
        L7 + '; the remedy there: "bump the main branch until its number is above an abandoned snapshot\'s"',
        off=FOURTH, **wide,
    )  # fmt: skip
    limit(
        "fourth draft, a2: tools shut out", "stale-tools", 2, TOOLS_LIVE,
        "brief D3 says 'A base ref whose snapshot is behind the remembered one, has the same number and "
        "another hash, or is not a successor of it, is refused' and 'There is no recovery command'. Once a "
        "never-merged snapshot is built over a main-branch snapshot that every admin's tool has verified, no "
        "tool signs anything that can be built.", off=FOURTH,
    )  # fmt: skip
    limit(
        "fourth draft, a1+a2: past a removal", "content", 5, MAIN_FORWARD,
        "one hand holds a bundle key and merge rights. A tool remembers the base ref it signed from, not what "
        "it signed (brief D3: 'Nothing on any other branch is remembered'), so the main branch can be set "
        "back under the admin who signed the removal.", off=FOURTH, **wide,
    )  # fmt: skip

    # The third drafts, for comparison: what D14 answers.
    old = dict(draft=3, stamp=True, PS=4, BR=2)
    limit("third draft, a2: account back", "hold", 2, BACK_ACCOUNT, GAP_A, **old)
    limit("third draft, a2: standing back", "content", 2, BACK_STANDING, GAP_A, **old)
    limit("third draft, a2: key back", "content", 2, BACK_KEY, GAP_A, **old)
    limit("third draft, a2: what is built", "content", 2, PUB_LINE, GAP_A, **old)
    limit("third draft, a2: record built", "strand", 2, PUB_REC, GAP_A + ", and the same for an admins record", **old)
    limit(
        "third draft, a0: chain on a branch", "content", 0, MAIN_LINE,
        "third draft: honest admins merge a branch that carries two snapshots of its own. In draft 4 a branch "
        "carries one, and this is a rule that holds wherever nobody has merge rights.", **old,
    )  # fmt: skip
    limit(
        "third draft, a1: old content back", "content", 1, MAIN_FORWARD,
        "third draft: a branch could carry a chain of its own, so an old branch could be numbered above the "
        "main branch. In draft 4 this is a rule that holds for a1.", **old,
    )  # fmt: skip
    return runs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quick", action="store_true", help="smaller bounds, under two minutes")
    ap.add_argument("--list", action="store_true", help="print every run with its bounds and stop")
    ap.add_argument("--only", default="", help="run only the runs whose name contains this text")
    ap.add_argument("--trace", action="store_true", help="print the trace of everything found")
    ap.add_argument("--witnesses", action="store_true", help="print a shortest trace to every witness")
    ap.add_argument("--jobs", type=int, default=8, help="processes to use at once (at most 8)")
    args = ap.parse_args(argv)
    runs = [r for r in plan(args.quick) if args.only in r.name]
    if args.list:
        for r in runs:
            print("%-6s %-34s %s" % (r.kind, r.name, bounds(r.cfg)))
            if r.note:
                print("       %s" % r.note)
        return 0
    jobs = max(1, min(8, args.jobs))
    started = time.time()
    results = []
    if jobs == 1 or len(runs) == 1:
        for r in runs:
            results.append(execute(r))
            print(summary_line(results[-1]), flush=True)
    else:
        import multiprocessing

        ctx = multiprocessing.get_context("fork")
        with ctx.Pool(jobs, maxtasksperchild=1) as pool:
            pending = [pool.apply_async(execute, (r,)) for r in runs]
            for p in pending:
                results.append(p.get())
                print(summary_line(results[-1]), flush=True)
    if args.trace:
        for r in results:
            for n, (length, labels, last) in r["broken"].items():
                print("\n%s: %s (%d moves)" % (r["name"], n, length))
                if r["note"]:
                    print("  [%s]" % r["note"])
                for i, lab in enumerate(labels, 1):
                    print("  %d. %s" % (i, lab))
                print("  then: " + last)
                if r["kind"] == "recover":
                    if RECOVERS in r["witnessed"]:
                        length, labels, last = r["witnessed"][RECOVERS]
                        print("  from there, %s (%d moves)" % (RECOVERS[11:], length))
                        for i, lab in enumerate(labels, 1):
                            print("  %d. %s" % (i, lab))
                        print("  then: " + last)
                    else:
                        print("  from there: %s" % NEVER[11:])
    if args.witnesses:
        for r in results:
            if r["kind"] == "recover":
                continue
            for n, (length, labels, last) in r["witnessed"].items():
                print("\n%s: reached, %s (%d moves)" % (r["name"], n, length))
                for i, lab in enumerate(labels, 1):
                    print("  %d. %s" % (i, lab))
                print("  then: " + last)
    bad = [r for r in results if not r["ok"]]
    print(
        "\n%d runs in %.0fs: %d ok, %d failed" % (len(results), time.time() - started, len(results) - len(bad), len(bad))
    )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
