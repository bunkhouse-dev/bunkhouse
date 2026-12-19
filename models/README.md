# Models

Small executable models of the rules in the contracts, searched exhaustively within
stated bounds. They are how the state rules of the contracts are checked: a model
either finds a shortest sequence of moves that breaks a rule, or reports that none
exists within its bounds. Where a contract and a model disagree, the model is run
again against the text, and whichever is wrong is corrected.

No dependencies beyond Python 3. Nothing here is product code.

| File | What it covers |
| :-- | :-- |
| `mc.py` | The checker: a breadth-first search over states, with rules that must always hold, rules about single moves, and witnesses that must be reachable. It returns the shortest trace to a broken rule. `python3 models/mc.py` runs its self-test |
| `secrets.py` | Who can end up reading which secret value: generations, reader groups, branches, the three attackers |
| `timeline.py` | A host over time: commits, crashes and restarts, tickets and windows, teardown records, a wrong clock and the clock fault, and a revoked ticket across new admins records |
| `authority.py`, `authority_model.py` | Who can make an admin account active: the admins chain, quorums, snapshots on and off the accepted policy, tickets, holds, bundle keys, hosts that check the snapshot chain, the signing tools and their memory, and six attackers: a bundle key (a1), write access to the policy directory (a2), the publishing location (a3), one admin's key (a4), and a1+a2 and a1+a2+a3 in one hand (a hosted service) |

## Running

```
nice -n 10 python3 models/secrets.py --quick      # about 10 seconds
nice -n 10 python3 models/timeline.py --quick     # about 90 seconds
nice -n 10 python3 models/authority.py --quick    # about 100 seconds
```

Without `--quick` the bounds are larger: about 2, 6 and 12 minutes on 8 processes.
`--trace` prints the moves of each finding, `--only <text>` selects runs, `--list`
prints the bounds of each run, and `--jobs N` sets the number of processes.

`timeline.py` has three more flags. Two of them check an earlier text instead of the
contracts as they stand. `--draft3` checks the third draft of C2, to reproduce findings
2 and 3 below (about 45 seconds with `--quick`, 8 minutes without). `--eight-days`
checks the earlier rule for revocations, a fixed life of 8 days, to reproduce finding
6 (about 15 seconds, 15 runs of the revocation model only). `--show <text>` prints the
trace of every witness whose name contains the text.

`timeline.py` exits with status 0 when every rule holds, every witness and every
stated limit is reached, and every known attack is found. That is its result for the
contracts as they stand. It exits with status 1 if a rule breaks with every protection
on, if a witness or a limit is not reached, or if a known attack is not found. With
`--draft3` or `--eight-days` it exits with status 1 by design.

`secrets.py` exits with status 1 by design: it demonstrates the gap listed below, which
is in the third drafts of the contracts. `secrets.py`, `timeline.py --draft3` and
`timeline.py --eight-days` print "RESULT: nothing unexpected" when everything else is
as expected.

## How a model earns trust

A model that finds nothing may simply be too small or too kind. Each model therefore
has to pass two tests of its own:

- **Known attacks come back.** Each protection can be switched off, and the model must
  then find the attack that protection exists to stop.
- **Witnesses are reached.** Ordinary good outcomes (a person logs in, a ticket is
  honoured, a secret is delivered) must be reachable, so that a rule cannot hold only
  because nothing ever happens.

## What they found in the third drafts

1. **A secret's generation does not pin down its scope.** Two signed branches can use
   the same generation for different readers, and a file written root-only is then
   delivered to a reader group. Also found by the third outside review (finding 3).
2. **The record of when an admin account's sources end goes stale at a commit.** If
   the agent stops between committing a bundle and reconciling, a session can survive
   from one ticket into the next. Closed by the commit (C3, "At the commit", item 4):
   in the same atomic step, an account whose recorded sources have ended gets an owed
   teardown and the record is rewritten. Rules A1, A2 and B of `timeline.py` hold, and
   break again when that step is switched off.
3. **With the wall clock behind the time floor, `now` lags by the agent's downtime,**
   and a grant is made after its window. Closed by C3, "Time": no clock moves the
   floor, and a wall clock more than 600 seconds behind it is a clock fault, in which
   the agent adds nothing and withdraws every sudo rule, key and local group
   membership it wrote. Rules K, KL, K2, FL and FE hold: nothing with a deadline is
   left in a fault, and a fault seen with a right clock ends by itself.
4. **Someone with merge rights can bring back what admins removed,** by merging an
   older signed branch whose snapshot has a higher number. The release check compared
   numbers only.
5. **A reinstatement signed before a removal ends the hold for that removal.** This
   happens with no attacker at all.
6. **A revocation with a fixed life of 8 days leaked three ways.** This rule came after
   the third drafts. Someone with a bundle key who kept a copy of the ticket could
   present it again after a ticket dated far ahead, or after a revocation signed on a
   laptop more than a day slow. After either, someone with write access could add the
   ticket's file again once its line had gone, and the honest builder published it.
   Replaced by C1, "`approvals/`", and C2, "Approval ticket": a revocation lasts as
   long as the admins record its ticket names, and no clock is involved. Rules R, R2
   and RB of `timeline.py` hold, and `--eight-days` reproduces the leaks.

The contracts as they stand answer all six.

`timeline.py` also turned two orders round, and each then breaks a rule: sessions ended
before the withdrawal, and a record cleared after the thing is removed. C3 fixes both
("Order within a reconcile").

## What `timeline.py` shows for the contracts as they stand

Every rule holds. A stated limit is a witness that must be reached, and is printed
with its shortest trace. The limits it reaches, by their number in
`docs/contracts/security-model.md`:

- **L33.** A clock that is behind by X honours every window X longer. Up to 300
  seconds behind, the newest bundle is still applied at once.
- **L34.** A clock held back stops time on the host. More than 300 seconds behind, every
  fresh bundle is refused, and a clock stepped back 300 seconds at a time is never a
  clock fault: a removal stays unapplied for the whole run.
- **L36.** A key or a sudo rule works past its deadline while the wall clock is behind.
- **L37.** A floor that is ahead of the true time withholds a grant inside its true
  window. After a bundle dated far ahead, the clock fault ends by itself when true time
  is within 600 seconds of that date.
- **L38.** A key still works after a commit took it away, while the agent is stopped.

More results:

- A reboot in take-away mode puts back a secret that was in place, and breaks no rule.
  Writing nothing at all breaks none either.
- The rule that take-away mode moves no deadline later holds with or without its
  bullet in C3: under a stale checkpoint every deadline has passed, and in a clock
  fault everything with a deadline is withdrawn.
- A host that accepted a revocation never honours the ticket again. This holds with a
  bundle key, write access, a kept copy, a snapshot signed against C1, tickets and
  admins records dated ahead and a wrong wall clock all at once, and also with no time
  floor at all.
- After a new admins record empties `approvals/revoked`, a ticket file that is added
  again is left out by the builder and dropped by hosts, because the ticket names the
  earlier record. That one check carries the rule: switched off, a revoked ticket is
  honoured in 3 moves.
- A host refuses a bundle under an earlier admins record than the one it holds.
  Switched off, a revoked ticket is honoured again in 5 moves.
- The host's memory of a revocation is needed only against a snapshot that admins
  signed against C1 under the same admins record. Enrolling the host again loses that
  memory: after such a snapshot it honours the ticket again, in 4 moves.
- A line, and the host's memory of it, live until the next admins record.
- An operator command that resets the floor would let a ticket be honoured after its
  `expires_at`.

## What `authority.py` shows for hosts that check the snapshot chain

The contracts as they stand have hosts compare snapshot numbers only. The owner chose
instead that machines check the snapshot chain themselves. `authority.py` models that
rule, with each part behind a switch, and the fourth drafts as they stood for
comparison. Its default reading:

- **H1.** A host takes only the snapshot it holds, or one signed on top of it through
  a run of `prev` links that the bundle carries.
- **H2.** A host that enrolls takes only its anchor's snapshot, or one signed on top of
  it.
- **H3b.** A tool remembers the newest snapshot of the accepted policy it has
  verified, and refuses a base that is not that one or built on it. A person can
  replace the memory by hand with the builder's anchor. H3a, tools with no memory at
  all, is run as well.
- **H4.** The builder's lineage check is unchanged.

What it shows:

- **Removed stays removed** for every attacker, a1+a2 and a1+a2+a3 included, under H3b
  and under H3a: an account, a standing entry or a key that a host accepted the
  removal of works there again only through a snapshot, built on that removal, in
  which admins put it back. With H1 off, a1+a2 brings back an accepted removal in 6
  moves: priya deletes `sarah-admin`, mallory delivers that, sets the accepted policy
  back to the snapshot before it, priya bumps twice on top, and mallory delivers the
  higher number.
- **H2 must follow the chain.** Going by the anchor's number, as the fourth drafts
  say, holds for a1, a2 and a3 alone and fails for a1+a2 in 7 moves: a host that
  accepted a removal is enrolled again with an anchor that has the removal in its
  history, and mallory hands it a snapshot with a higher number that an admin signed
  before she set the accepted policy back.
- **No lock-out.** Write access can still part every tool's memory from what is
  published (6 moves). Replacing the memory by hand gets a new signing published 3
  moves later; in the fourth drafts nothing signed is ever published again. The
  replacement gives no attacker anything on a host.
- **Stranded hosts.** A host given a never-accepted snapshot refuses the accepted
  line, also two numbers ahead (6 moves), so bumps no longer bring it back. Enrolling
  it again with the newest anchor does. With an older anchor, from a tool that is
  behind, a bundle key can put the host on an abandoned line again.
- **The builder's check** now carries no safety rule, only progress: with it off, a2
  alone gets a line published that every host refuses (7 moves).
- **Finding 1 of the fourth drafts still holds:** a never-accepted snapshot is
  published only while the *published* snapshot has not changed, not the accepted
  one: a2 replaces an accepted change that is not built yet (4 moves). Hosts then
  never take the displaced snapshot, the builder never publishes it, and admins sign
  the change again. a2 gains a delay only.
- Honest flows work: a host that missed two snapshots catches up in one bundle, two
  changes at once, a change signed twice, a new admins record, enrolling.

`authority.py` exits with status 0 when every rule holds, every witness is reached and
every known attack, limit and finding is found, and with status 1 otherwise.

## Limits

- Every result is within bounds: a few people, one or two hosts, a handful of
  serials. A rule that holds here is not proved in general.
- The models cover state rules. They say nothing about what Linux does (that is what
  the spikes are for) or about cryptography, parsing and encodings (test vectors).
- `secrets.py` has the same name as a module of Python's standard library. A new
  script in this directory that imports that module, directly or through another
  library, would get this file instead. `authority.py` works around it.
