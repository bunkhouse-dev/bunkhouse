"""A small explicit-state model checker.

It explores every state a model can reach, breadth first, and checks each one. Because
the search is breadth first, the first trace it finds for a broken rule is a shortest
one. Standard library only.

A model is three things:

- ``init``: the starting states (hashable values, normally a NamedTuple).
- ``step(state)``: every move that is possible from ``state``, as ``(label, new_state)``
  pairs. ``label`` is a short string that names the move, for the trace.
- rules about states. An *invariant* must hold in every reachable state. A *step rule*
  must hold for every move. A *witness* is a state we expect to be reachable; it shows
  that the model is not passing its invariants by never doing anything.

Run ``python3 models/mc.py`` for a self-test.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Hashable, Iterable


@dataclass
class Trace:
    """A path from a starting state: the states, and the label of each move."""

    states: list
    labels: list

    def show(self, render: Callable[[object], str] = repr) -> str:
        out = ["  start: " + render(self.states[0])]
        for label, state in zip(self.labels, self.states[1:]):
            out.append(f"  -> {label}")
            out.append("     " + render(state))
        return "\n".join(out)


@dataclass
class Result:
    states: int = 0
    moves: int = 0
    depth: int = 0
    seconds: float = 0.0
    complete: bool = True  # False when the search stopped at max_states
    broken: dict = field(default_factory=dict)  # rule name -> Trace
    witnessed: dict = field(default_factory=dict)  # witness name -> Trace
    missing_witnesses: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.complete and not self.broken and not self.missing_witnesses

    def summary(self) -> str:
        head = (
            f"{self.states:,} states, {self.moves:,} moves, depth {self.depth}, "
            f"{self.seconds:.1f}s, {'complete' if self.complete else 'STOPPED EARLY'}"
        )
        lines = [head]
        for name in self.broken:
            lines.append(f"  BROKEN: {name} ({len(self.broken[name].labels)} moves)")
        for name in self.missing_witnesses:
            lines.append(f"  NEVER REACHED: {name}")
        if self.ok:
            lines.append("  every rule held, and every witness was reached")
        return "\n".join(lines)


def check(
    init: Iterable[Hashable],
    step: Callable[[Hashable], Iterable[tuple]],
    invariants: dict | None = None,
    step_rules: dict | None = None,
    witnesses: dict | None = None,
    max_states: int | None = None,
    stop_at_first: bool = False,
    progress_every: int = 0,
) -> Result:
    """Explore every reachable state and check the rules.

    invariants: name -> fn(state) -> bool, must be True in every reachable state.
    step_rules: name -> fn(before, label, after) -> bool, must be True for every move.
    witnesses:  name -> fn(state) -> bool, expected True in at least one state.

    One shortest trace is kept for each broken rule and each witness. A state that
    breaks an invariant is still explored further, so that other rules get their own
    traces, unless stop_at_first is set.
    """
    invariants = invariants or {}
    step_rules = step_rules or {}
    witnesses = witnesses or {}
    res = Result()
    started = time.time()

    parent: dict = {}  # state -> (previous state, label), None for a starting state
    depth_of: dict = {}
    queue: deque = deque()

    def trace_to(state, extra=None) -> Trace:
        states, labels = [state], []
        while parent[states[-1]] is not None:
            prev, label = parent[states[-1]]
            states.append(prev)
            labels.append(label)
        states.reverse()
        labels.reverse()
        if extra is not None:
            labels.append(extra[0])
            states.append(extra[1])
        return Trace(states, labels)

    def look_at(state) -> None:
        for name, rule in invariants.items():
            if name not in res.broken and not rule(state):
                res.broken[name] = trace_to(state)
        for name, pred in witnesses.items():
            if name not in res.witnessed and pred(state):
                res.witnessed[name] = trace_to(state)

    for s in init:
        if s not in parent:
            parent[s] = None
            depth_of[s] = 0
            queue.append(s)
            look_at(s)

    while queue:
        if stop_at_first and res.broken:
            break
        if max_states is not None and len(parent) >= max_states:
            res.complete = False
            break
        state = queue.popleft()
        d = depth_of[state]
        for label, nxt in step(state):
            res.moves += 1
            for name, rule in step_rules.items():
                if name not in res.broken and not rule(state, label, nxt):
                    res.broken[name] = trace_to(state, extra=(label, nxt))
            if nxt not in parent:
                parent[nxt] = (state, label)
                depth_of[nxt] = d + 1
                res.depth = max(res.depth, d + 1)
                queue.append(nxt)
                look_at(nxt)
                if progress_every and len(parent) % progress_every == 0:
                    print(
                        f"    ... {len(parent):,} states, depth {d + 1}, "
                        f"{time.time() - started:.0f}s",
                        flush=True,
                    )

    res.states = len(parent)
    res.seconds = time.time() - started
    if res.complete and not (stop_at_first and res.broken):
        res.missing_witnesses = [n for n in witnesses if n not in res.witnessed]
    return res


def _self_test() -> None:
    # A counter that may add 1 or 2 and must stay below 5.
    def step(x):
        if x < 6:
            yield ("add 1", x + 1)
            yield ("add 2", x + 2)

    r = check(
        [0],
        step,
        invariants={"below 5": lambda x: x < 5},
        step_rules={"never jumps by 2 from 3": lambda a, label, b: not (a == 3 and b == 5)},
        witnesses={"reaches 4": lambda x: x == 4, "reaches 99": lambda x: x == 99},
    )
    assert r.broken["below 5"].labels == ["add 1", "add 2", "add 2"] or len(
        r.broken["below 5"].labels
    ) == 3, r.broken["below 5"].labels
    assert r.broken["never jumps by 2 from 3"].states[-2:] == [3, 5]
    assert "reaches 4" in r.witnessed and r.missing_witnesses == ["reaches 99"]
    assert not r.ok
    print(r.summary())
    print(r.broken["below 5"].show())
    print("self-test passed")


if __name__ == "__main__":
    _self_test()
