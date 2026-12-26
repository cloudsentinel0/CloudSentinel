"""What somebody gets to from one fact alone, with the steps that were found already."""

from collections import deque
from collections.abc import Iterable

from .discover import Found, Step, Stop
from .rules import FACTS, Fact


class Onward:
    """Made once for all servers. Then each answer costs only what it finds, not the whole account."""

    def __init__(self, found: Found) -> None:
        self._users: dict[Fact, list[int]] = {}
        self._steps = found.steps
        for n, step in enumerate(found.steps):
            for fact in set(step.before):
                self._users.setdefault(fact, []).append(n)
        self._ends: dict[Fact, list[tuple[frozenset[Fact], Stop]]] = {}
        for stop in found.open_ends:
            needed = frozenset(_facts(stop))
            for fact in needed:
                self._ends.setdefault(fact, []).append((needed, stop))

    def gained(self, start: Fact) -> dict[Fact, tuple[Step, ...]]:
        """Every fact, with the steps that give it."""
        left: dict[int, set[Fact]] = {}
        gives: dict[Fact, list[Step]] = {}
        todo, seen = deque([start]), {start}
        while todo:
            fact = todo.popleft()
            for n in self._users.get(fact, []):
                step = self._steps[n]
                left.setdefault(n, set(step.before)).discard(fact)
                if left[n]:
                    continue
                gives.setdefault(step.fact, []).append(step)
                if step.fact not in seen:
                    seen.add(step.fact)
                    todo.append(step.fact)
        return {fact: tuple(steps) for fact, steps in gives.items()}

    def lost(self, facts: Iterable[Fact]) -> list[Stop]:
        """Where the trail ends, for somebody who has these facts."""
        have = set(facts)
        ends = {id(stop): stop for f in have for needed, stop in self._ends.get(f, []) if needed <= have}
        return list(ends.values())


def _facts(stop: Stop) -> Iterable[Fact]:
    """What the attacker had when it ended, as far as it was known by then."""
    for need in stop.rule.needs:
        if need.name in FACTS and need.variables <= stop.env.keys():
            yield Fact(need.name, need.filled(stop.env))
