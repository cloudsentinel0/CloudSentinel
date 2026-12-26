"""The best proof of every fact.

This is Dijkstra's shortest path, extended to steps that need several things at once (Knuth, 1977). A proof is only
built from facts that were finished earlier, so nothing can prove itself.
"""

import heapq
from collections.abc import Container, Iterable, Mapping
from typing import NamedTuple

from .discover import Cost, Move, Step
from .rules import Fact

NOTHING: Cost = (0, 0, 0, 0)


class Best(NamedTuple):
    cost: Cost
    step: Step | None  # None: the attacker has it from the start


def add(*costs: Cost) -> Cost:
    """What we don't know counts most, then assumptions, then damage, then length."""
    a, b, c, d = zip(*costs, strict=True) if costs else ((), (), (), ())
    return sum(a), sum(b), sum(c), sum(d)


def rank(
    steps: Iterable[Step], start: Iterable[Fact], banned: Container[Move] = frozenset()
) -> dict[Fact, Best]:
    """`banned` holds moves. Of one move the cheapest step wins. At equal cost the names decide, never the order."""
    waiting: list[int] = []
    users: dict[Fact, list[tuple[int, Step]]] = {}
    for step in steps:
        if step.move() in banned:
            continue
        uses = set(step.before)
        for fact in uses:
            users.setdefault(fact, []).append((len(waiting), step))
        waiting.append(len(uses))
    # Cost, then the names of the step, then a number, so that two steps are never compared themselves
    heap: list[tuple[Cost, tuple[object, ...], int, Fact, Step | None]] = [
        (NOTHING, (), -1, fact, None) for fact in sorted(set(start))
    ]
    best: dict[Fact, Best] = {}
    while heap:
        cost, _, _, fact, last = heapq.heappop(heap)
        if fact in best:
            continue
        best[fact] = Best(cost, last)
        for n, step in users.get(fact, []):
            waiting[n] -= 1
            if waiting[n] == 0:
                total = add(step.cost(), *(best[b].cost for b in set(step.before)))
                heapq.heappush(heap, (total, step.key(), n, step.fact, step))
    return best


def route(best: Mapping[Fact, Best], target: Fact) -> list[Step]:
    """The best proof as a list, in order. A step used twice is listed once."""
    out: list[Step] = []
    done: set[Fact] = set()
    todo = [(target, False)]
    while todo:  # no recursion: a way may be longer than Python's limit
        fact, ready = todo.pop()
        step = best[fact].step
        if ready and step:
            out.append(step)
        elif fact not in done:
            done.add(fact)
            if step:
                todo.append((fact, True))
                todo += [(b, False) for b in reversed(step.before)]
    return out


def total(steps: Iterable[Step]) -> Cost:
    return add(NOTHING, *(s.cost() for s in steps))
