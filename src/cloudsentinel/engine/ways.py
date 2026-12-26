"""The different ways to one target."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from heapq import heappop, heappush

from .discover import Cost, Found, Move, Step
from .rank import rank, route, total
from .rules import Fact

Way = tuple[Step, ...]


@dataclass(frozen=True, slots=True)
class Ways:
    shown: tuple[Way, ...]  # best first
    more: bool  # we stopped at a limit, so there may be others
    left_out: int  # ways that `keep` didn't want


def leading_to(steps: Iterable[Step], target: Fact) -> list[Step]:
    """Only steps that can be on a way to the target. The others cost time and change nothing."""
    gains: dict[Fact, list[Step]] = {}
    for step in steps:
        gains.setdefault(step.fact, []).append(step)
    useful, todo, seen = set[int](), [target], {target}
    while todo:
        for step in gains.get(todo.pop(), []):
            useful.add(id(step))
            for fact in step.before:
                if fact not in seen:
                    seen.add(fact)
                    todo.append(fact)
    return [s for s in steps if id(s) in useful]


def ways(
    found: Found,
    target: Fact,
    *,
    limit: int = 25,
    tries: int = 500,
    keep: Callable[[Iterable[Step]], bool] = lambda _: True,
) -> Ways:
    """Takes the best way, leaves out one of its steps, looks again, and so on. Only ways that `keep` wants count.

    What led to a new way is followed first, the cheapest of them before the others. Going round in plain order
    needs a thousand tries for the eleventh way.
    """
    steps = leading_to(found.steps, target)
    shown: list[Way] = []
    left_out = 0
    known: set[frozenset[Move]] = set()
    tried: set[frozenset[Move]] = set()
    todo: list[tuple[bool, Cost, int, frozenset[Move], Way]] = []

    def look(banned: frozenset[Move]) -> bool:
        """The best way without these. False if there is one more than we show."""
        nonlocal left_out
        tried.add(banned)
        best = rank(steps, found.start, banned)
        if target not in best:
            return True
        way = tuple(route(best, target))
        moves = frozenset(s.move() for s in way)
        old = moves in known
        heappush(todo, (old, total(way), len(tried), banned, way))
        if old:
            return True
        known.add(moves)
        if not keep(way):
            left_out += 1
        elif len(shown) == limit:
            return False
        else:
            shown.append(way)
        return True

    def result(more: bool) -> Ways:
        return Ways(tuple(sorted(shown, key=lambda w: (total(w), [s.key() for s in w]))), more, left_out)

    look(frozenset())
    while todo:
        *_, banned, way = heappop(todo)
        for step in way:
            without = banned | {step.move()}
            if without in tried:
                continue
            if len(tried) >= tries or not look(without):
                return result(more=True)
    return result(more=False)


def others(found: Found, step: Step) -> list[Step]:
    """The same move with other things: "the same works with function 2"."""
    return [s for s in found.steps if s.move() == step.move() and s.key() != step.key()]
