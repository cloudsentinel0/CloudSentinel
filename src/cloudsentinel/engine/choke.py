"""Steps that every way needs. Take one away, and the target is out of reach."""

from .discover import Found, Step
from .rank import rank, route
from .rules import Fact
from .ways import leading_to


def choke_points(found: Found, target: Fact) -> list[Step]:
    """What every way needs is also in the best one, so only its steps are tried. Ways we don't show count too."""
    steps = leading_to(found.steps, target)
    best = rank(steps, found.start)
    if target not in best:
        return []
    return [s for s in route(best, target) if target not in rank(steps, found.start, {s.move()})]
