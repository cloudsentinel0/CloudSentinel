"""How sure a way is, and whether it counts as a path."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Literal

from cloudsentinel.answers import Missing

from .discover import Step


@dataclass(frozen=True, slots=True)
class Status:
    word: Literal["confirmed", "possible"]
    gaps: tuple[Missing, ...]  # what we couldn't read about this way
    account_gaps: tuple[Missing, ...]  # the same gap everywhere. It never makes one way "possible"
    assumptions: tuple[str, ...]  # what AWS can never show


def status(steps: Iterable[Step]) -> Status:
    steps = list(steps)
    missing = dict.fromkeys(m for s in steps for m in s.missing)
    gaps = tuple(m for m in missing if m.scope != "account")
    return Status(
        "possible" if gaps else "confirmed",
        gaps,
        tuple(m for m in missing if m.scope == "account"),
        tuple(s.rule.assumes.format(**s.env) for s in steps if s.rule.assumes),
    )


def is_path(steps: Iterable[Step]) -> bool:
    """An open door alone is a finding. A path ends with something proven."""
    steps = list(steps)
    return bool(steps) and not steps[-1].rule.assumes


def at_most(assumed: int) -> Callable[[Iterable[Step]], bool]:
    """For `ways(keep=...)`: counted on the finished list, because the cost counts a shared step twice."""
    return lambda steps: sum(bool(s.rule.assumes) for s in steps) <= assumed
