"""Names for paths and findings that stay the same from scan to scan.

Ports, addresses and doors are in none of them. They are evidence: closing one of three ports changes a path, it
doesn't make an old one go and a new one come.
"""

import hashlib
import json
from collections.abc import Callable, Iterable

from .discover import Step
from .rules import Fact

LENGTH = 16
Stable = Callable[[str], str]  # the real ID -> the one that survives a replacement


def pair_key(start: str, target: Fact, stable: Stable) -> str:
    """Is this reachable at all? Reading and writing a bucket are two."""
    return _key([[start, *_fact(target, stable)]])


def path_key(steps: Iterable[Step], stable: Stable) -> str:
    """The same path in the next scan. Which thing in the middle was used doesn't change it."""
    return _key([[s.rule.id, *(_fact(f, stable) for f in (*sorted(s.before), s.fact))] for s in steps])


def variant_key(steps: Iterable[Step]) -> str:
    """One exact way, now."""
    return _key([[s.rule.id, *sorted(s.env.items())] for s in steps])


def finding_key(kind: str, stable_id: str) -> str:
    return _key([[kind, stable_id]])


def _fact(fact: Fact, stable: Stable) -> list[str]:
    return [fact.name, *map(stable, fact.args)]


def _key(lines: Iterable[object]) -> str:
    text = "\n".join(json.dumps(line, ensure_ascii=False) for line in lines)
    return hashlib.sha256(text.encode()).hexdigest()[:LENGTH]
