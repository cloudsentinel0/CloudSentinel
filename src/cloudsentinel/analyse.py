"""From saved replies to the ways an attacker has. Calls no AWS, reads no database, uses no clock."""

from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from typing import Any

from cloudsentinel.account.picture import Picture
from cloudsentinel.collect.asks import Ask
from cloudsentinel.engine.discover import Found, Step, discover
from cloudsentinel.engine.rules import Fact, Rule
from cloudsentinel.engine.status import Status, at_most, is_path, status
from cloudsentinel.engine.ways import ways
from cloudsentinel.knowledge.loader import Steps, load_steps
from cloudsentinel.knowledge.questions import Look
from cloudsentinel.knowledge.questions.base import ANYONE, INTERNET
from cloudsentinel.settings import Settings

TARGETS = frozenset({"reads", "writes", "found", "admin"})


@cache
def steps() -> Steps:
    """The attack steps we know. Raises if one of the files is broken."""
    return load_steps()


@dataclass(frozen=True, slots=True)
class Way:
    """One way to one target."""

    target: Fact
    steps: tuple[Step, ...]
    status: Status


@dataclass(frozen=True, slots=True)
class Analysis:
    ways: tuple[Way, ...]
    outside: Found  # what somebody outside gets to
    inside: Found  # what somebody gets to who already runs commands on a server
    wanted: frozenset[Ask]  # the steps asked for it, and we don't have it
    behind_paths: frozenset[Ask]


def analyse(picture: Picture[Any], *, account: str, settings: Settings, rules: Iterable[Rule]) -> Analysis:
    on = tuple(r for r in rules if not r.setting or getattr(settings, r.setting))
    look = Look(picture, account, settings)
    outside = discover(on, look, starts(settings), note_blocked=True)
    # Also from every server, whether somebody gets in or not. Else a server that is shut would look empty,
    # and nobody would read what is behind it
    inside = discover(on, look, [Fact("runs_code", row) for row in look.all("server").rows])
    found = tuple(_ways(outside, settings.assumed_steps))
    return Analysis(found, outside, inside, picture.wanted, _behind(look, found))


def starts(settings: Settings) -> list[Fact]:
    who = [(INTERNET, settings.start_internet), (ANYONE, settings.start_anyone)]
    return [Fact("outside", (name,)) for name, on in who if on]


def _ways(found: Found, assumed: int) -> Iterable[Way]:
    for target in sorted(f for f in found.facts if f.name in TARGETS):
        for way in ways(found, target, keep=at_most(assumed)).shown:
            if is_path(way):
                yield Way(target, tuple(way), status(way))


def _behind(look: Look, found: Iterable[Way]) -> frozenset[Ask]:
    return frozenset().union(*(behind(look, step) for way in found for step in way.steps))


def behind(look: Look, step: Step) -> frozenset[Ask]:
    """The replies that this step rests on."""
    return frozenset().union(*(look.rests_on(need.name, need.filled(step.env)) for need, _ in step.checks))
