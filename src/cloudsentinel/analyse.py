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
from cloudsentinel.knowledge.findings import compare_with_aws
from cloudsentinel.knowledge.loader import Steps, load_steps
from cloudsentinel.knowledge.questions import Look
from cloudsentinel.knowledge.questions.base import ANYONE, INTERNET
from cloudsentinel.knowledge.targets import tags_of
from cloudsentinel.settings import Settings

TARGETS = frozenset({"reads", "writes", "found", "admin"})
WAYS = 25  # shown for one target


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
    look: Look
    ways: tuple[Way, ...]
    more: tuple[Fact, ...]  # targets with more ways than we show
    left_out: int  # ways that need more luck than the settings allow
    on_purpose: frozenset[Fact]  # what everybody may read, says the person
    outside: Found  # what somebody outside gets to
    inside: Found  # what somebody gets to who already runs commands on a server
    wanted: frozenset[Ask]  # the steps asked for it, and we don't have it
    behind_paths: frozenset[Ask]


def analyse(
    picture: Picture[Any],
    *,
    account: str,
    settings: Settings,
    rules: Iterable[Rule],
    websites: Iterable[str] = (),
) -> Analysis:
    """`websites`: buckets that the person calls public on purpose. Reading them is no path, changing them is."""
    on = tuple(r for r in rules if not r.setting or getattr(settings, r.setting))
    look = Look(picture, account, settings)
    outside = discover(on, look, starts(settings), note_blocked=True)
    # Also from every server, whether somebody gets in or not. Else a server that is shut would look empty,
    # and nobody would read what is behind it
    inside = discover(on, look, [Fact("runs_code", row) for row in look.all("server").rows])
    on_purpose = frozenset(Fact("reads", (arn,)) for arn in websites)
    made: list[Way] = []
    more: list[Fact] = []
    left_out = 0
    for target in sorted(f for f in outside.facts if f.name in TARGETS and f not in on_purpose):
        some = ways(outside, target, limit=WAYS, keep=at_most(settings.assumed_steps))
        made += [Way(target, tuple(w), status(w)) for w in some.shown if is_path(w)]
        more += [target] if some.more else []
        left_out += some.left_out
    _for_the_result(look, {*outside.facts, *inside.facts})
    behind_it = _behind(look, made)
    return Analysis(
        look, tuple(made), tuple(more), left_out, on_purpose, outside, inside, picture.wanted, behind_it
    )


def _for_the_result(look: Look, facts: Iterable[Fact]) -> None:
    """No step needs these. They say how much a target matters, and check our own answer."""
    look.picture.rows("ec2", "DescribeRegions")
    for arn in sorted({f.args[0] for f in facts if f.name in TARGETS}):
        tags_of(look, arn)
    compare_with_aws(look)


def opened_by_roles(found: Analysis) -> frozenset[tuple[str, str]]:
    """Role and bucket, for each bucket that a role on a server may open, or perhaps may. No verdict."""
    return frozenset(
        (fact.args[0], step.fact.args[0])
        for step in found.inside.steps
        if step.fact.name in {"reads", "writes"}
        for fact in step.before
        if fact.name == "holds"
    )


def starts(settings: Settings) -> list[Fact]:
    who = [(INTERNET, settings.start_internet), (ANYONE, settings.start_anyone)]
    return [Fact("outside", (name,)) for name, on in who if on]


def _behind(look: Look, found: Iterable[Way]) -> frozenset[Ask]:
    return frozenset().union(*(behind(look, step) for way in found for step in way.steps))


def behind(look: Look, step: Step) -> frozenset[Ask]:
    """The replies that this step rests on."""
    return frozenset().union(*(look.rests_on(need.name, need.filled(step.env)) for need, _ in step.checks))
