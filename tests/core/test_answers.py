"""Three answers: how they join, and that data we don't have can't be used by accident."""

import ast
import json
from collections.abc import Callable
from itertools import product
from pathlib import Path
from typing import Any

import pytest

from cloudsentinel.answers import (
    ALL,
    ANY,
    NOT,
    Answer,
    Missing,
    NotRead,
    Proof,
    Unread,
    Value,
    guarded,
    no,
    unknown,
    yes,
)

WHY = Proof("statement 2 allows it", "iam GetAccountAuthorizationDetails global", "/RoleDetailList/3")
BLOCK = Proof("statement 1 denies it", "iam GetAccountAuthorizationDetails global", "/RoleDetailList/4")
YES, NO = yes(WHY), no(BLOCK)
MAYBE = unknown("policy of bucket acme-backups", "s3:GetBucketPolicy was refused")
BLIND = unknown("policy of bucket acme-logs", "s3:GetBucketPolicy was refused", blind=True)
EACH = [YES, NO, MAYBE]
D, U, A = Value.DENIED, Value.UNKNOWN, Value.ALLOWED


@pytest.mark.parametrize(
    ("a", "b", "both", "either"),
    [
        (YES, YES, A, A), (YES, MAYBE, U, A), (YES, NO, D, A),
        (MAYBE, YES, U, A), (MAYBE, MAYBE, U, U), (MAYBE, NO, D, U),
        (NO, YES, D, A), (NO, MAYBE, D, U), (NO, NO, D, D),
    ],
)  # fmt: skip
def test_every_pair(a: Answer, b: Answer, both: Value, either: Value) -> None:
    assert ALL(a, b).value == both
    assert ANY(a, b).value == either


def test_nothing_to_check() -> None:
    assert ALL() == yes()
    assert ANY() == no()


def test_grouping_never_matters() -> None:
    for a, b, c in product([*EACH, BLIND], repeat=3):
        assert ALL(ALL(a, b), c) == ALL(a, ALL(b, c)) == ALL(a, b, c)
        assert ANY(ANY(a, b), c) == ANY(a, ANY(b, c)) == ANY(a, b, c)
        assert NOT(ALL(a, b)).value == ANY(NOT(a), NOT(b)).value


def test_a_sure_no_beats_an_unknown_and_brings_only_its_own_reason() -> None:
    assert ALL(MAYBE, YES, NO) == NO


def test_an_unknown_brings_only_what_is_missing() -> None:
    assert ALL(YES, MAYBE) == MAYBE
    assert ALL(MAYBE, MAYBE) == MAYBE  # each gap once


def test_a_real_maybe_beats_a_blind_one() -> None:
    assert ANY(BLIND, MAYBE, NO) == MAYBE
    assert ANY(BLIND, NO) == BLIND


def test_not() -> None:
    assert [NOT(a).value for a in EACH] == [D, A, U]
    assert NOT(YES).because == (WHY,)
    assert NOT(NOT(MAYBE)) == MAYBE


def test_a_deny_we_could_not_look_for_leaves_a_real_maybe() -> None:
    joined = ALL(YES, NOT(BLIND))
    assert joined.value == U
    assert not joined.missing[0].blind


def test_answers_cannot_be_changed() -> None:
    with pytest.raises(AttributeError):
        YES.value = D  # type: ignore[misc]


USES: dict[str, Callable[[Any], object]] = {
    "if x": lambda x: bool(x),
    "not x": lambda x: not x,
    "x or []": lambda x: x or [],
    "len": len,
    "for": lambda x: [i for i in x if i],
    "in": lambda x: "a" in x,
    "x[0]": lambda x: x[0],
    "x.get": lambda x: x.get("a"),
    "x.a": lambda x: x.a,
    "x == []": lambda x: x == [],
    "[] == x": lambda x: [] == x,  # noqa: SIM300
    "x != None": lambda x: x != None,  # noqa: E711
    "x < 1": lambda x: x < 1,
    "sorted": sorted,
    "{**x}": lambda x: {**x},
    "[*x]": lambda x: [*x],
    "x + []": lambda x: x + [],  # noqa: RUF005
    "[] + x": lambda x: [] + x,  # noqa: RUF005
    "x | {}": lambda x: x | {},
    "{} | x": lambda x: {} | x,
    "f'{x}'": lambda x: f"{x}",
    "str": str,
    "'%s' % x": lambda x: "%s" % x,  # noqa: UP031
    "in a set": lambda x: {x},
    "as a key": lambda x: {x: 1},
    "isinstance": lambda x: isinstance(x, dict),
    "json": json.dumps,
    "int": int,
    "x()": lambda x: x(),
    "x[0] = 1": lambda x: x.__setitem__(0, 1),
    "max": max,
    "any": any,
    "zip": lambda x: list(zip(x, x, strict=True)),
}


@pytest.mark.parametrize("use", USES.values(), ids=USES)
def test_unread_data_cannot_be_used(use: Callable[[Any], object]) -> None:
    with pytest.raises(NotRead) as caught:
        use(Unread("s3 GetBucketPolicy global Bucket=acme", "policy of bucket acme"))
    assert caught.value.what == "policy of bucket acme"


def test_no_code_matches_on_the_shape_of_data() -> None:
    """`match x: case {...}` and `case [...]` skip Unread without a sound, and Python has no way to stop that."""
    package = Path(__file__).parents[2] / "src" / "cloudsentinel"
    for file in package.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text())):
            assert not isinstance(node, ast.MatchMapping | ast.MatchSequence), (
                f"{file.name}, line {node.lineno}"
            )


def test_unread_can_be_recognised_and_shown_to_a_developer() -> None:
    gap = Unread("ask", "what")
    assert isinstance(gap, Unread)
    assert repr(gap) == "Unread('ask', 'what')"


def test_guarded_turns_missing_data_into_unknown() -> None:
    def check(tables: Any, wanted: str) -> Answer:
        return YES if wanted in tables else NO

    assert guarded(check, ["a"], "a") == YES
    assert guarded(check, [], wanted="a") == NO
    assert guarded(check, Unread("ec2 DescribeRouteTables us-east-1", "route tables"), "a") == Answer(
        U, missing=(Missing("route tables", "ec2 DescribeRouteTables us-east-1 was refused or not read"),)
    )


def test_guarded_does_not_hide_bugs() -> None:
    def broken() -> Answer:
        raise KeyError("a typo")

    with pytest.raises(KeyError):
        guarded(broken)
