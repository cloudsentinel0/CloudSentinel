"""Rules that hold for all policies. Hypothesis looks for one that breaks them."""

from dataclasses import replace
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from cloudsentinel.answers import Unread, Value
from cloudsentinel.iam.decide import Level, Policies, decide
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.request import ABSENT, Caller, Request

MINE, THEIRS = "111122223333", "444455556666"
ROLE_ARN = f"arn:aws:iam::{MINE}:role/app"
FILE = "arn:aws:s3:::acme/a"
KEYS = ["x:one", "x:two"]
VALUES = ["a", "b", "ab"]

some = st.sampled_from
conditions = st.dictionaries(
    some(["StringEquals", "StringNotEquals", "StringLike", "StringEqualsIfExists", "ForAnyValue:StringLike"]),
    st.dictionaries(
        some(KEYS), st.lists(some([*VALUES, "a*", "${x:two}"]), min_size=1, max_size=2), min_size=1
    ),
    max_size=2,
)
statements = st.fixed_dictionaries(
    {
        "Effect": some(["Allow", "Allow", "Deny"]),
        "Action": some(["s3:GetObject", "s3:*", "sqs:*"]),
        "Resource": some(["*", FILE, "arn:aws:s3:::acme/${x:one}"]),
        "Principal": some(["*", {"AWS": ROLE_ARN}, {"AWS": MINE}, {"AWS": THEIRS}]),
        "Condition": conditions,
    }
)
documents = st.lists(statements, min_size=1, max_size=3).map(
    lambda s: parse({"Version": "2012-10-17", "Statement": s}, "p", "x")
)
several = st.lists(documents, max_size=2).map(tuple)
levels = st.none() | st.lists(several.map(lambda p: Level("ou", p)), max_size=2).map(tuple)
worlds = st.builds(
    Policies,
    identity=several,
    boundary=st.none() | documents,
    session=several,
    resource=several,
    scps=levels,
    rcps=levels,
)
EVERYTHING = parse(
    {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*", "Principal": "*"}}, "all", "x"
)
NOTHING = parse(
    {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*", "Principal": "*"}}, "none", "x"
)
values = st.dictionaries(some(KEYS), some([*VALUES, None]))


def ask(p: Policies, owner: str = MINE, **extra: Any) -> Value:
    who = Caller(ROLE_ARN, "role", MINE, tags={})
    known = {k: ABSENT if v is None else v for k, v in extra.items()}
    return decide(Request(who, "s3:GetObject", FILE, owner, extra=known), p).value


@given(worlds, values)
def test_the_order_never_matters(p: Policies, v: dict[str, Any]) -> None:
    def turned(policy: Policy) -> Policy:
        return replace(policy, statements=policy.statements[::-1])

    other = replace(
        p,
        identity=tuple(turned(x) for x in reversed(tuple(p.identity))),
        resource=tuple(turned(x) for x in reversed(tuple(p.resource))),
    )
    assert ask(p, **v) == ask(other, **v)


@given(worlds, values, some(["identity", "boundary", "session", "resource", "scps", "rcps"]))
def test_one_deny_on_everything_ends_it(p: Policies, v: dict[str, Any], where: str) -> None:
    had = getattr(p, where)
    new: Any = (
        NOTHING
        if where == "boundary"
        else (*(had or ()), Level("x", (NOTHING,)) if where in ("scps", "rcps") else NOTHING)
    )
    assert ask(replace(p, **{where: new}), **v) is Value.DENIED


@settings(max_examples=300)
@given(worlds, values, values)
def test_a_sure_answer_stays_when_we_learn_more(p: Policies, v: dict[str, Any], more: dict[str, Any]) -> None:
    before = ask(p, **v)
    if before is not Value.UNKNOWN:
        assert ask(p, **{**more, **v}) == before


@given(worlds, values, some(["identity", "resource"]))
def test_another_account_needs_both_sides(p: Policies, v: dict[str, Any], side: str) -> None:
    assert ask(replace(p, **{side: ()}), THEIRS, **v) is Value.DENIED


@given(worlds, values, some(["identity", "boundary", "session", "resource", "scps", "rcps"]))
def test_an_unread_policy_gives_no_false_sureness(p: Policies, v: dict[str, Any], where: str) -> None:
    """With the gap, a sure answer must be the right one, whatever the unread policy says."""
    got = ask(replace(p, **{where: Unread("x", "x")}), **v)
    if where in ("scps", "rcps"):
        assert got is not Value.ALLOWED
    if got is Value.UNKNOWN:
        return
    for text in (EVERYTHING, NOTHING):
        filled: Any = (
            text if where == "boundary" else (Level("x", (text,)),) if where in ("scps", "rcps") else (text,)
        )
        assert ask(replace(p, **{where: filled}), **v) == got


@given(worlds, values)
def test_limits_only_take_away(p: Policies, v: dict[str, Any]) -> None:
    free = replace(p, scps=None, rcps=None, session=())
    assert ask(p, **v) <= ask(free, **v)


@pytest.mark.parametrize("side", ["identity", "resource"])
def test_the_rules_above_do_see_a_yes(side: str) -> None:
    assert ask(replace(Policies(), **{side: (EVERYTHING,)})) is Value.ALLOWED
