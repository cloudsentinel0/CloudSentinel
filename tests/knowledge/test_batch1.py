"""Each attack step alone: an account where it works, and near misses where one need is false."""

import re
from itertools import product
from pathlib import Path

import pytest
import yaml
from pictures import picture
from variants import (
    ACCOUNT,
    CASES,
    CUSTOMERS,
    allow,
    bucket_policy,
    deny,
    files,
    lab,
    may,
    second_role,
)
from working import WORKING, Near, Working, account_of, ids, is_sure, replies_behind, run

from cloudsentinel.analyse import steps
from cloudsentinel.answers import Value
from cloudsentinel.knowledge.loader import FOLDER
from cloudsentinel.knowledge.questions import QUESTIONS, Look
from cloudsentinel.settings import Settings

PLAN = Path(__file__).parents[2] / "docs" / "redesign"
RULES = {r.id: r for r in steps().rules}
# Whatever these would say, the step still works. They only matter to a policy with a condition, or to old-style
# permissions. And what an organization may forbid is a gap of the whole account.
EVERYWHERE = {"DescribeOrganization", "ListBuckets"}
CANT_CLOSE_IT = {
    "NET-FOOTHOLD": EVERYWHERE,
    "EC2-ROLE-CREDENTIALS": EVERYWHERE,
    "S3-READ": EVERYWHERE | {"DescribeInstances"},
    "S3-PUBLIC-READ": EVERYWHERE | {"GetBucketOwnershipControls"},
}
NEARS = [(w, n) for w in WORKING for n in w.near]


def test_every_step_works_somewhere_and_every_need_has_a_near_miss() -> None:
    assert [w.step for w in WORKING] == sorted({w.step for w in WORKING}, key=[w.step for w in WORKING].index)
    assert {w.step for w in WORKING} == set(RULES)
    for one in WORKING:
        assert {n.need for n in one.near} == {n.name for n in RULES[one.step].needs}


@pytest.mark.parametrize("one", WORKING, ids=ids)
def test_it_works(one: Working) -> None:
    account, start = account_of(one)
    look, found = run(one.step, start, account)
    assert is_sure(found, one.gives)
    assert look.picture.wanted == frozenset()
    step = next(s for s in found.steps if s.fact == one.gives)
    said = step.rule.say.format(**step.env)
    assert "{" not in said


@pytest.mark.parametrize(("one", "miss"), NEARS, ids=ids)
def test_a_near_miss(one: Working, miss: Near) -> None:
    account, start = account_of(one, miss)
    _, found = run(one.step, start, account)
    assert one.gives not in found.facts


@pytest.mark.parametrize("one", WORKING, ids=ids)
def test_yes_no_and_nobody_knows(one: Working) -> None:
    """Refuse each reply that the yes rests on. Then it isn't sure any more, and never silently gone."""
    account, start = account_of(one)
    look, found = run(one.step, start, account)
    behind = replies_behind(look, found, one.gives)
    assert behind
    for ask in behind:
        blind, _ = account_of(one)
        blind.refuse(ask)
        _, now = run(one.step, start, blind)
        assert one.gives in now.facts or now.open_ends, ask
        if ask.operation not in CANT_CLOSE_IT[one.step]:
            assert not is_sure(now, one.gives), ask


@pytest.mark.parametrize(("one", "miss"), NEARS, ids=ids)
def test_a_refused_call_never_confirms_a_near_miss(one: Working, miss: Near) -> None:
    account, start = account_of(one, miss)
    for ask in list(account.replies):
        blind, _ = account_of(one, miss)
        blind.refuse(ask)
        _, found = run(one.step, start, blind)
        assert not is_sure(found, one.gives), ask


def test_what_isn_t_denied_was_listed() -> None:
    """`find` may name too many, never too few. What it leaves out, nobody looks at."""
    everything = [c.change for c in CASES[:12]] + [
        second_role(),
        may(allow("*")),
        may(deny("s3:*", files(CUSTOMERS))),
        bucket_policy(CUSTOMERS, allow("s3:*", files(CUSTOMERS), Principal="*")),
    ]
    seen = 0
    for change in everything:
        account = lab(change)
        look = Look(picture(*account.replies.values()), ACCOUNT, Settings())
        things = {
            "server": [row for (row,) in look.all("server").rows],
            "identity": [row for (row,) in look.all("identity").rows],
            "thing": [row for (row,) in look.all("bucket").rows],
            "outsider": ["internet", "anyone"],
            "action": ["s3:GetObject"],
        }
        things["role"] = things["identity"]
        for name, question in QUESTIONS.items():
            every = list(product(*(things[kind] for kind in question.takes)))
            fixed = [a if k == "action" else None for k, a in zip(question.takes, every[0], strict=True)]
            for start in range(len(question.takes) + 1):
                for args in every:
                    given = tuple(
                        a if i < start else f for i, (a, f) in enumerate(zip(args, fixed, strict=True))
                    )
                    listed = look.options(name, given)
                    if look.ask(name, args).value is not Value.DENIED and args[0] != "anyone":
                        assert args in listed.rows
                        seen += 1
    assert seen > 100


def test_the_steps_are_those_of_the_plan() -> None:
    """Same ways to stop it as in the plan, and the topics they cover exist in the research."""
    lines = (PLAN / "plan" / "06-attack-steps.md").read_text().splitlines()
    topics = (PLAN / "research" / "03-attack-steps.md").read_text()
    written = [one for file in FOLDER.glob("*.yaml") for one in yaml.safe_load(file.read_text())]
    covers = {one["id"]: one["covers"] for one in written}
    for rule in RULES.values():
        row = next(line for line in lines if line.startswith(f"| `{rule.id}`"))
        assert row.split("|")[-2].strip().split(", ") == list(rule.stop)
        for topic in covers[rule.id]:
            assert re.search(rf"^### {topic}\b", topics, re.MULTILINE), topic


def test_an_unknown_server_is_unknown() -> None:
    look = Look(picture(*lab().replies.values()), ACCOUNT, Settings())
    assert (
        look.ask("metadata_on", ("arn:aws:ec2:us-east-1:111122223333:instance/i-9",)).value is Value.UNKNOWN
    )
    assert look.ask(
        "can", ("arn:aws:iam::111122223333:role/gone", "s3:GetObject", "arn:aws:s3:::x")
    ).value in (
        Value.UNKNOWN,
        Value.DENIED,
    )
