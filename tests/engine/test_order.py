"""Same account, same answer, in whatever order things come."""

import random
from typing import Any

import pytest
from looks import INTERNET, RULES, YES, Table, TableLook, gap, random_table, table

from cloudsentinel.engine.choke import choke_points
from cloudsentinel.engine.discover import Found, discover
from cloudsentinel.engine.rank import rank, route
from cloudsentinel.engine.rules import Fact
from cloudsentinel.engine.status import status
from cloudsentinel.engine.ways import others, ways

B1 = Fact("reads", ("b1",))
START = [INTERNET, Fact("outside", ("anyone",)), Fact("runs_code", ("s2",))]


@pytest.mark.row(107)
@pytest.mark.parametrize("order", [["f1", "f2"], ["f2", "f1"]])
def test_two_functions_carry_the_same_role(order: list[str]) -> None:
    """f1 is uncertain and f2 certain. The way is confirmed, through f2, and f1 is named beside it."""
    rows = table(
        reaches={("internet", "s1"): YES},
        carries={("s1", "r1"): YES},
        may_change={("r1", f): YES if f == "f2" else gap(f) for f in order},
        runs_as={(f, "r2"): YES for f in order},
        may_read={("r2", "b1"): YES},
    )
    found = discover(RULES, TableLook(rows), [INTERNET])
    best = route(rank(found.steps, found.start), B1)
    change = next(s for s in best if s.rule.id == "CHANGE-CODE")
    assert status(best).word == "confirmed"
    assert change.env["F"] == "f2"
    assert [o.env["F"] for o in others(found, change)] == ["f1"]
    assert len(ways(found, B1).shown) == 1  # one way, two things to do it with
    assert change in choke_points(found, B1)


def everything(found: Found) -> dict[str, Any]:
    """All that a person would see, in a form that can be compared."""
    seen: dict[str, Any] = {"facts": sorted(found.facts), "steps": [s.key() for s in found.steps]}
    for stops in ("blocked", "open_ends"):
        seen[stops] = [
            (s.rule.id, sorted(s.env.items()), str(s.need), s.answer) for s in getattr(found, stops)
        ]
    for target in (f for f in seen["facts"] if f.name == "reads"):
        got = ways(found, target)
        shown = [[(s.key(), s.before, [o.key() for o in others(found, s)]) for s in w] for w in got.shown]
        chokes = [s.key() for s in choke_points(found, target)]
        seen[str(target)] = shown, [status(w) for w in got.shown], got.more, chokes
    return seen


def shuffled(rows: Table, dice: random.Random) -> Found:
    rules, start = RULES[:], START[:]
    dice.shuffle(rules)
    dice.shuffle(start)
    found = discover(rules, TableLook(rows, dice=dice), start, note_blocked=True)
    dice.shuffle(found.steps)
    return Found(found.start, sorted(found.steps, key=lambda s: s.key()), *_rest(found))


def _rest(found: Found) -> tuple[Any, Any, Any]:
    return found.facts, found.blocked, found.open_ends


def test_one_account_in_a_hundred_orders() -> None:
    dice = random.Random(108)
    rows = random_table(dice)
    first = everything(discover(RULES, TableLook(rows), START, note_blocked=True))
    assert len(first) == 6  # two targets, with 21 ways to them
    for _ in range(100):
        assert everything(shuffled(rows, dice)) == first


def test_many_accounts_in_a_few_orders() -> None:
    reached = 0
    for seed in range(150):
        dice = random.Random(seed)
        rows = random_table(dice)
        first = everything(discover(RULES, TableLook(rows), START, note_blocked=True))
        reached += len(first) > 4
        for _ in range(3):
            assert everything(shuffled(rows, dice)) == first, seed
    assert reached > 50


def test_ranking_does_not_care_about_the_order_of_steps() -> None:
    for seed in range(50):
        dice = random.Random(seed)
        found = discover(RULES, TableLook(random_table(dice)), START)
        first = rank(found.steps, found.start)
        for _ in range(3):
            assert rank(dice.sample(found.steps, len(found.steps)), dice.sample(START, len(START))) == first
