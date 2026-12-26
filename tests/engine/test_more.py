"""What holds for every account, tried on random small ones."""

import random

from hypothesis import given
from hypothesis import strategies as st
from looks import INTERNET, RULES, YES, Table, TableLook, random_table

from cloudsentinel.answers import Value
from cloudsentinel.engine.choke import choke_points
from cloudsentinel.engine.discover import Found, Move, Step, discover
from cloudsentinel.engine.rank import rank, route, total
from cloudsentinel.engine.rules import Fact
from cloudsentinel.engine.ways import ways

seeds = st.integers(0, 10**9)
CODE, ROLE = Fact("runs_code", ("s2",)), Fact("holds", ("r3",))


def look(rows: Table, *start: Fact) -> Found:
    return discover(RULES, TableLook(rows), start or [INTERNET])


def targets(found: Found) -> list[Fact]:
    return [f for f in found.facts if f.name == "reads"]


def reachable(steps: list[Step], start: tuple[Fact, ...], without: Move | None = None) -> set[Fact]:
    """The plain way to find out: go round until nothing new comes. Shares no code with `rank`."""
    have = set(start)
    while True:
        new = {s.fact for s in steps if s.move() != without and set(s.before) <= have} - have
        if not new:
            return have
        have |= new


@given(seeds, st.sampled_from([CODE, ROLE]))
def test_one_more_start_never_removes_a_step(seed: int, more: Fact) -> None:
    rows = random_table(random.Random(seed))
    before, after = look(rows), look(rows, INTERNET, more)
    gained = {s.key() for s in after.steps}
    assert all(s.key() in gained or s.fact == more for s in before.steps)
    assert before.facts.keys() <= after.facts.keys()


@given(seeds, st.data())
def test_a_no_that_becomes_a_yes_never_loses_a_target(seed: int, data: st.DataObject) -> None:
    rows = random_table(random.Random(seed))
    shut = [(name, args) for name, r in rows.items() for args, a in r.items() if a.value is not Value.ALLOWED]
    if not shut:
        return
    before = set(targets(look(rows, INTERNET, CODE)))
    name, args = data.draw(st.sampled_from(shut))
    rows[name][args] = YES
    assert before <= set(targets(look(rows, INTERNET, CODE)))


@given(seeds)
def test_every_fact_has_a_proof_that_stands_by_itself(seed: int) -> None:
    found = look(random_table(random.Random(seed)), INTERNET, CODE)
    best = rank(found.steps, found.start)
    assert best.keys() == found.facts.keys() == reachable(found.steps, found.start)
    for fact in found.facts:
        have = set(found.start)
        for step in route(best, fact):
            assert set(step.before) <= have
            have.add(step.fact)
        assert fact in have


@given(seeds)
def test_choke_points_agree_with_leaving_out_every_step(seed: int) -> None:
    found = look(random_table(random.Random(seed)), INTERNET, CODE)
    for target in targets(found):
        slow = {s.move() for s in found.steps if target not in reachable(found.steps, found.start, s.move())}
        assert {s.move() for s in choke_points(found, target)} == slow


@given(seeds)
def test_every_way_is_a_way_and_the_first_is_the_best(seed: int) -> None:
    found = look(random_table(random.Random(seed)), INTERNET, CODE)
    for target in targets(found):
        got = ways(found, target)
        costs = [total(w) for w in got.shown]
        assert costs == sorted(costs)
        assert tuple(route(rank(found.steps, found.start), target)) in got.shown
        needed = {s.move() for s in choke_points(found, target)}
        for way in got.shown:
            moves = [s.move() for s in way]
            assert target in reachable(list(way), found.start)
            assert needed <= set(moves)
            assert len(set(moves)) == len(moves)
        assert len({frozenset(s.move() for s in w) for w in got.shown}) == len(got.shown)
