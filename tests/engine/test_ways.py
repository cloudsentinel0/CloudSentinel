"""Different ways to one target, and which comes first."""

import pytest
from looks import RULES, YES, TableLook, gap, rule, table
from results import finish
from variants import CUSTOMERS, SECOND, SERVER, lab, second_server

from cloudsentinel.answers import Answer
from cloudsentinel.engine.discover import Found, discover
from cloudsentinel.engine.group import groups
from cloudsentinel.engine.rank import rank, route
from cloudsentinel.engine.rules import Fact
from cloudsentinel.engine.ways import leading_to, others, ways

R0, B1 = Fact("holds", ("r0",)), Fact("reads", ("b1",))


def fan(count: int, **others: Answer) -> Found:
    """Role r0 may switch to many roles, and each of them reads the bucket."""
    middle = [f"m{n:02}" for n in range(count)]
    switch = {("r0", m): others.get(m, YES) for m in middle}
    return discover(
        RULES, TableLook(table(may_switch=switch, may_read={(m, "b1"): YES for m in middle})), [R0]
    )


def through(found: Found, **more: int) -> list[str]:
    return [w[0].env["R"] for w in ways(found, B1, **more).shown]


def test_a_limit_says_so() -> None:
    assert not ways(fan(3), B1).more
    assert not ways(fan(3), B1, limit=3).more  # exactly as many as we show
    got = ways(fan(3), B1, limit=2)
    assert got.more
    assert len(got.shown) == 2


@pytest.mark.row(108)
def test_more_than_we_show() -> None:
    found = fan(30)
    got = ways(found, B1)
    assert got.more
    assert len(got.shown) == 25
    assert B1 in found.facts


def test_too_many_tries_says_so() -> None:
    got = ways(fan(6), B1, tries=3)
    assert got.more
    assert got.shown


def test_the_surest_way_comes_first() -> None:
    assert through(fan(3, m00=gap("limit"))) == ["m01", "m02", "m00"]


def test_what_comes_first_in_a_way() -> None:
    """Gaps weigh most, then assumptions, then damage, then length."""
    start = Fact("holds", ("r0",))
    direct = {
        "GAP": rule("GAP", "holds(X); maybe(X, B)", "reads(B)"),
        "LUCK": rule("LUCK", "holds(X); sure(X, B)", "reads(B)", assumes="luck"),
        "HARM": rule("HARM", "holds(X); sure(X, B)", "reads(B)", destructive=True),
        "LONG-2": rule("LONG-2", "runs_code(X); sure(X, B)", "reads(B)"),
    }
    long = rule("LONG-1", "holds(X); sure(X, B)", "runs_code(X)")
    look = TableLook({"maybe": {("r0", "b1"): gap("x")}, "sure": {("r0", "b1"): YES}})
    found = discover([*direct.values(), long], look, [start])
    assert [w[-1].rule.id for w in ways(found, B1).shown] == ["LONG-2", "HARM", "LUCK", "GAP"]


def test_two_steps_must_go_before_the_third_way_shows() -> None:
    """r0 reads through m00 and m01 either way round. Only without both is the last way found."""
    found = fan(3)
    assert sorted(through(found)) == ["m00", "m01", "m02"]


def test_steps_that_lead_elsewhere_are_left_out() -> None:
    found = discover(
        RULES,
        TableLook(table(may_switch={("r0", "m"): YES}, may_read={("r0", "b1"): YES, ("m", "b2"): YES})),
        [R0],
    )
    assert [s.rule.id for s in leading_to(found.steps, B1)] == ["READ"]
    assert len(found.steps) == 3


def test_at_equal_cost_the_names_decide() -> None:
    found = fan(6)
    for steps in (found.steps, found.steps[::-1]):
        assert [s.env["R"] for s in route(rank(steps, found.start), B1) if "R" in s.env] == ["m00"]


def test_other_ways_to_the_same_thing_are_not_the_same_move() -> None:
    found = fan(3)
    assert [others(found, s) for s in found.steps] == [[]] * 6


def test_a_target_that_is_out_of_reach() -> None:
    got = ways(fan(1), Fact("reads", ("b9",)))
    assert (got.shown, got.more) == ((), False)


@pytest.mark.row(102)
def test_two_servers_share_a_role() -> None:
    """One path for each server. Both must be closed, so none may hide behind the other. On the screen they fold."""
    found = finish(lab(second_server()))
    to_customers = [p for p in found.paths if p.target.id.endswith(CUSTOMERS)]
    assert [p.through_server for p in to_customers] == [SERVER, SECOND]
    folded = {g.title: g.paths for g in groups(found.paths)}
    assert folded["Through 2 servers to customer records"] == tuple(p.variant_key for p in to_customers)
    assert len(folded) == 2
    assert groups(finish().paths) == []  # two buckets behind one server stay two rows
