"""The search: what counts as a step, what ends a line, and what is a path."""

import pytest
from looks import INTERNET, NO, RULES, YES, TableLook, gap, rule, table

from cloudsentinel.answers import Missing
from cloudsentinel.engine.choke import choke_points
from cloudsentinel.engine.discover import Found, discover
from cloudsentinel.engine.rank import rank, route
from cloudsentinel.engine.rules import Fact, Pattern
from cloudsentinel.engine.status import at_most, is_path, status
from cloudsentinel.engine.ways import ways

B1 = Fact("reads", ("b1",))
LAB = table(
    reaches={("internet", "s1"): YES},
    carries={("s1", "r1"): YES},
    may_read={("r1", "b1"): YES, ("r1", "b2"): NO},
)


def search(
    rows: dict[str, dict[tuple[str, ...], object]] | object = LAB, *start: Fact, **more: object
) -> Found:
    return discover(RULES, TableLook(rows), start or [INTERNET], **more)  # type: ignore[arg-type]


def names(found: Found, target: Fact = B1) -> list[str]:
    return [s.rule.id for s in route(rank(found.steps, found.start), target)]


# ---- reading a step


@pytest.mark.parametrize(
    ("needs", "gives", "more", "why"),
    [
        ("holds(X)", "holds(R)", {}, "gives R, and no need names it"),
        ("holds(X); may(X, B, C)", "links(B, A, C, D)", {}, "gives A, D"),
        ("holds(X)", "reads(X)", {"who": "Y"}, "done by Y"),
        ("holds(X", "reads(X)", {}, "can't read"),
        ("holds(X); may(X, )", "reads(X)", {}, "empty place"),
        ("holds()", "reads(b)", {}, "empty place"),
    ],
)
def test_a_step_that_makes_no_sense(needs: str, gives: str, more: dict[str, str], why: str) -> None:
    with pytest.raises(ValueError, match=why):
        rule("WRONG", needs, gives, **more)


def test_fixed_words_and_variables() -> None:
    need = Pattern.read("can(X, ssm:SendCommand, I)")
    assert need.variables == {"X", "I"}
    assert need.fill({"X": "r1"}) == ("r1", "ssm:SendCommand", None)
    assert need.fit(("r1", "ssm:SendCommand", "s1"), {"X": "r1"}) == {"X": "r1", "I": "s1"}
    assert need.fit(("r2", "ssm:SendCommand", "s1"), {"X": "r1"}) is None
    assert need.fit(("r1", "s3:GetObject", "s1"), {}) is None
    assert need.fit(("r1", "ssm:SendCommand"), {}) is None
    assert Pattern.read("trusts(X, X)").fit(("r1", "r2"), {}) is None
    assert str(need) == "can(X, ssm:SendCommand, I)"


def test_a_step_that_can_never_start() -> None:
    with pytest.raises(ValueError, match="never starts"):
        discover([rule("WRONG", "may_read(X, B)", "reads(B)")], TableLook(LAB), [INTERNET])


# ---- what ends a line


def test_the_path_of_the_lab() -> None:
    found = search()
    assert names(found) == ["ENTER", "SERVER-ROLE", "READ"]
    assert Fact("reads", ("b2",)) not in found.facts
    assert [str(need) for need, _ in route(rank(found.steps, found.start), B1)[0].checks] == ["reaches(E, I)"]


def test_a_no_is_remembered_if_we_want() -> None:
    assert search().blocked == []
    (stop,) = search(note_blocked=True).blocked
    assert (stop.rule.id, stop.env, stop.need.name) == ("READ", {"X": "r1", "B": "b2"}, "may_read")


def test_pure_ignorance_is_an_open_end_and_no_path() -> None:
    found = search({**LAB, "may_read": {("r1", "b1"): gap("policy of b1", blind=True)}})
    assert B1 not in found.facts
    assert [(s.rule.id, s.answer.missing[0].what) for s in found.open_ends] == [("READ", "policy of b1")]


def test_a_list_we_could_not_read_is_an_open_end() -> None:
    look = TableLook(LAB, not_read={"may_read": Missing("list of buckets", "refused")})
    found = discover(RULES, look, [INTERNET])
    assert B1 in found.facts
    assert [(s.rule.id, s.env) for s in found.open_ends] == [("READ", {"X": "r1"})]


@pytest.mark.row(106)
def test_two_gaps_on_one_way() -> None:
    rows = {
        **LAB,
        "reaches": {("internet", "s1"): gap("routes")},
        "may_read": {("r1", "b1"): gap("boundary of r1")},
    }
    found = search(rows)
    got = status(route(rank(found.steps, found.start), B1))
    assert got.word == "possible"
    assert [m.what for m in got.gaps] == ["routes", "boundary of r1"]
    assert [m.settle_by for m in got.gaps] == ["read routes", "read boundary of r1"]


def test_a_gap_everywhere_makes_nothing_possible() -> None:
    found = search({**LAB, "may_read": {("r1", "b1"): gap("organization limits", everywhere=True)}})
    got = status(route(rank(found.steps, found.start), B1))
    assert got.word == "confirmed"
    assert [m.what for m in got.account_gaps] == ["organization limits"]
    assert got.assumptions == ("a login on s1",)


def test_what_is_settled_is_asked_before_we_look_around() -> None:
    launch = rule("LAUNCH", "holds(X); may_pass(X, R); may_start(X)", "holds(R)", who="X")
    look = TableLook({"may_pass": {("r1", "r2"): YES}, "may_start": {}})
    discover([launch], look, [Fact("holds", ("r1",))])
    assert look.asked == [("may_start", ("r1",))]


def test_the_checks_stand_in_the_order_of_the_rule() -> None:
    launch = rule("LAUNCH", "may_pass(X, R); may_start(X); holds(X)", "holds(R)", who="X")
    look = TableLook({"may_pass": {("r1", "r2"): YES}, "may_start": {("r1",): YES}})
    (step,) = discover([launch], look, [Fact("holds", ("r1",))]).steps
    assert [need.name for need, _ in step.checks] == ["may_pass", "may_start"]


def test_two_facts_in_any_order() -> None:
    rows = table(may_login={("r1", "b1"): YES}, way_to={("s1", "b1"): YES})
    code, role = Fact("runs_code", ("s1",)), Fact("holds", ("r1",))
    for start in ((code, role), (role, code)):
        (step,) = search(rows, *start).steps
        assert step.before == (role, code)
    assert search(rows, code).steps == search(rows, role).steps == []


def test_one_fact_can_meet_either_of_two_needs() -> None:
    both = rule("BOTH", "holds(X); holds(Y); share(X, Y, B)", "reads(B)")
    look = TableLook({"share": {("r2", "r1", "b1"): YES}})
    for start in (["r1", "r2"], ["r2", "r1"]):
        found = discover([both], look, [Fact("holds", (r,)) for r in start])
        assert [s.env for s in found.steps] == [{"X": "r2", "Y": "r1", "B": "b1"}]


def test_a_no_is_noted_once() -> None:
    """One role meets both needs, so the same question comes up twice."""
    both = rule("BOTH", "holds(X); holds(Y); share(X, Y)", "reads(X)")
    found = discover([both], TableLook({"share": {}}), [Fact("holds", ("r1",))], note_blocked=True)
    assert [s.env for s in found.blocked] == [{"X": "r1", "Y": "r1"}]


def test_what_the_attacker_has_already_is_no_gain() -> None:
    assert search(table(may_switch={("r1", "r1"): YES}), Fact("holds", ("r1",))).steps == []


@pytest.mark.row(103)
def test_roles_in_a_circle() -> None:
    circle = {("r1", "r2"): YES, ("r2", "r3"): YES, ("r3", "r1"): YES}
    found = search(table(may_switch=circle, may_read={("r3", "b1"): YES}), Fact("holds", ("r1",)))
    assert [str(f) for f in found.facts] == ["holds(r1)", "holds(r2)", "holds(r3)", "reads(b1)"]
    assert names(found) == ["SWITCH", "SWITCH", "READ"]
    assert len(ways(found, B1).shown) == 1


def test_a_way_longer_than_pythons_own_limit() -> None:
    switches = {(f"r{n}", f"r{n + 1}"): YES for n in range(1200)}
    found = search(table(may_switch=switches, may_read={("r1200", "b1"): YES}), Fact("holds", ("r0",)))
    assert len(names(found)) == 1201


# ---- somebody who controls the account

ADMIN = rule("IS-ADMIN", "holds(X); is_admin(X)", "admin(account)", who="X")
ACCOUNT = Fact("admin", ("account",))
WHOLE = {("r1",): YES}


def test_an_administrator_is_followed_no_further() -> None:
    rows = {**LAB, "is_admin": WHOLE, "may_switch": {("r1", "r2"): YES}}
    for order in ([*RULES, ADMIN], [ADMIN, *RULES]):
        found = discover(order, TableLook(rows), [INTERNET])
        assert ACCOUNT in found.facts
        assert B1 not in found.facts
        assert Fact("holds", ("r2",)) not in found.facts


@pytest.mark.parametrize(
    ("answer", "goes_on"), [(gap("boundary"), True), (gap("limits", everywhere=True), False)]
)
def test_only_a_sure_administrator_ends_it(answer: object, goes_on: bool) -> None:
    found = discover([*RULES, ADMIN], TableLook({**LAB, "is_admin": {("r1",): answer}}), [INTERNET])  # type: ignore[dict-item]
    assert (B1 in found.facts) is goes_on


def test_an_administrator_beside_another_role() -> None:
    """Only what the administrator itself would do is left out."""
    rows = table(carries={("s1", "r1"): YES, ("s1", "r2"): YES}, may_read={("r2", "b1"): YES}, is_admin=WHOLE)
    found = discover([*RULES, ADMIN], TableLook(rows), [Fact("runs_code", ("s1",))])
    assert {ACCOUNT, B1} <= found.facts.keys()


def test_who_controls_the_account_can_not_depend_on_two_facts() -> None:
    with pytest.raises(ValueError, match="more than one fact"):
        discover([rule("A", "holds(X); runs_code(I)", "admin(account)", who="X")], TableLook({}), [INTERNET])


# ---- what is a path


@pytest.mark.row(104)
def test_an_assumption_at_the_end_is_no_path() -> None:
    found = search()
    best = rank(found.steps, found.start)
    assert is_path(route(best, B1))
    assert not is_path(route(best, Fact("runs_code", ("s1",))))
    assert not is_path(route(best, INTERNET))


@pytest.mark.row(105)
def test_two_assumptions_are_counted_and_not_shown() -> None:
    hop = rule("HOP", "runs_code(I); way_to(I, J)", "runs_code(J)", assumes="a login on {J}")
    rows = {**LAB, "way_to": {("s1", "s2"): YES}, "carries": {("s1", "r1"): YES, ("s2", "r1"): YES}}
    found = discover([*RULES, hop], TableLook(rows), [INTERNET])
    assert len(ways(found, B1).shown) == 2
    got = ways(found, B1, keep=at_most(1))
    assert [len(w) for w in got.shown] == [3]
    assert got.left_out == 1


def test_an_assumption_used_twice_counts_once() -> None:
    """The login on the server opens the role and the way to the database. That is one lucky break."""
    rows = table(
        reaches={("internet", "s1"): YES},
        carries={("s1", "r1"): YES},
        may_login={("r1", "b1"): YES},
        way_to={("s1", "b1"): YES},
    )
    found = search(rows)
    assert len(ways(found, B1, keep=at_most(1)).shown) == 1
    assert rank(found.steps, found.start)[B1].cost[1] == 2


def test_what_every_way_needs() -> None:
    found = search()
    assert [s.rule.id for s in choke_points(found, B1)] == ["ENTER", "SERVER-ROLE", "READ"]
    two = {**LAB, "reaches": {("internet", "s1"): YES, ("internet", "s2"): YES}}
    two["carries"] = {("s1", "r1"): YES, ("s2", "r1"): YES}
    found = search(two)
    assert [s.rule.id for s in choke_points(found, B1)] == ["READ"]
    assert choke_points(found, Fact("reads", ("b9",))) == []
