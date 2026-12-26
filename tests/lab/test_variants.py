"""Change one thing in the lab and look again."""

import pytest
from variants import (
    ACCOUNT,
    CASES,
    CUSTOMERS,
    Case,
    allow,
    base,
    count,
    deny,
    files,
    key,
    lab,
    look,
    may,
)

from cloudsentinel.collect.asks import Reply


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_one_change(case: Case) -> None:
    found = look(lab(case.change))
    assert count(found) == case.paths, [(key(w), w.status) for w in found.ways]


def test_only_three_wait_for_later_steps() -> None:
    assert len(CASES) == 44
    assert len({c.name for c in CASES}) == 44
    assert sum(c.later is not None for c in CASES) == 3


@pytest.mark.row(93)
def test_one_folder_only() -> None:
    account = lab(lambda a: a.statements[1].update(Resource=files(CUSTOMERS, "reports/*")))
    way = next(w for w in look(account).ways if CUSTOMERS in str(w.target))
    said = [p.text for _, a in way.steps[-1].checks for p in a.because]
    assert "only part of the bucket: reports/x" in said
    whole = next(w for w in base().ways if CUSTOMERS in str(w.target))
    assert not any("part of" in p.text for _, a in whole.steps[-1].checks for p in a.because)


@pytest.mark.row(121)
@pytest.mark.row(122)
@pytest.mark.parametrize(
    "name", ["administrator, but a boundary keeps it to S3", "administrator, except for IAM"]
)
def test_almost_an_administrator_gets_one_path_for_each_bucket(name: str) -> None:
    found = look(lab(next(c.change for c in CASES if c.name == name)))
    assert len({w.target for w in found.ways}) == 3
    assert not any(w.target.name == "admin" for w in found.ways)


def single_changes() -> list[tuple[Case, Reply]]:
    """The cases that change just one reply that the lab has."""
    before, found = lab().replies, []
    for case in CASES:
        after = lab(case.change).replies
        changed = [r for ask, r in after.items() if before.get(ask) != r]
        if len(changed) == 1:
            found.append((case, changed[0]))
    return found


@pytest.mark.parametrize(("case", "reply"), single_changes(), ids=lambda x: getattr(x, "name", ""))
def test_refusing_what_was_changed_never_keeps_a_closed_path(case: Case, reply: Reply) -> None:
    """If other contents would close a path, then without them it can't be confirmed."""
    there = {key(w) for w in look(lab(case.change)).ways}
    account = lab()
    account.refuse(reply.ask)
    found = look(account)
    sure = {key(w) for w in found.ways if w.status.word == "confirmed"}
    assert sure <= there
    if there - {key(w) for w in found.ways}:
        assert found.outside.open_ends


def test_most_cases_change_one_reply() -> None:
    assert len(single_changes()) > 30


def test_a_deny_for_somebody_else_changes_nothing() -> None:
    stranger = {"StringEquals": {"aws:PrincipalAccount": ACCOUNT.replace("111", "222")}}
    account = lab(may(deny("s3:*", Condition=stranger), allow("ec2:Describe*")))
    assert count(look(account)) == (3, 0)
