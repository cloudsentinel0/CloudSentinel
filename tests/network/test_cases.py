"""Every case of `cases.json` whose kind of door is built gives the right answer. The others are never wrong."""

from typing import Any

import pytest
from network_cases import BUILT, CASES, case, doors_to, of_case, problems

from cloudsentinel.answers import ANY
from cloudsentinel.network.ways import ways_in


def due() -> list[Any]:
    found = []
    for c in CASES:
        if c["step"] <= BUILT:
            found.append(pytest.param(c, id=f"{c['id']} {c['title']}"))
    return found


@pytest.mark.row(65)  # N03
@pytest.mark.row(66)  # N41
@pytest.mark.row(67)  # N14
@pytest.mark.row(68)  # N31, N32
@pytest.mark.row(69)  # N19, N21
@pytest.mark.row(70)  # N46
@pytest.mark.row(71)  # N36
@pytest.mark.row(73)  # N100
@pytest.mark.row(78)  # N85, N91
@pytest.mark.row(79)  # N101
@pytest.mark.parametrize("case", due())
def test_case(case: dict[str, Any]) -> None:
    doors = doors_to(of_case(case), case["ask"].split(" to ")[1])
    assert problems(case, doors, ANY(*(d.answer for d in doors))) == []


@pytest.mark.parametrize("case", [c for c in CASES if c["ask"].startswith("internet")], ids=lambda c: c["id"])
def test_never_wrong(case: dict[str, Any]) -> None:
    """With the doors that aren't built yet the answer is "unknown". It is never the opposite one."""
    answer = ways_in(of_case(case), case["ask"].split(" to ")[1])[1].value.name.lower()
    assert answer in (case["expect"], "unknown")


def test_how_many_are_due() -> None:
    assert sum(c["step"] <= BUILT for c in CASES) == 64


def test_the_gate_that_shuts_it_is_named() -> None:
    for number, gate in (("N03", "way back"), ("N14", "security groups"), ("N31", "subnet filter")):
        door = next(d for d in doors_to(of_case(case(number)), "i-web") if d.shut_by != "address")
        assert door.shut_by == gate
