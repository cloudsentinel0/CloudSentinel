"""The 139 cases. What isn't built yet must say "unknown". A sure answer that is false is never allowed."""

import pytest
from policy_cases import CASES, answer

from cloudsentinel.answers import Value

BUILT = 85  # up to this case everything must be right. Step 12: 139
RIGHT = 114  # of all 139, the unknown ones that should be unknown included. Step 12: 139
NAMES = {Value.DENIED: "denied", Value.UNKNOWN: "unknown", Value.ALLOWED: "allowed"}


def is_right(case: dict) -> bool:
    return NAMES[answer(case).value] in [case["expected"], *case.get("acceptable", [])]


@pytest.mark.row(83)
@pytest.mark.row(84)
@pytest.mark.row(85)
@pytest.mark.row(86)
@pytest.mark.row(87)
@pytest.mark.row(88)
@pytest.mark.row(89)
@pytest.mark.parametrize("case", CASES, ids=[f"{c['id'][5:]} {c['title']}" for c in CASES])
def test_case(case: dict) -> None:
    got = answer(case)
    if int(case["id"][5:]) > BUILT and got.value is Value.UNKNOWN:
        return
    assert is_right(case), f"{NAMES[got.value]}, should be {case['expected']}: {case['reason']}\n{got}"
    if got.value is Value.UNKNOWN:
        assert got.missing  # never without a reason


def test_as_many_as_the_plan_says() -> None:
    assert len(CASES) == 139
    assert sum(map(is_right, CASES)) >= RIGHT
