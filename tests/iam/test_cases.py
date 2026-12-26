"""The 139 cases, each with a link to AWS's own page in docs/redesign/research/02-iam-decisions.md."""

import pytest
from policy_cases import CASES, answer

from cloudsentinel.answers import Value

NAMES = {Value.DENIED: "denied", Value.UNKNOWN: "unknown", Value.ALLOWED: "allowed"}


def is_right(case: dict) -> bool:
    return NAMES[answer(case).value] in [case["expected"], *case.get("acceptable", [])]


@pytest.mark.row(82)
@pytest.mark.row(83)
@pytest.mark.row(84)
@pytest.mark.row(85)
@pytest.mark.row(86)
@pytest.mark.row(87)
@pytest.mark.row(88)
@pytest.mark.row(89)
@pytest.mark.row(90)
@pytest.mark.row(91)
@pytest.mark.row(92)
@pytest.mark.parametrize("case", CASES, ids=[f"{c['id'][5:]} {c['title']}" for c in CASES])
def test_case(case: dict) -> None:
    got = answer(case)
    assert is_right(case), f"{NAMES[got.value]}, should be {case['expected']}: {case['reason']}\n{got}"
    if got.value is Value.UNKNOWN:
        assert got.missing  # never without a reason


def test_none_is_lost() -> None:
    assert len(CASES) == 139
