"""Random policies, the product next to the working model in docs/redesign/reference.

The two were written apart from each other, from the same AWS pages. A mistake must be made twice to stay hidden.
"""

import json
import random
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from policy_cases import answer

from cloudsentinel.answers import Value

MODEL = Path(__file__).parents[2] / "docs" / "redesign" / "reference" / "checks" / "iam_random.py"
pytestmark = pytest.mark.skipif(not MODEL.exists(), reason="the model isn't here (a copy with a broken rule)")


def model() -> Any:
    was, sys.argv = sys.argv, ["iam_random"]
    try:
        module = types.ModuleType("iam_random")
        module.__file__ = str(MODEL)
        exec(compile(MODEL.read_text(), str(MODEL), "exec"), module.__dict__)  # noqa: S102 - our own file
        return module
    finally:
        sys.argv = was


SLOW = [
    pytest.param(5_000, part, marks=pytest.mark.slow) for part in range(4)
]  # in parts, so they run side by side


@pytest.mark.parametrize(("many", "part"), [(500, 0), *SLOW])
def test_never_a_sure_answer_that_the_model_denies(many: int, part: int) -> None:
    seed = random.randrange(2**32)  # noqa: S311 - no secret
    print("seed", seed)
    maker = model()
    judge = maker.load()
    maker.R.seed(seed)
    sure = 0
    for _ in range(many):
        text = json.dumps(maker.world())
        case = json.loads(
            text.replace("111111111111", "111122223333").replace("222222222222", "444455556666")
        )
        got, theirs = answer(case).value, judge.call(json.loads(text))[0]
        if got is not Value.UNKNOWN:
            sure += 1
            assert got == theirs or judge.exact(json.loads(text)) == got, text
    assert sure > many / 10
