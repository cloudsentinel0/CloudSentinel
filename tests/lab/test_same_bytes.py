"""The same saved data gives the same result, byte for byte. Else every comparison would find changes."""

import subprocess
import sys
from pathlib import Path

import pytest
from results import finish
from variants import both, boundary, lab, second_server

TESTS = Path(__file__).parent.parent
AGAIN = """
import sys
sys.path.insert(0, sys.argv[1])
from results import finish
from variants import both, boundary, lab, second_server
print(finish(lab(both(second_server(), boundary()))).model_dump_json())
"""


def fresh(seed: str) -> str:
    """In a program of its own, where sets have another order."""
    done = subprocess.run(  # noqa: S603 - our own code
        [sys.executable, "-c", AGAIN, str(TESTS)],
        env={"PYTHONHASHSEED": seed},
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


@pytest.mark.row(64)
def test_twice_and_after_a_restart() -> None:
    account = lab(both(second_server(), boundary()))
    here = finish(account).model_dump_json()
    assert finish(account).model_dump_json() == here
    assert fresh("1") == fresh("2") == here


@pytest.mark.row(64)
def test_the_order_of_the_replies_does_not_matter() -> None:
    """Except for the numbers under which they are saved."""
    account = lab(second_server())
    before = finish(account).model_dump(exclude={"paths", "findings", "servers"})
    account.replies = dict(reversed(account.replies.items()))
    assert finish(account).model_dump(exclude={"paths", "findings", "servers"}) == before
    keys = [p.variant_key for p in finish(account).paths]
    assert keys == [p.variant_key for p in finish(lab(second_server())).paths]
