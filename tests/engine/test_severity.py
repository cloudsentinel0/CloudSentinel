"""How bad is it? Two questions, one table, no points."""

import pytest

from cloudsentinel.engine.severity import (
    LEVELS,
    TABLE,
    Importance,
    Likelihood,
    Opening,
    importance,
    level,
    likelihood,
    words_in,
)
from cloudsentinel.knowledge.targets import targets
from cloudsentinel.settings import Settings

WORDS = targets().words
NAMES = Settings().important_words
EVERYONE = "the whole internet"
OFFICE = "198.51.100.0/24"

LIKELY: list[Likelihood] = ["very high", "high", "moderate", "low"]
MATTERS: list[Importance] = ["high", "medium", "low"]


def test_the_table_is_complete_and_never_goes_up() -> None:
    """Less likely, or less important, is never worse."""
    assert set(TABLE) == {(a, b) for a in LIKELY for b in MATTERS}
    grid = [[LEVELS.index(level(a, b)) for b in MATTERS] for a in LIKELY]
    assert all(row == sorted(row) for row in grid)
    assert all(list(column) == sorted(column) for column in zip(*grid, strict=True))
    assert (level("very high", "high"), level("low", "low")) == ("critical", "low")


@pytest.mark.parametrize(
    ("openings", "likely", "why"),
    [
        (None, "very high", "Nothing has to be broken for this"),
        ([Opening(22, 22, True, EVERYONE)], "high", f"Port 22, for logins, is open to {EVERYONE}"),
        ([Opening(3000, 4000, True, EVERYONE)], "high", f"Port 3306, for databases, is open to {EVERYONE}"),
        ([Opening(443, 443, True, EVERYONE)], "moderate", f"Port 443 is open to {EVERYONE}"),
        ([Opening(8000, 8100, True, EVERYONE)], "moderate", f"Ports 8000 to 8100 are open to {EVERYONE}"),
        ([Opening(443, 443, True, EVERYONE, False)], "moderate", f"Port 443 may be open to {EVERYONE}"),
        ([Opening(22, 22, True, EVERYONE, False)], "high", f"Port 22, for logins, may be open to {EVERYONE}"),
        # The office gets to 22, but everybody gets to the website
        (
            [Opening(22, 22, False, OFFICE), Opening(443, 443, True, EVERYONE)],
            "moderate",
            f"Port 443 is open to {EVERYONE}",
        ),
        ([], "high", "We couldn't read which ports are open, so the worst counts"),
    ],
)
def test_likelihood(openings: list[Opening] | None, likely: str, why: str) -> None:
    assert likelihood(openings, WORDS) == (likely, why)


@pytest.mark.row(71)
def test_only_one_office_may_connect() -> None:
    found = likelihood([Opening(22, 22, False, OFFICE)], WORDS)
    assert found == ("low", f"Only {OFFICE} can reach port 22")


@pytest.mark.parametrize(
    ("name", "says"),
    [
        ("acme-payments-api-prod", ["payment", "api", "prod"]),
        ("acmePaymentsDB", ["payment", "db"]),
        ("acme-product-rapid", []),  # "product" isn't "prod", "rapid" isn't "api"
        ("authors-delivery", []),
        ("LIVE_customers", ["live", "customer"]),
    ],
)
def test_words_in_a_name(name: str, says: list[str]) -> None:
    assert words_in(name, [*NAMES]) == says


def matters(name: str = "acme-things", kind: str = "bucket", **more: object) -> tuple[str, str]:
    return importance(name, kind, words=WORDS, names=NAMES, **more)  # type: ignore[arg-type]


def test_what_makes_a_thing_important() -> None:
    assert matters() == ("medium", "It is a bucket, and nothing says that it matters more")
    assert matters(kind="server")[0] == "low"
    assert matters("111122223333", "account") == ("high", "It is the whole account")
    assert matters("acme-customers") == ("high", "The name says customer")
    assert matters(tags={"Data-Classification": "PII "}) == (
        "high",
        "Its tag Data-Classification says PII",
    )
    assert matters(tags={"Environment": "dev", "Team": "prod"})[0] == "medium"


@pytest.mark.row(112)
def test_the_mark_beats_the_name() -> None:
    """A guess can only raise a level. Only the person can lower it."""
    assert matters("acme-dev-scratch", mark="important") == ("high", "You marked it as important")
    assert matters("acme-dev-scratch")[0] == "medium"
    assert matters("acme-customers-prod", tags={"env": "prod"}, mark="not_important")[0] == "low"
