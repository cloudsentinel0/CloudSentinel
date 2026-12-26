"""Silent misses and false alarms, counted for every saved account against its hand-written truth.

`tests/accounts/accuracy.json` holds the last accepted numbers. Worse fails. Better has to be written there by hand, so
that it is seen in the commit.
"""

import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest
import yaml
from many import many
from results import finish
from saved import ACCOUNTS, load, names
from variants import Copy

from cloudsentinel.engine.result import Path, Result

ACCEPTED = json.loads((ACCOUNTS / "accuracy.json").read_text())
ALSO = {"anyone": ("internet", "anyone")}  # with an AWS account you are still on the internet
Pair = tuple[str, str, str]


@dataclass(frozen=True)
class Truth:
    answer: str  # "path", "no path" or "can't tell"
    why: str = ""


def written(name: str) -> dict[Pair, Truth]:
    truth: Any = yaml.safe_load((ACCOUNTS / name / "truth.yaml").read_text())
    return {
        (p["from"], p["gets"], f"arn:aws:s3:::{p['to']}"): Truth(p["answer"], p.get("why", ""))
        for p in truth["pairs"]
    }


def shown(found: Result, pair: Pair) -> list[Path]:
    start, gets, target = pair
    begins = ALSO.get(start, (start,))
    return [
        p for p in found.paths if (p.steps[-1].gives, p.target.id) == (gets, target) and p.start.id in begins
    ]


def judge(found: Result, truth: dict[Pair, Truth]) -> Counter[str]:
    """One word for each pair (plan/12, section 1)."""
    count: Counter[str] = Counter()
    for pair, real in truth.items():
        paths = shown(found, pair)
        sure = any(p.status == "confirmed" for p in paths)
        named = pair[2].rpartition(":")[2]
        announced = any(named in e.where for e in found.open_ends) or bool(found.notices)
        if sure:
            count["confirmed" if real.answer == "path" else "false confirmed"] += 1
        elif paths:
            count["needless doubt" if real.answer == "no path" else "possible"] += 1
        elif real.answer == "no path":
            count["right, no path"] += 1
        else:
            count["announced gap" if announced else "silent miss"] += 1
    return count


def without_proof(found: Result, account: Copy) -> int:
    """A step counts only if each of its proofs stands at its place in a saved reply."""
    contents = {str(ask): r.content for ask, r in account.replies.items()}
    return sum(
        not s.checks or any(not c.proofs or not all(stands(contents, p) for p in c.proofs) for c in s.checks)
        for path in found.paths
        for s in path.steps
        if path.status == "confirmed"
    )


def stands(contents: dict[str, Any], proof: Any) -> bool:
    place = contents.get(proof.ask)
    try:
        for part in proof.pointer.split("/")[1:]:
            place = json.loads(place) if isinstance(place, str) else place
            place = place[int(part)] if isinstance(place, list) else place[part]
    except (LookupError, TypeError, ValueError):
        return False
    return place is not None


def saved(name: str) -> Callable[[], tuple[Copy, dict[Pair, Truth]]]:
    return lambda: (Copy(load(name)), written(name))


def planted() -> tuple[Copy, dict[Pair, Truth]]:
    account, pairs = many(servers=60, roles=90, buckets=40, paths=10, near=10)
    return account, {pair: Truth("path" if real else "no path") for pair, real in pairs.items()}


EVERY = {name: saved(name) for name in names()} | {"many": planted}


@pytest.mark.parametrize("name", EVERY)
def test_an_account_against_its_truth(name: str) -> None:
    account, truth = EVERY[name]()
    found = finish(account)
    now = judge(found, truth)
    assert now["silent miss"] == now["false confirmed"] == without_proof(found, account) == 0
    assert dict(now) == ACCEPTED[name]


@pytest.mark.parametrize("name", names())
def test_the_truth_lists_everything(name: str) -> None:
    """A pair that nobody thought of would look like a success."""
    truth: Any = yaml.safe_load((ACCOUNTS / name / "truth.yaml").read_text())
    listed = [r for r in load(name) if r.ask.operation == "ListBuckets"]
    buckets = {b["Name"] for r in listed for b in (r.content or {})["Buckets"]}
    pairs = [(p["from"], p["gets"], p["to"]) for p in truth["pairs"]]
    assert sorted(pairs) == sorted((s, "reads", b) for s in truth["starts"] for b in buckets)
    assert all(p.get("why") for p in truth["pairs"] if p["answer"] == "no path")


def test_the_count_notices_both_mistakes() -> None:
    """Else a zero would mean nothing."""
    found, truth = finish(), written("lab1")
    turned = {k: Truth("path" if t.answer == "no path" else "no path") for k, t in truth.items()}
    assert judge(found, turned) == {"false confirmed": 4, "silent miss": 2}


@pytest.mark.slow
def test_a_thousand_servers() -> None:
    """40 ways and 40 that only look like one, among 1,000 servers, 1,500 roles and 300 buckets."""
    account, pairs = many()
    assert (len(pairs), sum(pairs.values())) == (300, 40)
    found = finish(account)
    assert judge(found, {k: Truth("path" if real else "no path") for k, real in pairs.items()}) == {
        "confirmed": 40,
        "right, no path": 260,
    }
    assert without_proof(found, account) == 0
    assert len(found.servers) == 1_000
