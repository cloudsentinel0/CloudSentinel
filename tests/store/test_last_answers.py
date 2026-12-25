"""Which scan "What we read" is about."""

from collections.abc import Callable
from datetime import datetime, timedelta

import pytest
from play_aws import BUCKETS, POLICY, SERVERS, reply

from cloudsentinel.collect.asks import Ask, Status
from cloudsentinel.store.db import Store
from cloudsentinel.store.replies import last_answers, save_reply
from cloudsentinel.store.scans import account_names

Scan = Callable[..., str]
A, HERE = "aws:111122223333", "us-east-1"
MINUTE = timedelta(minutes=1)
NO = Status.DENIED


def answers(store: Store, region: str = HERE) -> dict[Ask, Status] | None:
    found = last_answers(store, A, region)
    return None if found is None else {a.ask: a.status for a in found}


def test_only_the_newest_scan_counts(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: {"a": 1}, POLICY: {"Policy": "x"}})
    scan(now + 5 * MINUTE, {SERVERS: NO})
    scan(now + 9 * MINUTE, {BUCKETS: {"a": 1}}, region="eu-west-1")
    scan(now + 9 * MINUTE, {BUCKETS: {"a": 1}}, account="aws:444455556666")
    assert answers(store) == {SERVERS: NO}


def test_never_scanned(store: Store, scan: Scan, now: datetime) -> None:
    assert answers(store) is None
    scan(now, {}, end="failed")
    assert answers(store) is None


def test_a_scan_that_read_nothing_hides_nothing(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: {"a": 1}})
    scan(now + MINUTE, {}, end="failed")
    assert answers(store) == {SERVERS: Status.OK}


@pytest.mark.parametrize(("end", "later", "together"), [
    ("partial", 5, True), ("interrupted", 5, True), ("partial", 90, False), ("stopped", 5, False), ("done", 5, False),
])  # fmt: skip
def test_a_scan_and_the_cut_off_one_it_finished(
    store: Store, scan: Scan, now: datetime, end: str, later: int, together: bool
) -> None:
    scan(now, {SERVERS: {"a": 1}, BUCKETS: NO}, end=end)
    scan(now + later * MINUTE, {BUCKETS: {"b": 1}, POLICY: NO})
    rest = {BUCKETS: Status.OK, POLICY: NO}
    assert answers(store) == ({SERVERS: Status.OK} | rest if together else rest)


def test_two_answers_in_one_scan(store: Store, scan: Scan, now: datetime) -> None:
    one = scan(now, {SERVERS: NO}, end=None)
    save_reply(store, one, reply(SERVERS, {"a": 1}, now + MINUTE))
    assert answers(store) == {SERVERS: Status.OK}


def test_the_name_is_the_last_sign_in(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: NO}, name="old")
    scan(now + MINUTE, {SERVERS: NO}, name="lab")
    scan(now + 2 * MINUTE, {SERVERS: NO})
    assert account_names(store) == {A: "lab"}
