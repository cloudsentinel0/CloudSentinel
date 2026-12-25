"""Saving, cleaning up and forgetting."""

from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from play_aws import BUCKETS, POLICY, SERVERS, buckets, reply

from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.store.db import Store
from cloudsentinel.store.replies import clean_up, forget, newest, save_reply, start_scan

Scan = Callable[..., str]
A, B = "aws:111122223333", "aws:444455556666"
DAY = timedelta(days=1)


def files(store: Store) -> list[Path]:
    return [f for f in (store.folder / "raw").rglob("*") if f.is_file()]


def count(store: Store, table: str) -> int:
    with store.read() as db:
        return int(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])  # noqa: S608


def test_a_reply_comes_back_as_it_was(store: Store, now: datetime) -> None:
    ask = Ask.make("ec2", "X", "us-east-1", Ids=["b", "a"], Name="ä 'quoted'")
    whole = Reply(
        ask, Status.PARTIAL, {"b": [1, None, "ß"], "a": {}}, now, "Throttling", "slow down", 3, 7, 120
    )
    scan = start_scan(
        store, account=A, service="ec2", region="us-east-1", caller_arn="arn", redactor_version=1, now=now
    )
    number = save_reply(store, scan, whole)
    known = newest(store, A, "us-east-1")[ask]
    assert (known.reply, known.reply_id) == (whole, number)


def test_equal_contents_are_saved_once(store: Store, scan: Scan, now: datetime) -> None:
    for day in range(3):
        scan(now + day * DAY, {SERVERS: {"a": 1, "b": 2}})
    scan(now, {SERVERS: {"b": 2, "a": 1}}, account=B)
    assert count(store, "reply") == 4
    assert len(files(store)) == 1


def test_a_reply_needs_a_scan(store: Store, now: datetime) -> None:
    with pytest.raises(KeyError):
        save_reply(store, "no such scan", reply(SERVERS, Status.DENIED, now))


def test_contents_must_be_plain_json(store: Store, scan: Scan, now: datetime) -> None:
    with pytest.raises(TypeError):
        scan(now, {SERVERS: {"LaunchTime": now}})
    assert files(store) == []


def test_clean_up_keeps_the_last_scans_of_each_place(store: Store, scan: Scan, now: datetime) -> None:
    for day in range(5):
        scan(now + day * DAY, {SERVERS: {"day": day}})
    scan(now, {SERVERS: {"other": 1}}, account=B)
    scan(now, {}, region="eu-west-1")
    clean_up(store, keep=2)
    assert count(store, "scan") == 4
    assert len(files(store)) == 3
    assert newest(store, A, "us-east-1")[SERVERS].reply.content == {"day": 4}


def test_clean_up_never_deletes_what_we_know_right_now(store: Store, scan: Scan, now: datetime) -> None:
    """Many EC2 scans must not push out the one S3 scan from last month."""
    scan(
        now,
        {BUCKETS: buckets(("acme-backups", "2025-06-01T00:00:00Z")), POLICY: {"Policy": "x"}},
        service="s3",
    )
    for day in range(1, 6):
        scan(now + day * DAY, {SERVERS: {"day": day}, POLICY: Status.DENIED})
    before = newest(store, A, "us-east-1")
    clean_up(store, keep=2)
    assert newest(store, A, "us-east-1") == before
    assert count(store, "scan") == 3


def test_clean_up_keeps_the_refusal_too(store: Store, scan: Scan, now: datetime) -> None:
    """Else "we couldn't check it again" would turn into "nothing happened since"."""
    scan(now, {POLICY: {"Policy": "x"}}, service="s3")
    scan(now + DAY, {POLICY: Status.DENIED}, service="s3")
    for day in range(2, 6):
        scan(now + day * DAY, {SERVERS: {"day": day}})
    clean_up(store, keep=2)
    assert newest(store, A, "us-east-1")[POLICY].refused_at == now + DAY


def test_clean_up_keeps_what_a_kept_result_rests_on(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: {"day": 0}})
    last = [scan(now + day * DAY, {SERVERS: {"day": day}}) for day in range(1, 4)][-1]
    with store.write() as db:
        db.execute("INSERT INTO analysis VALUES ('a', ?, ?, '', '', '', '', '', '', 'r')", (A, last))
        db.execute("INSERT INTO analysis_reply SELECT 'a', min(id) FROM reply")
    clean_up(store, keep=1)
    assert count(store, "reply") == 2
    assert len(files(store)) == 2


def test_clean_up_takes_away_what_a_crash_left(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: {"a": 1}})
    (kept,) = files(store)
    (kept.parent / "half.1.part").write_text("")
    (kept.parent / ("0" * 64 + ".json.gz")).write_text("")
    clean_up(store)
    assert files(store) == [kept]


def test_forget_leaves_no_trace_of_one_account(store: Store, scan: Scan, now: datetime) -> None:
    shared = {"both": "have this"}
    gone = "aws:100000000001"  # not 111122223333: schema.sql has that one in a comment, and SQLite saves comments
    scan(now, {SERVERS: {"Name": "acme-secret-project"}, BUCKETS: shared}, account=gone, name="acme-lab")
    scan(now, {BUCKETS: shared}, account=B)
    (store.folder / "backup").mkdir()
    (store.folder / "backup" / "version-1.sqlite").write_text("acme-lab")
    before = newest(store, B, "us-east-1")

    assert forget(store, gone) == (1, 2)
    assert newest(store, gone, "us-east-1") == {}
    assert newest(store, B, "us-east-1") == before
    for file in store.folder.rglob("*"):
        if file.is_file():
            for trace in (b"100000000001", b"acme-lab"):
                assert trace not in file.read_bytes(), file
