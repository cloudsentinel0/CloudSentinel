"""Killed in the middle, a full disk, a second program."""

import errno
import random
import signal
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest
from play_aws import BUCKETS, SERVERS

from cloudsentinel.collect.asks import Ask
from cloudsentinel.errors import UserProblem
from cloudsentinel.store import replies
from cloudsentinel.store.db import DATABASE, Store, open_store
from cloudsentinel.store.replies import newest

Scan = Callable[..., str]
A = "aws:111122223333"

SAVES_UNTIL_KILLED = """
import sys, pathlib
from datetime import UTC, datetime
from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.store.db import open_store
from cloudsentinel.store.replies import save_reply, start_scan
now = datetime.now(UTC)
store = open_store(pathlib.Path(sys.argv[1]), now)
scan = start_scan(store, account="aws:111122223333", service="ec2", region="us-east-1", caller_arn="arn",
                  redactor_version=1, now=now)
n = 0
while True:
    ask = Ask.make("ec2", "X", "us-east-1", N=str(n))
    save_reply(store, scan, Reply(ask, Status.OK, {"n": n, "text": "x" * 20_000}, datetime.now(UTC)))
    print(n, flush=True)
    n += 1
"""


def child(code: str, folder: Path) -> subprocess.Popen[str]:
    return subprocess.Popen([sys.executable, "-c", code, str(folder)], stdout=subprocess.PIPE, text=True)  # noqa: S603


@pytest.mark.row(60)
@pytest.mark.slow
@pytest.mark.parametrize("start", range(20))
def test_killed_at_a_random_moment(data_folder: Path, start: int) -> None:
    process = child(SAVES_UNTIL_KILLED, data_folder)
    assert process.stdout is not None
    process.stdout.readline()
    time.sleep(random.Random(start).random() * 0.2)  # noqa: S311
    process.send_signal(signal.SIGKILL)
    said = [0, *map(int, process.stdout.read().split("\n")[:-1])]
    process.wait()

    store = open_store(data_folder, datetime.now(UTC))
    try:
        with store.read() as db:
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert [r[0] for r in db.execute("SELECT status FROM scan")] == ["interrupted"]
            saved = db.execute("SELECT count(*) FROM reply").fetchone()[0]
        known = newest(store, A, "us-east-1")
        assert len(known) == saved  # every row has its contents
        for n in said:  # and everything that was reported as saved is there
            assert known[Ask.make("ec2", "X", "us-east-1", N=str(n))].reply.content is not None
    finally:
        store.close()


def test_a_second_program_is_told_and_changes_nothing(data_folder: Path, now: datetime) -> None:
    process = child(SAVES_UNTIL_KILLED, data_folder)
    assert process.stdout is not None
    process.stdout.readline()
    try:
        with pytest.raises(
            UserProblem, match=f"already running .* since .*, process {process.pid}"
        ) as caught:
            open_store(data_folder, now)
        assert caught.value.code == "already_running"
        with closing(sqlite3.connect(data_folder / DATABASE)) as db:
            assert db.execute("SELECT status FROM scan").fetchone() == ("running",)
    finally:
        process.kill()
        process.communicate()
    open_store(data_folder, now).close()  # the lock ended with the process


def test_closing_gives_the_folder_free(data_folder: Path, now: datetime) -> None:
    open_store(data_folder, now).close()
    open_store(data_folder, now).close()


@pytest.mark.row(39)
def test_a_full_database(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: {"a": 1}})
    with store.alone() as db:
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        db.execute(f"PRAGMA max_page_count = {pages}")
    with pytest.raises(UserProblem, match="disk is full") as caught:
        for n in range(1000):
            scan(now, {Ask.make("ec2", "X", "us-east-1", N=f"{n}" * 500): {"n": n}})
    assert caught.value.code == "disk_full"
    with store.alone() as db:
        db.execute(f"PRAGMA max_page_count = {pages + 1000}")
    scan(now, {BUCKETS: {"b": 1}})  # goes on as soon as there is space
    assert newest(store, A, "us-east-1")[SERVERS].reply.content == {"a": 1}


@pytest.mark.row(39)
def test_no_space_for_a_file(
    store: Store, scan: Scan, now: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan(now, {SERVERS: {"a": 1}})

    def full(_: int) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(replies.os, "fsync", full)
        with pytest.raises(UserProblem, match="disk is full"):
            scan(now, {BUCKETS: {"b": 1}})
    assert set(newest(store, A, "us-east-1")) == {SERVERS}


def test_another_file_problem_is_not_called_a_full_disk(
    store: Store, scan: Scan, now: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_: int) -> None:
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(replies.os, "fsync", broken)
    with pytest.raises(OSError, match="Input/output"):
        scan(now, {SERVERS: {"a": 1}})
