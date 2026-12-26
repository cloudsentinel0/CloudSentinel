"""Results on the disk."""

from dataclasses import replace
from datetime import timedelta

import pytest
from ended import called, now_shown, scanned
from scans import ACCOUNT, Lab, moved, refused
from variants import CUSTOMERS, Copy, lab, open_ports, without_bucket

from cloudsentinel.errors import UserProblem
from cloudsentinel.outcome import conclude_scan
from cloudsentinel.report.notices import HowItEnded
from cloudsentinel.settings import Settings
from cloudsentinel.store import files
from cloudsentinel.store.replies import clean_up, forget, save_reply, start_scan
from cloudsentinel.store.results import (
    FOLDER,
    history,
    last_result,
    last_results,
    paths_per_scan,
    regions,
)

TO_CUSTOMERS = "Through the server to customer records"


@pytest.fixture(autouse=True)
def at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("cloudsentinel.scan.LET_IT_SETTLE", 0)


@pytest.fixture
def on(lab: Lab) -> Lab:
    """By another name, because `lab()` makes an account here."""
    return lab


def everywhere_refused() -> Copy:
    account = lab()
    account.replies = {ask: r if ask.service == "sts" else refused(ask) for ask, r in account.replies.items()}
    return account


def rows(on: Lab, table: str) -> int:
    with on.store.read() as db:
        return int(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])  # noqa: S608


def test_a_scan_ends_with_a_result(on: Lab) -> None:
    scan = scanned(on, lab())
    found = now_shown(on)
    assert (found.scan_id, found.complete, len(found.paths)) == (scan.id, True, 3)
    assert scan.kinds[-1] == "done"
    assert paths_per_scan(on.store) == {scan.id: 3}
    # Each proof can be opened, because its reply is kept with the result
    with on.store.read() as db:
        kept = {r["reply_id"] for r in db.execute("SELECT reply_id FROM analysis_reply")}
    proofs = {p.reply_id for path in found.paths for s in path.steps for c in s.checks for p in c.proofs}
    assert proofs - {0, None} <= kept
    assert proofs - {0, None}


def test_who_we_are_is_no_result(on: Lab) -> None:
    """A scan that ends right after the sign-in must not hide the good one before it."""
    first = scanned(on, lab())
    now = on.time.now()
    empty = start_scan(
        on.store,
        account=ACCOUNT,
        service="ec2",
        region="us-east-1",
        caller_arn="arn",
        redactor_version=1,
        now=now,
    )
    who = next(r for ask, r in lab().replies.items() if ask.service == "sts")
    save_reply(on.store, empty, replace(who, read_at=now))
    conclude_scan(on.store, empty, HowItEnded("stopped"), Settings(), on.time.now())
    assert now_shown(on).scan_id == first.id


def test_a_refused_account_still_gets_a_result(on: Lab) -> None:
    """It says that we couldn't look. That is news."""
    scanned(on, everywhere_refused())
    found = now_shown(on)
    assert found.paths == []
    assert "servers_not_read" in {n.kind for n in found.notices}


def test_the_newest_and_the_one_of_a_moment(on: Lab) -> None:
    first = scanned(on, lab())
    between = on.time.now()
    on.time.seconds += 60
    second = scanned(on, lab(open_ports()))
    assert now_shown(on).scan_id == second.id
    then = last_result(on.store, ACCOUNT, "us-east-1", between)
    assert then
    assert then.scan_id == first.id
    assert last_result(on.store, ACCOUNT, "us-east-1", between - timedelta(days=9)) is None
    assert last_result(on.store, "aws:444455556666", "us-east-1") is None


def test_every_region_has_its_own(on: Lab) -> None:
    scanned(on, lab())
    there = lab()
    there.replies = {r.ask: r for r in moved(there.replies.values(), "eu-west-1")}
    scanned(on, there, region="eu-west-1")
    assert regions(on.store, ACCOUNT) == ["eu-west-1", "us-east-1"]
    assert [r.region for r in last_results(on.store, ACCOUNT)] == ["eu-west-1", "us-east-1"]


def test_the_history_of_one_path(on: Lab) -> None:
    first = scanned(on, lab())
    key = called(now_shown(on), TO_CUSTOMERS).path_key
    second = scanned(on, lab())
    scanned(on, lab(without_bucket(CUSTOMERS)))
    assert [s.scan for s in history(on.store, ACCOUNT, key)] == [second.id, first.id]
    assert history(on.store, "aws:444455556666", key) == []


def test_a_damaged_result_says_so(on: Lab) -> None:
    """The one before it would look like the newest."""
    scanned(on, lab())
    with on.store.read() as db:
        name = db.execute("SELECT result_hash FROM analysis").fetchone()[0]
    files.where(on.store.folder / FOLDER, name).write_bytes(b"x")
    with pytest.raises(UserProblem) as told:
        last_result(on.store, ACCOUNT, "us-east-1")
    assert told.value.code == "data_damaged"


def test_results_go_with_their_scans(on: Lab) -> None:
    for _ in range(3):
        scanned(on, lab())
    clean_up(on.store, keep=1)
    assert rows(on, "analysis") == 1
    assert len(now_shown(on).paths) == 3
    assert len([f for f in (on.store.folder / FOLDER).rglob("*") if f.is_file()]) == 1
    forget(on.store, ACCOUNT)
    assert [rows(on, t) for t in ("analysis", "path", "finding", "analysis_reply")] == [0] * 4
    assert [f for f in (on.store.folder / FOLDER).rglob("*") if f.is_file()] == []
