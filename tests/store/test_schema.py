"""The tables, and databases that are older or newer than this program."""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from cloudsentinel.collect.asks import Status
from cloudsentinel.errors import UserProblem
from cloudsentinel.store.db import DATABASE, SCRIPTS, Store, from_text, migrate, open_store, to_text


def test_the_database_is_strict_and_checks_its_links(store: Store) -> None:
    with store.write() as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            db.execute("INSERT INTO mark VALUES ('nobody', 's', 'important', '', '', '')")
        tables = db.execute("SELECT name, strict FROM pragma_table_list WHERE schema = 'main'").fetchall()
        assert [t["name"] for t in tables if not t["strict"] and not t["name"].startswith("sqlite_")] == []


def test_every_status_is_allowed_in_the_table(store: Store, now: datetime) -> None:
    sql = SCRIPTS[0].read_text().split("CREATE TABLE reply")[1].split("status IN (")[1].split(")")[0]
    assert {s.strip(" '") for s in sql.split(",")} == set(Status)


def test_content_and_status_must_fit(store: Store) -> None:
    with store.write() as db:
        db.execute("INSERT INTO account VALUES ('a', 'local', '1', NULL, '')")
        db.execute(
            "INSERT INTO scan VALUES ('s', 'a', 'ec2', 'r', 'done', '', NULL, 0, 0, '', '', '', 1, NULL)"
        )
        for status, content in (("ok", None), ("denied", "abc")):
            with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
                db.execute(
                    "INSERT INTO reply (account_id, scan_id, region, service, operation, params, status, read_at,"
                    " content_hash) VALUES ('a', 's', 'r', 'x', 'y', '{}', ?, '', ?)",
                    (status, content),
                )


def test_a_reader_cannot_write_and_sees_one_moment(store: Store) -> None:
    with store.read() as reader:
        assert reader.execute("SELECT count(*) FROM account").fetchone()[0] == 0
        with store.write() as db:
            db.execute("INSERT INTO account VALUES ('a', 'local', '1', NULL, '')")
        assert reader.execute("SELECT count(*) FROM account").fetchone()[0] == 0
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            reader.execute("DELETE FROM account")
    with store.read() as reader:
        assert reader.execute("SELECT count(*) FROM account").fetchone()[0] == 1


def test_a_failed_write_leaves_nothing_behind(store: Store) -> None:
    with pytest.raises(ZeroDivisionError), store.write() as db:
        db.execute("INSERT INTO account VALUES ('a', 'local', '1', NULL, '')")
        1 / 0  # noqa: B018
    with store.write() as db:
        assert db.execute("SELECT count(*) FROM account").fetchone()[0] == 0


@pytest.mark.row(61)
def test_a_newer_database_is_not_touched(data_folder: Path, now: datetime) -> None:
    open_store(data_folder, now).close()
    file = data_folder / DATABASE
    with closing(sqlite3.connect(file, autocommit=True)) as db:
        db.execute("PRAGMA user_version = 99")
    before = file.read_bytes()
    with pytest.raises(UserProblem, match="newer version") as caught:
        open_store(data_folder, now)
    assert caught.value.code == "data_newer"
    assert file.read_bytes() == before
    assert not (data_folder / "backup").exists()


def test_an_older_database_is_copied_first_and_then_brought_up_to_date(tmp_path: Path, now: datetime) -> None:
    second = tmp_path / "002.sql"
    second.write_text("ALTER TABLE account ADD COLUMN colour TEXT;")
    with closing(sqlite3.connect(tmp_path / "db", autocommit=True)) as db:
        migrate(db, tmp_path / "backup", now)
        assert not (tmp_path / "backup").exists()  # a new database has nothing to copy
        db.execute("INSERT INTO account VALUES ('a', 'local', '1', 'lab', '')")
        migrate(db, tmp_path / "backup", now, [*SCRIPTS, second])
        assert db.execute("PRAGMA user_version").fetchone()[0] == 2
        assert db.execute("SELECT name, colour FROM account").fetchone() == ("lab", None)
    (copy,) = (tmp_path / "backup").iterdir()
    with closing(sqlite3.connect(copy)) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        assert db.execute("SELECT name FROM account").fetchone() == ("lab",)


def test_a_broken_upgrade_changes_nothing(tmp_path: Path, now: datetime) -> None:
    second = tmp_path / "002.sql"
    second.write_text("ALTER TABLE account ADD COLUMN colour TEXT; SELECT * FROM no_such_table;")
    with closing(sqlite3.connect(tmp_path / "db", autocommit=True)) as db:
        migrate(db, tmp_path / "backup", now)
        with pytest.raises(sqlite3.OperationalError, match="no_such_table"):
            migrate(db, tmp_path / "backup", now, [*SCRIPTS, second])
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        assert "colour" not in [r[1] for r in db.execute("PRAGMA table_info(account)")]


def test_a_file_that_is_no_database(data_folder: Path, now: datetime) -> None:
    (data_folder / DATABASE).write_text("not a database at all " * 100)
    with pytest.raises(UserProblem) as caught:
        open_store(data_folder, now)
    assert caught.value.code == "data_damaged"


def test_times_sort_as_text() -> None:
    noon = datetime(2026, 1, 15, 12, tzinfo=UTC)
    moments = [
        noon,
        noon + timedelta(milliseconds=5),
        noon + timedelta(seconds=1),
        noon + timedelta(days=300),
    ]
    assert sorted(map(to_text, moments)) == [to_text(m) for m in moments]
    assert [from_text(to_text(m)) for m in moments] == moments
    assert to_text(noon.astimezone(timezone(timedelta(hours=5)))) == "2026-01-15T12:00:00.000Z"
    with pytest.raises(ValueError, match="time zone"):
        to_text(datetime(2026, 1, 15))
