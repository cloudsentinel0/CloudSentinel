"""The data folder and the database in it. Only this package talks to SQLite."""

import errno
import fcntl
import json
import os
import sqlite3
import sys
import threading
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from cloudsentinel.errors import UserProblem

DATABASE = "cloudsentinel.sqlite"
# Version 1 is schema.sql. A change to the tables is a new file here, "002.sql", and never a change to an old one.
SCRIPTS = (Path(__file__).with_name("schema.sql"),)


def to_text(moment: datetime) -> str:
    """ "2026-01-15T12:00:00.000Z". Always the same length, so sorting the text sorts the time."""
    if moment.tzinfo is None:
        raise ValueError("a time without a time zone")
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def from_text(text: str) -> datetime:
    return datetime.fromisoformat(text)


def data_folder(override: Path | None = None) -> Path:
    """Where everything is saved. Never inside a git repo: one careless `git add .` would publish the account."""
    if override is None and (named := os.environ.get("CLOUDSENTINEL_DATA")):
        override = Path(named)
    if override is not None:
        folder = override.expanduser()
    elif sys.platform == "darwin":
        folder = Path.home() / "Library" / "Application Support" / "CloudSentinel"
    else:
        base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
        folder = Path(base) / "cloudsentinel"
    folder = folder.resolve()
    for parent in (folder, *folder.parents):
        if (parent / ".git").exists():
            raise UserProblem(
                "folder_in_git",
                f"The data folder {folder} is inside the git repo {parent}, so your account's data could be published.",
                "Choose a folder outside of it with --data FOLDER.",
            )
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise UserProblem(
            "folder_not_usable",
            f"The data folder {folder} can't be made: {error.strerror}.",
            "Choose another one with --data FOLDER.",
        ) from error
    return folder


@contextmanager
def disk_problems() -> Iterator[None]:
    """Turns "no space left" into a text that helps. What was saved before stays."""
    try:
        yield
    except (OSError, sqlite3.OperationalError) as error:
        full = (
            error.sqlite_errorcode == sqlite3.SQLITE_FULL
            if isinstance(error, sqlite3.OperationalError)
            else error.errno in {errno.ENOSPC, errno.EDQUOT}
        )
        if not full:
            raise
        raise UserProblem(
            "disk_full", "The disk is full.", "Free some space and scan again. What was already saved stays."
        ) from error


class Store:
    """One open data folder. All writes go through one connection, one after the other. Readers have their own."""

    def __init__(self, folder: Path, lock: TextIO, writer: sqlite3.Connection) -> None:
        self.folder = folder
        self._lock = lock
        self._writer = writer
        self._one_at_a_time = threading.RLock()

    @contextmanager
    def alone(self) -> Iterator[sqlite3.Connection]:
        """The writing connection, without a transaction. For work on files and rows that belong together."""
        with self._one_at_a_time, disk_problems():
            yield self._writer

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        """One transaction: everything inside is saved, or nothing."""
        with self.alone() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
            except BaseException:
                if (
                    db.in_transaction
                ):  # SQLite may have gone back by itself, for example when the disk is full
                    db.execute("ROLLBACK")
                raise

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        """A connection that can't change anything and sees one moment, also while somebody writes."""
        db = _connect(self.folder / DATABASE)
        try:
            db.execute("PRAGMA query_only = ON")
            db.execute("BEGIN")
            yield db
        finally:
            db.close()

    def listens_on(self, port: int) -> None:
        """For the text that a second start shows."""
        self._lock.seek(0)
        _write_lock(self._lock, {**json.loads(self._lock.read()), "port": port})

    def close(self) -> None:
        with self._one_at_a_time:
            self._writer.close()
            self._lock.close()


def open_store(folder: Path, now: datetime) -> Store:
    os.umask(0o077)  # from here on, every file of this program is for its owner only
    lock = _take_lock(folder, now)
    try:
        db = _connect(folder / DATABASE)
        try:
            with disk_problems():
                migrate(db, folder / "backup", now)
                db.execute("PRAGMA journal_mode = WAL")
                db.execute("PRAGMA foreign_keys = ON")
                # Whoever was scanning when the app ended can't finish it any more.
                db.execute("UPDATE scan SET status = 'interrupted' WHERE status = 'running'")
        except BaseException:
            db.close()
            raise
    except sqlite3.DatabaseError as error:
        lock.close()
        if isinstance(error, sqlite3.OperationalError):
            raise
        raise UserProblem(
            "data_damaged",
            f"The database in {folder} can't be read.",
            "Move that folder away and scan again, or put back the newest file from its backup folder.",
        ) from error
    except BaseException:
        lock.close()
        raise
    return Store(folder, lock, db)


def migrate(db: sqlite3.Connection, backup: Path, now: datetime, scripts: Sequence[Path] = SCRIPTS) -> None:
    """Brings the tables to the newest version, one script and one transaction at a time."""
    version = int(db.execute("PRAGMA user_version").fetchone()[0])
    if version > len(scripts):
        raise UserProblem(
            "data_newer",
            "The saved data was written by a newer version of CloudSentinel.",
            "Update CloudSentinel, or choose another folder with --data FOLDER. Nothing was changed.",
        )
    if 0 < version < len(scripts):
        backup.mkdir(exist_ok=True)
        with closing(sqlite3.connect(backup / f"version-{version}-{now:%Y%m%dT%H%M%SZ}.sqlite")) as copy:
            db.backup(copy)
    for number, script in enumerate(scripts[version:], start=version + 1):
        try:
            db.executescript(f"BEGIN;\n{script.read_text()}\nPRAGMA user_version = {number};\nCOMMIT;")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise


def _connect(file: Path) -> sqlite3.Connection:
    # autocommit: we say ourselves where a transaction begins and ends. Threads: the lock in Store takes care of that.
    db = sqlite3.connect(file, autocommit=True, check_same_thread=False, timeout=5)
    db.row_factory = sqlite3.Row
    return db


def _take_lock(folder: Path, now: datetime) -> TextIO:
    """One app per data folder. The lock ends with the process, so a crash leaves nothing behind."""
    lock = (folder / "app.lock").open("a+", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.seek(0)
        text = lock.read()
        lock.close()
        try:
            other = json.loads(text)
            since = f" since {_when(from_text(other['started_at']), now)}, process {other['process']}"
            since += f", on port {other['port']}" if other.get("port") else ""
        except (ValueError, KeyError, TypeError):  # it is just starting and hasn't written its line yet
            since = ""
        raise UserProblem(
            "already_running",
            f"CloudSentinel is already running with this data folder{since}.",
            "Press Enter in its terminal for a new link, or choose another folder with --data FOLDER.",
        ) from None
    _write_lock(lock, {"process": os.getpid(), "started_at": to_text(now)})
    return lock


def _write_lock(lock: TextIO, line: dict[str, object]) -> None:
    lock.truncate(0)
    lock.write(json.dumps(line))
    lock.flush()


def _when(started: datetime, now: datetime) -> str:
    """As a clock on the wall shows it. With the date, if that isn't today."""
    here = started.astimezone()
    return f"{here:%H:%M}" if here.date() == now.astimezone().date() else f"{here:%Y-%m-%d %H:%M}"
