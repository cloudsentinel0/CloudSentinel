"""Replies from AWS: save them, and find what counts right now.

They are the only truth. Servers, roles and paths are worked out from them each time and never saved as a second truth.
"""

import gzip
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import zlib
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from importlib.metadata import version
from pathlib import Path
from typing import Any, Literal

from cloudsentinel.collect.asks import COMPLETE, GLOBAL, WITH_CONTENT, Ask, Reply, Status
from cloudsentinel.collect.catalogue import ListOf, lists
from cloudsentinel.ids import split_account_id
from cloudsentinel.store.db import Store, from_text, to_text

ScanEnd = Literal["done", "partial", "stopped", "failed", "interrupted"]

CAN_BE_FINISHED = timedelta(hours=1)
BEFORE_AWS = "2000-01-01T00:00:00Z"


# ---- one scan


def start_scan(
    store: Store,
    *,
    account: str,
    service: str,
    region: str,
    caller_arn: str,
    redactor_version: int,
    now: datetime,
    name: str | None = None,
) -> str:
    """Notes that a scan began and gives its ID. `name` is the sign-in that was used, "lab"."""
    _, number = split_account_id(account)
    scan = f"{now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(2)}"
    with store.write() as db:
        db.execute(
            "INSERT INTO account (id, number, name, first_seen) VALUES (?, ?, ?, ?)"
            " ON CONFLICT (id) DO UPDATE SET name = coalesce(excluded.name, name)",
            (account, number, name, to_text(now)),
        )
        db.execute(
            "INSERT INTO scan (id, account_id, service, region, status, started_at, caller_arn, app_version,"
            " botocore_version, redactor_version) VALUES (?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)",
            (
                scan,
                account,
                service,
                region,
                to_text(now),
                caller_arn,
                version("cloudsentinel"),
                version("botocore"),
                redactor_version,
            ),
        )
    return scan


def save_reply(store: Store, scan: str, reply: Reply) -> int:
    """Contents first, then the row. A crash in between leaves at worst a file that nobody uses."""
    with store.alone():
        content = None if reply.content is None else _put(store.folder, reply.content)
        with store.write() as db:
            row = db.execute(
                "INSERT INTO reply (account_id, scan_id, region, service, operation, params, status, error_code,"
                " error_text, read_at, took_ms, pages, row_count, content_hash)"
                " SELECT account_id, id, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM scan WHERE id = ? RETURNING id",
                (
                    reply.ask.region,
                    reply.ask.service,
                    reply.ask.operation,
                    _json(dict(reply.ask.params)),
                    reply.status,
                    reply.error_code,
                    reply.error_text,
                    to_text(reply.read_at),
                    reply.took_ms,
                    reply.pages,
                    reply.rows,
                    content,
                    scan,
                ),
            ).fetchone()
    if row is None:
        raise KeyError(f"no scan {scan}")
    return int(row["id"])


def end_scan(
    store: Store,
    scan: str,
    status: ScanEnd,
    *,
    now: datetime,
    rounds: int,
    hit_limit: bool = False,
    error: str | None = None,
) -> None:
    with store.write() as db:
        db.execute(
            "UPDATE scan SET status = ?, ended_at = ?, rounds = ?, hit_limit = ?, error = ? WHERE id = ?",
            (status, to_text(now), rounds, int(hit_limit), error, scan),
        )


def tried(store: Store, scan: str) -> set[Ask]:
    """What this scan already asked, whatever came back. Each ask is made once per scan."""
    with store.read() as db:
        return {_ask(row) for row in db.execute("SELECT * FROM reply WHERE scan_id = ?", (scan,))}


def cut_off(
    store: Store, account: str, region: str, now: datetime, *, before: str | None = None
) -> datetime | None:
    """When the last scan here began, if it was cut off less than an hour ago. What it read still counts as read now.

    Otherwise a scan that takes longer than a sign-in lasts could never end. `before`: the last one before this scan.
    """
    with store.read() as db:
        row = db.execute(
            "SELECT status, started_at, (SELECT max(read_at) FROM reply WHERE scan_id = scan.id) AS last"
            " FROM scan WHERE account_id = ?1 AND region = ?2"
            " AND (?3 IS NULL OR rowid < (SELECT rowid FROM scan WHERE id = ?3))"
            " ORDER BY started_at DESC, rowid DESC LIMIT 1",
            (account, region, before),
        ).fetchone()
    if row is None or row["status"] not in ("interrupted", "partial") or row["last"] is None:
        return None
    return from_text(row["started_at"]) if now - from_text(row["last"]) < CAN_BE_FINISHED else None


@dataclass(frozen=True, slots=True)
class Answer:
    """What came back in the end, without the contents."""

    ask: Ask
    status: Status
    error_code: str | None
    error_text: str | None


def last_answers(store: Store, account: str, region: str) -> list[Answer] | None:
    """What the newest scan here asked, and the last answer to each question. None: nothing was ever read here.

    A scan that finishes a cut-off one asks only for the rest, so both count. One that read nothing doesn't count:
    a sign-in that fails must not hide the good scan before it.
    """
    with store.read() as db:
        rows = db.execute(
            "SELECT id, started_at FROM scan WHERE account_id = ? AND region = ?"
            " AND EXISTS (SELECT 1 FROM reply WHERE scan_id = scan.id) ORDER BY started_at DESC, rowid DESC LIMIT 2",
            (account, region),
        ).fetchall()
    if not rows:
        return None
    newest_one, *before = rows
    started = from_text(newest_one["started_at"])
    went_on = before and cut_off(store, account, region, started, before=newest_one["id"])
    scans = [row["id"] for row in (rows if went_on else rows[:1])]
    last: dict[Ask, Answer] = {}
    with store.read() as db:
        for scan in reversed(scans):
            for row in db.execute("SELECT * FROM reply WHERE scan_id = ? ORDER BY read_at, id", (scan,)):
                ask = _ask(row)
                last[ask] = Answer(ask, Status(row["status"]), row["error_code"], row["error_text"])
    return list(last.values())


# ---- what do we know right now?


@dataclass(frozen=True, slots=True)
class Known:
    reply: Reply  # the newest one with usable contents, else the newest refusal
    reply_id: int
    refused_at: datetime | None = None  # a later try that failed: we knew it once and couldn't check it again
    refusal_id: int | None = None
    redactor_version: int = 0  # what took the logins out of it


def may_reuse(known: Known, *, since: datetime, redactor_version: int) -> bool:
    """May a scan take this as it is and not ask AWS again? Never if an older version looked for logins in it."""
    return (
        known.reply.status in COMPLETE
        and known.refused_at is None
        and known.reply.read_at >= since
        and known.redactor_version >= redactor_version
    )


@dataclass(frozen=True, slots=True)
class _Row:
    id: int
    ask: Ask
    status: Status
    read_at: datetime
    row: sqlite3.Row


def newest(
    store: Store,
    account: str,
    region: str,
    as_of: datetime | None = None,
) -> dict[Ask, Known]:
    """For every call the reply that counts, whichever scan it came from. `as_of` gives an earlier moment."""
    # A bucket in another region has its key there. The region is part of the ask, so nothing gets mixed up
    until = "9999" if as_of is None else to_text(as_of)
    by_ask: dict[Ask, list[_Row]] = defaultdict(list)
    with store.read() as db:
        for row in db.execute(
            "SELECT reply.*, scan.redactor_version FROM reply JOIN scan ON scan.id = scan_id WHERE reply.account_id = ?"
            " AND (reply.region IN (?, ?) OR reply.service = 'kms') AND read_at <= ? ORDER BY read_at, reply.id",
            (account, region, GLOBAL, until),
        ):
            ask = _ask(row)
            by_ask[ask].append(_Row(row["id"], ask, Status(row["status"]), from_text(row["read_at"]), row))

    for kind in lists():
        _drop_the_dead(store.folder, by_ask, kind)
    found = {ask: _pick(store.folder, rows) for ask, rows in by_ask.items()}
    return {ask: known for ask, known in found.items() if known is not None}


def _pick(folder: Path, rows: list[_Row]) -> Known | None:
    """The newest complete reply. Else what came of a partial one. Else the newest refusal."""
    for usable in (COMPLETE, WITH_CONTENT):
        for at in range(len(rows) - 1, -1, -1):
            if rows[at].status in usable and (reply := _reply(folder, rows[at])):
                cleaned = rows[at].row["redactor_version"]
                if at + 1 < len(rows):
                    return Known(reply, rows[at].id, rows[-1].read_at, rows[-1].id, cleaned)
                return Known(reply, rows[at].id, redactor_version=cleaned)
    for row in reversed(rows):
        if row.status not in WITH_CONTENT and (reply := _reply(folder, row)):
            return Known(reply, row.id, redactor_version=row.row["redactor_version"])
    return None


def _drop_the_dead(folder: Path, by_ask: dict[Ask, list[_Row]], kind: ListOf) -> None:
    """Forgets replies about things that are gone, or that were made again under the same name."""
    for listed in [a for a in by_ask if (a.service, a.operation) == (kind.service, kind.operation)]:
        known = _pick(folder, by_ask[listed])
        things = known.reply.content.get(kind.rows) if known and known.reply.content else None
        if known is None or things is None:
            continue  # refused, or an odd reply without its list: nobody knows, so nothing is dropped
        # While AWS is still making a thing, it may have no time yet. Then only its name counts.
        born = {t[kind.name]: datetime.fromisoformat(t.get(kind.born) or BEFORE_AWS) for t in things}
        for ask in list(by_ask):
            name = dict(ask.params).get(kind.param)
            if ask.service == kind.service and ask.region == listed.region and isinstance(name, str):
                by_ask[ask] = [
                    r for r in by_ask[ask] if _still_counts(r.read_at, born.get(name), known.reply)
                ]


def _still_counts(read_at: datetime, born: datetime | None, listed: Reply) -> bool:
    if born is not None:
        return born <= read_at
    # Not in the list. A list with missing pages proves nothing, and neither does one that is older than the reply.
    return listed.status not in COMPLETE or read_at > listed.read_at


# ---- contents


def load(folder: Path, content_hash: str) -> dict[str, Any] | None:
    """None if the file is missing or damaged. Then we don't know, which is not the same as "nothing there"."""
    try:
        raw = gzip.decompress(_file(folder, content_hash).read_bytes())
    except (OSError, EOFError, zlib.error):
        return None
    if hashlib.sha256(raw).hexdigest() != content_hash:
        return None
    content: dict[str, Any] = json.loads(raw)
    return content


def _put(folder: Path, content: dict[str, Any]) -> str:
    """Saves contents under their own fingerprint, so the same reply from ten scans is one file."""
    raw = _json(content).encode()
    content_hash = hashlib.sha256(raw).hexdigest()
    if load(folder, content_hash) is None:
        file = _file(folder, content_hash)
        file.parent.mkdir(parents=True, exist_ok=True)
        part = file.with_name(f"{content_hash}.{threading.get_ident()}.part")
        with part.open("wb") as f:
            f.write(gzip.compress(raw, mtime=0))
            f.flush()
            os.fsync(f.fileno())
        part.replace(file)
    return content_hash


def _file(folder: Path, content_hash: str) -> Path:
    return folder / "raw" / content_hash[:2] / f"{content_hash}.json.gz"


def _json(value: object) -> str:
    """One way to write it down, so equal contents have equal fingerprints."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _ask(row: sqlite3.Row) -> Ask:
    return Ask.make(row["service"], row["operation"], row["region"], **json.loads(row["params"]))


def _reply(folder: Path, row: _Row) -> Reply | None:
    content = None
    if row.status in WITH_CONTENT and (content := load(folder, row.row["content_hash"])) is None:
        return None
    r = row.row
    return Reply(
        row.ask,
        row.status,
        content,
        row.read_at,
        r["error_code"],
        r["error_text"],
        r["pages"],
        r["row_count"],
        r["took_ms"],
    )


# ---- keeping and deleting


def clean_up(store: Store, keep: int = 30) -> None:
    """Keeps the last scans of each account and region, and every older reply that something still needs.

    Needed is what a kept result rests on, and what we know right now. Without the second, thirty EC2 scans would push
    out the one S3 scan from last month.
    """
    with store.alone():
        with store.read() as db:
            places = [tuple(r) for r in db.execute("SELECT DISTINCT account_id, region FROM scan")]
        known = [k for account, region in places for k in newest(store, account, region).values()]
        ids = {i for k in known for i in (k.reply_id, k.refusal_id) if i is not None}
        with store.write() as db:
            db.execute("CREATE TEMP TABLE kept (scan TEXT PRIMARY KEY)")
            db.execute("CREATE TEMP TABLE needed (reply INTEGER PRIMARY KEY)")
            db.execute(
                "INSERT INTO kept SELECT id FROM (SELECT id, row_number() OVER"
                " (PARTITION BY account_id, region ORDER BY started_at DESC, rowid DESC) AS n FROM scan) WHERE n <= ?",
                (keep,),
            )
            db.execute("DELETE FROM analysis WHERE scan_id NOT IN (SELECT scan FROM kept)")
            db.executemany("INSERT INTO needed VALUES (?)", [(i,) for i in sorted(ids)])
            db.execute("INSERT OR IGNORE INTO needed SELECT reply_id FROM analysis_reply")
            db.execute(
                "DELETE FROM reply WHERE scan_id NOT IN (SELECT scan FROM kept)"
                " AND id NOT IN (SELECT reply FROM needed)"
            )
            db.execute(
                "DELETE FROM scan WHERE id NOT IN (SELECT scan FROM kept) AND id NOT IN (SELECT scan_id FROM reply)"
            )
            db.execute("DROP TABLE kept")
            db.execute("DROP TABLE needed")
        _delete_unused_files(store)


def forget(store: Store, account: str) -> tuple[int, int]:
    """Deletes everything about one account. Gives the number of scans and files that are gone."""
    with store.alone() as writer:
        with store.write() as db:
            scans = db.execute("SELECT count(*) FROM scan WHERE account_id = ?", (account,)).fetchone()[0]
            db.execute("DELETE FROM account WHERE id = ?", (account,))
            db.execute(
                "DELETE FROM explanation"
            )  # belongs to no account, so nobody can tell which are about this one
        files = _delete_unused_files(store)
        for copy in (store.folder / "backup").glob("*.sqlite"):
            copy.unlink()
            files += 1
        writer.execute("VACUUM")  # deleted rows stay in the file until it is written again
        writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return scans, files


def _delete_unused_files(store: Store) -> int:
    """Files of deleted rows, and what a crash left behind."""
    with store.read() as db:
        used = {
            r[0] for r in db.execute("SELECT content_hash FROM reply UNION SELECT result_hash FROM analysis")
        }
    gone = 0
    for kind in ("raw", "results"):
        for file in (store.folder / kind).rglob("*"):
            if file.is_file() and (file.suffix == ".part" or file.name.split(".")[0] not in used):
                file.unlink()
                gone += 1
    return gone
