"""Finished results. They can always be worked out again from the replies, so nothing here is a second truth."""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from cloudsentinel.engine.result import Path, Result
from cloudsentinel.errors import UserProblem
from cloudsentinel.store import files
from cloudsentinel.store.db import Store, from_text, to_text

FOLDER = "results"
# A path that the person accepted, and whose evidence is still the same, isn't counted
COUNTS = "json_extract(body, '$.accepted.holds') IS NOT 1"


def save_result(store: Store, found: Result, *, replies: Iterable[int], now: datetime) -> None:
    """One result per scan: a mark works the last one out again, and then the new one takes its place."""
    ids = sorted(set(replies))
    with store.alone():
        saved = files.put(store.folder / FOLDER, found.model_dump_json().encode())
        with store.write() as db:
            db.execute("DELETE FROM analysis WHERE scan_id = ?", (found.scan_id,))
            db.execute(
                "INSERT INTO analysis (id, account_id, scan_id, created_at, as_of, rules_hash, engine_version,"
                " settings_hash, replies_hash, result_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    found.scan_id,
                    found.account,
                    found.scan_id,
                    to_text(now),
                    to_text(found.as_of),
                    found.versions.rules,
                    found.versions.engine,
                    found.versions.settings,
                    hashlib.sha256(json.dumps(ids).encode()).hexdigest(),
                    saved,
                ),
            )
            db.executemany("INSERT INTO analysis_reply VALUES (?, ?)", [(found.scan_id, i) for i in ids])
            db.executemany(
                "INSERT INTO path VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        found.scan_id,
                        p.variant_key,
                        p.path_key,
                        p.pair_key,
                        p.status,
                        p.severity.level,
                        p.start.id,
                        p.target.id,
                        p.change,
                        p.model_dump_json(),
                    )
                    for p in found.paths
                ],
            )
            db.executemany(
                "INSERT INTO finding VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        found.scan_id,
                        f.key,
                        f.kind,
                        f.thing.id,
                        f.severity.level,
                        f.change,
                        f.model_dump_json(),
                    )
                    for f in found.findings
                ],
            )


def last_result(store: Store, account: str, region: str, until: datetime | None = None) -> Result | None:
    """The newest one, or the one that was the newest at an earlier moment."""
    with store.read() as db:
        row = db.execute(
            "SELECT result_hash FROM analysis JOIN scan ON scan.id = scan_id"
            " WHERE analysis.account_id = ? AND region = ? AND as_of <= ? ORDER BY as_of DESC, scan.rowid DESC LIMIT 1",
            (account, region, "9999" if until is None else to_text(until)),
        ).fetchone()
    if row is None:
        return None
    raw = files.load(store.folder / FOLDER, row["result_hash"])
    if raw is None:  # an older one would look like the newest
        raise UserProblem("data_damaged", "The saved result of the last scan can't be read.", "Scan again.")
    return Result.model_validate_json(raw)


def regions(store: Store, account: str) -> list[str]:
    """Where there is a result. The newest first."""
    with store.read() as db:
        rows = db.execute(
            "SELECT region FROM analysis JOIN scan ON scan.id = scan_id WHERE analysis.account_id = ?"
            " GROUP BY region ORDER BY max(as_of) DESC, region",
            (account,),
        )
        return [row["region"] for row in rows]


def last_results(store: Store, account: str, until: datetime | None = None) -> list[Result]:
    """Of every region. The newest first."""
    found = [last_result(store, account, region, until) for region in regions(store, account)]
    return [one for one in found if one]


def paths_per_scan(store: Store) -> dict[str, int]:
    """Only for scans with a result: no result is not the same as no path."""
    with store.read() as db:
        rows = db.execute(
            "SELECT scan_id, (SELECT count(*) FROM path WHERE analysis_id = analysis.id"  # noqa: S608
            f" AND {COUNTS}) AS n FROM analysis"
        )
        return {row["scan_id"]: row["n"] for row in rows}


@dataclass(frozen=True, slots=True)
class PathThen:
    """One path as one scan saw it."""

    scan: str
    region: str
    as_of: datetime
    path: Path


def history(store: Store, account: str, path_key: str) -> list[PathThen]:
    """Every scan that saw it, with all variants. The newest first."""
    with store.read() as db:
        rows = db.execute(
            "SELECT scan_id, region, as_of, body FROM path JOIN analysis ON analysis.id = analysis_id"
            " JOIN scan ON scan.id = scan_id WHERE analysis.account_id = ? AND path_key = ?"
            " ORDER BY as_of DESC, scan.rowid DESC, path.rowid",
            (account, path_key),
        )
        return [
            PathThen(r["scan_id"], r["region"], from_text(r["as_of"]), Path.model_validate_json(r["body"]))
            for r in rows
        ]
