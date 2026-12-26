"""Which scans were made. Reads only, `replies.py` writes them."""

from dataclasses import dataclass
from datetime import datetime

from cloudsentinel.store.db import Store, from_text


@dataclass(frozen=True, slots=True)
class ScanRow:
    id: str
    account: str
    service: str
    region: str
    status: str
    started_at: datetime
    ended_at: datetime | None
    rounds: int
    calls: dict[str, int]  # status -> how many. Only those that occurred
    error: str | None  # a Problem as JSON


def account_names(store: Store) -> dict[str, str | None]:
    """The sign-in that each account was last scanned with: "lab"."""
    with store.read() as db:
        return {row["id"]: row["name"] for row in db.execute("SELECT id, name FROM account")}


def scans(store: Store, *, account: str | None = None, scan: str | None = None) -> list[ScanRow]:
    """Newest first: all, those of one account, or the one with this ID."""
    with store.read() as db:
        rows = db.execute(
            "SELECT * FROM scan WHERE (?1 IS NULL OR account_id = ?1) AND (?2 IS NULL OR id = ?2)"
            " ORDER BY started_at DESC, rowid DESC",
            (account, scan),
        ).fetchall()
        calls: dict[str, dict[str, int]] = {row["id"]: {} for row in rows}
        for one in db.execute(
            "SELECT scan_id, reply.status, count(*) AS n FROM reply JOIN scan ON scan.id = scan_id"
            " WHERE (?1 IS NULL OR scan.account_id = ?1) AND (?2 IS NULL OR scan.id = ?2)"
            " GROUP BY scan_id, reply.status ORDER BY n DESC, reply.status",
            (account, scan),
        ):
            calls[one["scan_id"]][one["status"]] = one["n"]
    return [
        ScanRow(
            row["id"],
            row["account_id"],
            row["service"],
            row["region"],
            row["status"],
            from_text(row["started_at"]),
            from_text(row["ended_at"]) if row["ended_at"] else None,
            row["rounds"],
            calls[row["id"]],
            row["error"],
        )
        for row in rows
    ]
