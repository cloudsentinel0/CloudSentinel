"""What the person told us about a thing, a path or a finding. No scan deletes it."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from cloudsentinel.engine.result import MarkKind
from cloudsentinel.store.db import Store, from_text, to_text

INSTEAD_OF: Mapping[MarkKind, MarkKind] = {"important": "not_important", "not_important": "important"}


@dataclass(frozen=True, slots=True)
class Mark:
    subject: str  # an ARN, a path_key or the key of a finding
    kind: MarkKind
    value: str  # for "accepted": what the evidence was then
    note: str
    created_at: datetime


def marks(store: Store, account: str) -> list[Mark]:
    with store.read() as db:
        return [
            Mark(row["subject"], row["kind"], row["value"], row["note"], from_text(row["created_at"]))
            for row in db.execute(
                "SELECT * FROM mark WHERE account_id = ? ORDER BY subject, kind",
                (account,),
            )
        ]


def set_mark(store: Store, account: str, mark: Mark) -> None:
    """The same mark again replaces the old one. A thing can't be important and unimportant."""
    with store.write() as db:
        if other := INSTEAD_OF.get(mark.kind):
            db.execute(
                "DELETE FROM mark WHERE account_id = ? AND subject = ? AND kind = ?",
                (account, mark.subject, other),
            )
        db.execute(
            "INSERT INTO mark (account_id, subject, kind, value, note, created_at) VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (account_id, subject, kind) DO UPDATE"
            " SET value = excluded.value, note = excluded.note, created_at = excluded.created_at",
            (account, mark.subject, mark.kind, mark.value, mark.note, to_text(mark.created_at)),
        )


def remove_mark(store: Store, account: str, subject: str, kind: MarkKind) -> bool:
    """False: there was none."""
    with store.write() as db:
        gone = db.execute(
            "DELETE FROM mark WHERE account_id = ? AND subject = ? AND kind = ?", (account, subject, kind)
        )
    return gone.rowcount > 0
