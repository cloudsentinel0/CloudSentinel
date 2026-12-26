"""A finished result from saved replies, without a database: `from results import finish`."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pictures import HERE, picture
from variants import ACCOUNT, Copy, lab

from cloudsentinel.engine.result import MarkKind, Result
from cloudsentinel.report.conclude import Given, conclude
from cloudsentinel.report.gaps import Source
from cloudsentinel.report.notices import HowItEnded
from cloudsentinel.settings import Settings


@dataclass(frozen=True)
class Mark:
    subject: str
    kind: MarkKind
    value: str = ""
    note: str = ""
    created_at: datetime = field(default=datetime.fromisoformat("2026-12-24T09:00:00+00:00"))


def finish(
    account: Copy | None = None,
    *marks: Mark,
    ended: HowItEnded | None = None,
    scanned: dict[str, int] | None = None,
    who: str = ACCOUNT,
    **settings: Any,
) -> Result:
    replies = list((account or lab()).replies.values())
    given = Given(
        account=who,
        region=HERE,
        service="ec2",
        scan_id="20261224T101500Z-7f3a",
        as_of=max(r.read_at for r in replies) + timedelta(seconds=5),
        ended=ended or HowItEnded("done"),
        app="0.0.0",
        answers=replies,
        sources={str(r.ask): Source(n, r.read_at) for n, r in enumerate(replies, 1)},
        marks=_all(marks),
        scanned=scanned,
    )
    return conclude(picture(*replies), given, Settings(**settings))


def _all(marks: Sequence[Mark]) -> list[Mark]:
    return list(marks)
