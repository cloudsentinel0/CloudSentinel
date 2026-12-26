"""A picture made of saved replies: `from pictures import picture`."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from cloudsentinel.account.picture import Picture
from cloudsentinel.collect.asks import Ask, Reply

HERE = "us-east-1"


@dataclass(frozen=True)
class Known:
    reply: Reply
    refused_at: datetime | None = None


def picture(
    *replies: Reply,
    is_fresh: Callable[[Known], bool] = lambda _: True,
    refused_since: frozenset[Ask] = frozenset(),
) -> Picture[Known]:
    known = {r.ask: Known(r, r.read_at if r.ask in refused_since else None) for r in replies}
    return Picture(known, region=HERE, is_fresh=is_fresh)
