"""Reads one call to its last page, and never calls a list complete that isn't."""

import base64
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Event
from typing import Any

from botocore.client import BaseClient
from botocore.exceptions import BotoCoreError, ClientError, PaginationError

from cloudsentinel.collect.catalogue import Call

# What AWS calls "there is more". In a reply that should be complete, each of them says that it isn't.
TOKENS = (
    "NextToken",
    "nextToken",
    "Marker",
    "NextMarker",
    "ContinuationToken",
    "position",
    "LastEvaluatedTableName",
)
CUT = ("IsTruncated", "Truncated")
MOST_EMPTY = 1000  # pages in a row without a row. AWS may send some, but not for ever


class Stopped(Exception):
    """Somebody pressed Stop before anything came back. The call counts as not made."""


@dataclass(slots=True)
class Pages:
    content: dict[str, Any]
    count: int  # pages
    rows: int | None
    why_cut: str | None = None  # why it isn't complete
    error: Exception | None = None  # what AWS said when a later page failed


def read_pages(
    client: BaseClient,
    call: Call,
    params: Mapping[str, Any],
    *,
    most: int,
    stop: Event,
    turn: Callable[[], None],
) -> Pages:
    """`turn` waits until we may send the next page. An error on the first page is raised, a later one only cuts."""
    pages = _by_boto(client, call, params) if call.page == "auto" else _by_hand(client, call, params)

    def following() -> dict[str, Any] | None:
        if stop.is_set():
            raise Stopped
        turn()
        return next(pages, None)

    first = following()
    if first is None:
        raise ValueError(f"{call.name} gave no page at all")
    out = Pages(first, 1, _count(first, call) if call.rows else None)
    out.why_cut, out.error = _read_the_rest(out, call, first, following, most)
    _tidy(out.content)
    return out


def _read_the_rest(
    out: Pages, call: Call, page: dict[str, Any], following: Callable[[], dict[str, Any] | None], most: int
) -> tuple[str | None, Exception | None]:
    """Adds page after page to `out`. Says why it isn't complete, if it isn't."""
    seen: set[str] = set()
    empty = 0
    while token := _token(page, call):
        empty = 0 if _count(page, call) else empty + 1
        if call.page in ("one", "all"):
            return "AWS says there is more, and we didn't expect that", None
        if token in seen or empty >= MOST_EMPTY:
            return "AWS repeated a page", None
        if (out.rows or 0) >= most:
            return f"stopped at {most:,}", None
        seen.add(token)
        try:
            more = following()
        except Stopped:
            return "stopped early", None
        except PaginationError:  # boto3 noticed the repeated page before we did
            return "AWS repeated a page", None
        except (BotoCoreError, ClientError) as error:
            return f"page {out.count + 1} failed", error
        if more is None:
            break
        page = more
        _join(out.content, page, call.rows)
        out.count += 1
        out.rows = (out.rows or 0) + _count(page, call)
    return None, None


def _count(page: Mapping[str, Any], call: Call) -> int:
    return sum(len(_dig(page, rows) or []) for rows in call.rows)


def _by_boto(client: BaseClient, call: Call, params: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    config = {"PageSize": call.size} if call.size else {}
    yield from client.get_paginator(_method(client, call)).paginate(**params, PaginationConfig=config)


def _by_hand(client: BaseClient, call: Call, params: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    send = getattr(client, _method(client, call))
    page = send(**params)
    yield page
    while call.page not in ("one", "all") and (token := _dig(page, call.page)):
        page = send(**params, **{token_parameter(call.page): token})
        yield page


def token_parameter(token: str) -> str:
    """The reply says "VpcOriginList.NextMarker", the next request says "Marker"."""
    last = token.rsplit(".", 1)[-1]
    return "Marker" if last == "NextMarker" else last


def _method(client: BaseClient, call: Call) -> str:
    return next(
        m for m, operation in client.meta.method_to_api_mapping.items() if operation == call.operation
    )


def _dig(page: Mapping[str, Any], path: str) -> Any:
    value: Any = page
    for part in path.split("."):
        value = value.get(part) if isinstance(value, Mapping) else None
    return value


def _token(page: Mapping[str, Any], call: Call) -> str | None:
    """What says that there is more, as text."""
    if call.page not in ("auto", "one", "all"):
        token = _dig(page, call.page)
        return str(token) if token else None
    if found := [str(page[t]) for t in TOKENS if page.get(t)]:
        return found[0]
    return "cut" if call.page != "auto" and any(page.get(c) for c in CUT) else None


def _join(content: dict[str, Any], page: Mapping[str, Any], lists: tuple[str, ...]) -> None:
    for path in lists:
        *above, last = path.split(".")
        home = content
        for part in above:
            home = home.setdefault(part, {})
        home.setdefault(last, []).extend(_dig(page, path) or [])


def _tidy(content: dict[str, Any]) -> None:
    """Takes out what is about sending. Tokens differ each time, so equal replies would look different."""
    for name in ("ResponseMetadata", *TOKENS, *CUT):
        content.pop(name, None)
    for value in content.values():
        if isinstance(value, dict):  # CloudFront puts its list, and the token, one level down
            for name in (*TOKENS, *CUT):
                value.pop(name, None)


def plain(value: Any) -> Any:
    """As JSON can hold it. Times become UTC text."""
    match value:
        case dict():
            return {k: plain(v) for k, v in value.items()}
        case list() | tuple():
            return [plain(v) for v in value]
        case datetime():
            return value.astimezone(UTC).isoformat()
        case bytes() | bytearray():
            return base64.b64encode(value).decode()
    return value
