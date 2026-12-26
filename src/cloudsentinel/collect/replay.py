"""Saved replies in place of AWS, for tests. An account is a folder with `replies.json`."""

import json
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from threading import Event
from typing import Any, Literal

from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.pages import Stopped

FIELDS = ("error_code", "error_text", "pages", "rows")


class NotSaved(LookupError):
    """The code asks for something that this account doesn't have. Save it there, or find out why it asks."""


class ReplayReader:
    """Answers "denied" only if a test wants that. By itself it would hide a new question behind "unknown"."""

    def __init__(
        self,
        replies: Iterable[Reply],
        unknown: Literal["fail", "denied"] = "fail",
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """With a `clock` the replies are as new as the moment they are asked for. Otherwise as old as they are."""
        self._replies = {reply.ask: reply for reply in replies}
        self._unknown = unknown
        self._clock = clock
        self.asked: list[Ask] = []

    def read(self, ask: Ask, stop: Event) -> Reply:
        if stop.is_set():
            raise Stopped
        self.asked.append(ask)
        when = self._clock() if self._clock else None
        if known := self._replies.get(ask):
            return replace(known, read_at=when) if when else known
        if self._unknown == "fail":
            raise NotSaved(str(ask))
        when = when or next(iter(self._replies.values())).read_at
        return Reply(ask, Status.DENIED, None, when, "AccessDenied", "This account doesn't have it")


def load_replies(folder: Path) -> list[Reply]:
    return [_from_json(one) for one in json.loads((folder / "replies.json").read_text())]


def save_replies(folder: Path, replies: Iterable[Reply]) -> None:
    text = json.dumps([_to_json(r) for r in replies], indent=1, ensure_ascii=False)
    (folder / "replies.json").write_text(text + "\n")


def _to_json(reply: Reply) -> dict[str, Any]:
    ask = reply.ask
    more = {name: value for name in FIELDS if (value := getattr(reply, name)) is not None}
    return {
        "service": ask.service,
        "operation": ask.operation,
        "region": ask.region,
        "params": dict(ask.params),
        "status": str(reply.status),
        "read_at": reply.read_at.isoformat(),
        **more,
        "content": reply.content,
    }


def _from_json(one: dict[str, Any]) -> Reply:
    ask = Ask.make(one["service"], one["operation"], one["region"], **one["params"])
    more = {name: one[name] for name in FIELDS if name in one}
    return Reply(ask, Status(one["status"]), one["content"], datetime.fromisoformat(one["read_at"]), **more)
