"""What we couldn't read, in words that help: which call, why, and what would settle it."""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from cloudsentinel.answers import Missing
from cloudsentinel.collect.asks import COMPLETE, Ask, Status
from cloudsentinel.collect.catalogue import call
from cloudsentinel.collect.refusals import advice, refused_by
from cloudsentinel.engine import result

from .words import first_big

NOT_READ = " was refused or not read"  # how a question ends its cause, after the name of the call


class Answered(Protocol):
    """What a call came to in the scan. `store.replies.Answer` is one."""

    @property
    def ask(self) -> Ask: ...
    @property
    def status(self) -> Status: ...
    @property
    def error_code(self) -> str | None: ...
    @property
    def error_text(self) -> str | None: ...


@dataclass(frozen=True, slots=True)
class Source:
    """Where a proof comes from: a saved reply, and when it was read."""

    id: int
    read_at: datetime


@dataclass(frozen=True, slots=True)
class Why:
    call: str  # "s3:GetBucketPolicy", or "" if the gap isn't about a call
    cause: str
    permission: str | None
    settle_by: str


class Gaps:
    def __init__(self, answers: Iterable[Answered], sources: Mapping[str, Source]) -> None:
        self._missed = {str(a.ask): a for a in answers if a.status not in COMPLETE}
        self._sources = sources

    def source(self, ask: str) -> Source | None:
        return self._sources.get(ask)

    def status(self, name: str) -> Status | None:
        """Of the first call that begins like this and gave no whole answer."""
        return next((a.status for ask, a in self._missed.items() if ask.startswith(name)), None)

    def about_call(self, ask: str) -> Why:
        return self.about(Missing("", ask + NOT_READ))

    def about(self, gap: Missing) -> Why:
        name = gap.cause.removesuffix(NOT_READ)
        if missed := self._missed.get(name):
            made = call(missed.ask.service, missed.ask.operation)
            helps = advice(missed.status, missed.error_text, made)
            allowed = missed.status is Status.DENIED and refused_by(missed.error_text) is None
            return Why(
                made.name,
                helps or f"AWS answered with an error: {missed.error_code}.",
                made.permission if allowed else None,
                f"Allow {made.permission} and scan again." if allowed else helps or "Scan again.",
            )
        if gap.cause.endswith(NOT_READ):
            first = re.match(r"(\S+) (\S+)", name)
            made_of = f"{first[1]}:{first[2]}" if first else ""
            return Why(made_of, "It was not read in this scan.", None, "Scan again.")
        return Why("", first_big(gap.cause), None, gap.settle_by)

    def shown(self, gap: Missing) -> result.Missing:
        why = self.about(gap)
        return result.Missing(
            what=gap.what, cause=why.cause, scope=gap.scope, settle_by=gap.settle_by or why.settle_by
        )
