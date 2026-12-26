"""What we know about one account right now. Notes what was looked at, and what is missing."""

from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from cloudsentinel.answers import Unread
from cloudsentinel.collect.asks import COMPLETE, WITH_CONTENT, Ask, Reply, Status
from cloudsentinel.collect.catalogue import call


class Known(Protocol):
    """What the picture needs of a saved reply. `store.replies.Known` is one."""

    @property
    def reply(self) -> Reply: ...
    @property
    def refused_at(self) -> datetime | None: ...


@dataclass(frozen=True, slots=True)
class Old:
    """A fact from an earlier scan."""

    ask: Ask
    words: str  # "policy of bucket acme-backups"
    read_at: datetime
    refused: bool  # AWS wouldn't repeat it


class Picture[K: Known]:
    def __init__(self, known: Mapping[Ask, K], *, region: str, is_fresh: Callable[[K], bool]) -> None:
        """`is_fresh`: does this reply count as read now? If not it is still used, but also wanted once more."""
        self._known = known
        self._region = region
        self._is_fresh = is_fresh
        self._wanted: set[Ask] = set()
        self._traces: list[set[Ask]] = [set()]
        self._once: dict[Hashable, tuple[Any, frozenset[Ask]]] = {}

    def get(
        self, service: str, operation: str, /, *, region: str | None = None, **params: str | list[str]
    ) -> Any:
        """The contents. None means that AWS says there is none. `Unread` means that we don't know.

        `region`: where the thing is, if not where the scan runs.
        """
        ask, known = self._look(service, operation, params, region)
        if known is None:
            return Unread(str(ask), call(service, operation).words(ask))
        if known.reply.status is Status.NONE:
            return None
        if known.reply.status in WITH_CONTENT:
            return known.reply.content
        return Unread(str(ask), call(service, operation).words(ask))

    def rows(self, service: str, operation: str, /, **params: str | list[str]) -> Any:
        """The list that the catalogue names, or `Unread`. For calls with several lists, use `get`."""
        names = call(service, operation).rows
        if len(names) != 1:
            raise ValueError(f"{service}:{operation} has the lists {names}")
        ask, known = self._look(service, operation, params)
        if known is None or known.reply.status not in WITH_CONTENT:
            return (
                []
                if known and known.reply.status is Status.NONE
                else self.get(service, operation, region=None, **params)
            )
        content: Any = known.reply.content
        for name in names[0].split("."):
            if name not in content:  # CloudFront leaves an empty list out, but says that it has 0 things
                return [] if content.get("Quantity") == 0 else Unread(str(ask), "came without its list")
            content = content[name]
        return content

    def seen(self, service: str, operation: str, field: str | None = None) -> list[Any]:
        """As much of a list as we have. Only for the map: empty doesn't mean that nothing is there.

        It doesn't count as looked at, so a map never makes a scan longer.
        """
        about = call(service, operation)
        known = self._known.get(about.ask(self._region))
        found = ((known.reply.content if known else None) or {}).get(field or about.rows[0])
        return found if isinstance(found, list) else []

    def complete(
        self, service: str, operation: str, /, *, region: str | None = None, **params: str | list[str]
    ) -> bool:
        """May something that isn't in it count as "not there"? Not if pages are missing, or if it was refused since."""
        _, known = self._look(service, operation, params, region)
        return known is not None and known.reply.status in COMPLETE and known.refused_at is None

    def ask(
        self, service: str, operation: str, /, *, region: str | None = None, **params: str | list[str]
    ) -> Ask:
        """How the call is named in a proof. It doesn't count as looked at."""
        return call(service, operation).ask(region or self._region, **params)

    def _look(
        self, service: str, operation: str, params: Mapping[str, Any], region: str | None = None
    ) -> tuple[Ask, K | None]:
        ask = call(service, operation).ask(region or self._region, **params)
        self._traces[-1].add(ask)
        known = self._known.get(ask)
        if known is None or not self._is_fresh(known):
            self._wanted.add(ask)
        return ask, known

    @property
    def region(self) -> str:
        return self._region

    @property
    def wanted(self) -> frozenset[Ask]:
        """Somebody looked at it, and it is missing or too old."""
        return frozenset(self._wanted)

    @property
    def used(self) -> frozenset[Ask]:
        """Everything that an answer rests on so far."""
        return frozenset(self._traces[0])

    @contextmanager
    def trace(self) -> Iterator[set[Ask]]:
        """Collects every reply that is looked at inside. Whoever traces outside sees them too."""
        self._traces.append(set())
        try:
            yield self._traces[-1]
        finally:
            inside = self._traces.pop()
            self._traces[-1] |= inside

    @contextmanager
    def aside(self) -> Iterator[set[Ask]]:
        """Like `trace`, but whoever traces outside doesn't see them. Then say with `rests_on` which ones count."""
        self._traces.append(set())
        try:
            yield self._traces[-1]
        finally:
            self._traces.pop()

    def rests_on(self, asks: Iterable[Ask]) -> None:
        self._traces[-1] |= set(asks)

    def old(self, asks: Iterable[Ask]) -> list["Old"]:
        """Which of them come from an earlier scan, and AWS wouldn't repeat them, or nobody asked again yet."""
        found = [
            (ask, known)
            for ask in asks
            if (known := self._known.get(ask)) and (known.refused_at is not None or not self._is_fresh(known))
        ]
        return [
            Old(ask, call(ask.service, ask.operation).words(ask), k.reply.read_at, k.refused_at is not None)
            for ask, k in sorted(found, key=lambda one: str(one[0]))
        ]

    def once[T](self, key: Hashable, work: Callable[[], T]) -> T:
        """Works it out the first time. Later users of the value rest on the same replies, so they get its trace too."""
        if key not in self._once:
            with self.trace() as used:
                value = work()
            self._once[key] = value, frozenset(used)
        value, rests_on = self._once[key]
        self._traces[-1] |= rests_on
        return value
