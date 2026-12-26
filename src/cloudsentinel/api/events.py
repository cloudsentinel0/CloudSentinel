"""Everything a scan said, in order. The page can leave and come back, and misses nothing."""

import asyncio
import threading
from collections.abc import AsyncIterator, Iterable

from fastapi.sse import ServerSentEvent

from cloudsentinel.collect.progress import Event

LAST = {"done", "stopped", "failed"}
LOOK_AGAIN = (
    0.1  # seconds. Simpler than waking the stream from another thread, and nobody sees the difference
)


class EventLog:
    """The scan gets `add` as its `progress`. It only appends, so a slow browser can't slow it down."""

    def __init__(self, events: Iterable[Event] = ()) -> None:
        self._events: list[Event] = list(events)
        self._lock = threading.Lock()
        self._closed = False

    def add(self, event: Event) -> None:
        with self._lock:
            if not self.finished:
                self._events.append(event)

    @property
    def finished(self) -> bool:
        return bool(self._events) and self._events[-1].kind in LAST

    @property
    def rounds(self) -> int:
        return sum(event.kind == "round" for event in self._events)

    def over(self, after: int) -> bool:
        """Has somebody with this number heard everything?"""
        return self.finished and after >= len(self._events)

    def go_on_after(self, number: int) -> int:
        """A higher number than ours comes from the live scan. Here only its end is left, and it wasn't heard yet."""
        return number if number <= len(self._events) else 0

    def close(self) -> None:
        """The app ends. No lock: this is called by the handler of Ctrl+C."""
        self._closed = True

    async def follow(self, after: int) -> AsyncIterator[ServerSentEvent]:
        """From number after + 1 on, until the last event."""
        while not self._closed:
            for event in self._events[after:]:
                after += 1
                yield ServerSentEvent(
                    data={"n": after, **event.model_dump(mode="json")}, event=event.kind, id=str(after)
                )
            if self.over(after):
                return
            await asyncio.sleep(LOOK_AGAIN)
