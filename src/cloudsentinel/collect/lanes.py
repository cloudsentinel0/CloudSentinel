"""Speed limits. AWS counts calls per account, and the owner's own tools use the same budget. So we stay well below."""

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

from cloudsentinel.collect.catalogue import Call
from cloudsentinel.collect.pages import Stopped

# lane: calls per second, side by side
SPEED = {
    "ec2": (5.0, 4),
    "elb": (2.5, 2),
    "iam": (1.0, 1),  # AWS publishes no limit, and this is the first one that people hit
    "organizations": (1.0, 1),
    "events": (0.5, 1),
    "other": (5.0, 4),
}
SHARED = {"elbv2": "elb", "elb": "elb", "ec2": "ec2", "iam": "iam", "organizations": "organizations"}
SLOWEST = 1 / 16  # of the normal speed
QUIET = 60.0  # seconds without a complaint, then twice as fast again
WORTH_SAYING = 2.0  # seconds. Shorter waits are normal


@dataclass(slots=True)
class _Lane:
    rate: float
    places: threading.Semaphore
    share: float = 1.0  # of the normal speed
    next_at: float = 0.0
    calm_since: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)


class Lanes:
    """`waiting(lane, seconds)` is told about long waits, so the screen can say why nothing happens."""

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        waiting: Callable[[str, float], None] = lambda lane, seconds: None,
    ) -> None:
        self._clock = clock
        self._waiting = waiting
        self._lanes: dict[tuple[str, str], _Lane] = {}
        self._lock = threading.Lock()

    @staticmethod
    def name(call: Call) -> str:
        return call.lane or SHARED.get(call.service, "other")

    @contextmanager
    def place(self, name: str, region: str, stop: threading.Event) -> Iterator[None]:
        """One of the few places side by side. A call keeps it for all of its pages."""
        lane = self._lane(name, region)
        while not lane.places.acquire(timeout=0.2):
            if stop.is_set():
                raise Stopped
        try:
            yield
        finally:
            lane.places.release()

    def wait(self, name: str, region: str, stop: threading.Event) -> None:
        """Until it is our turn to send one page."""
        lane = self._lane(name, region)
        with lane.lock:
            now = self._clock()
            if lane.share < 1 and now - lane.calm_since >= QUIET:
                lane.share = min(1.0, lane.share * 2)
                lane.calm_since = now
            at = max(now, lane.next_at)
            lane.next_at = at + 1 / (lane.rate * lane.share)
        seconds = at - now
        if lane.share < 1 and seconds >= WORTH_SAYING:
            self._waiting(name, seconds)
        if stop.wait(seconds) if seconds > 0 else stop.is_set():
            raise Stopped

    def slow_down(self, name: str, region: str) -> None:
        """AWS said "too many calls". Half the speed, and everyone in this lane waits at least that long."""
        lane = self._lane(name, region)
        with lane.lock:
            now = self._clock()
            lane.share = max(SLOWEST, lane.share / 2)
            lane.calm_since = now
            lane.next_at = max(lane.next_at, now + 1 / (lane.rate * lane.share))

    def _lane(self, name: str, region: str) -> _Lane:
        with self._lock:
            if (name, region) not in self._lanes:
                rate, side_by_side = SPEED[name]
                self._lanes[name, region] = _Lane(rate, threading.Semaphore(side_by_side))
            return self._lanes[name, region]
