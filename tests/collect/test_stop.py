"""Stop, at any moment. The old app had trouble here."""

import threading
from dataclasses import dataclass, field
from datetime import datetime
from threading import Event

import pytest
from saved import load
from scans import IAM, WHO, Lab, about_buckets, changed

from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.progress import Event as Told
from cloudsentinel.collect.replay import ReplayReader
from cloudsentinel.settings import Settings

LAB = load("lab1")
WORKERS = 4
MOMENTS = 82  # before the scan is over. test_that_was_every_moment counts them


@dataclass
class Button:
    """Is pressed at the nth moment. A moment is a call that begins or ends, an event, or a look at the clock."""

    at: int
    stop: Event
    moments: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def moment(self) -> None:
        with self.lock:
            self.moments += 1
            if self.moments == self.at:
                self.stop.set()


class Reader(ReplayReader):
    def __init__(self, button: Button, lab: Lab) -> None:
        super().__init__(LAB, clock=lab.time.now)
        self.button = button
        self.came_after_stop = 0

    def read(self, ask: Ask, stop: Event) -> Reply:
        self.button.moment()
        reply = super().read(ask, stop)
        self.button.moment()
        self.came_after_stop += stop.is_set()
        return reply


def press(lab: Lab, at: int) -> tuple[Button, Reader, list[Told], str]:
    button = Button(at, lab.time.stop)
    reader = Reader(button, lab)
    told: list[Told] = []

    def progress(event: Told) -> None:
        assert not (lab.time.stop.is_set() and event.kind in {"round", "settling"}), "goes on after Stop"
        told.append(event)
        button.moment()

    def clock() -> datetime:
        button.moment()
        return lab.time.now()

    done = lab.scan(
        reader, settings=Settings(workers=WORKERS), think=about_buckets, progress=progress, clock=clock
    )
    return button, reader, told, done.id


@pytest.mark.row(37)
@pytest.mark.parametrize("at", range(1, MOMENTS + 1))
def test_stop_at_every_moment(lab: Lab, at: int) -> None:
    _, reader, told, scan = press(lab, at)
    row = lab.row(scan)
    assert row["status"] == "stopped"
    assert row["ended_at"]
    assert told[-1].model_dump() == {"kind": "stopped", "problem": None, "analysis": None}
    assert reader.came_after_stop <= WORKERS  # those that were on their way
    saved = lab.known()
    assert set(reader.asked) == set(lab.tried(scan))  # what came back is kept, all of it
    assert all(known.reply.status in {Status.OK, Status.NONE} for known in saved.values())
    # And the next scan is a normal one that finishes
    lab.time.stop.clear()
    after = lab.scan(LAB, think=about_buckets)
    assert after.row["status"] == "done"
    assert len(lab.tried(after.id)) == 23


def test_that_was_every_moment(lab: Lab) -> None:
    button, _, told, scan = press(lab, at=-1)
    assert lab.row(scan)["status"] == "done"
    assert told[-1].kind == "done"
    assert button.moments == MOMENTS + 2  # then the time of the end is noted, and the page is told


def test_stop_before_the_first_call(lab: Lab) -> None:
    lab.time.stop.set()
    done = lab.scan(LAB)
    assert done.asked == []
    assert done.kinds == ["started", "stopped"]
    assert done.row["status"] == "stopped"


def test_stop_while_we_let_things_settle(lab: Lab) -> None:
    """The five seconds before loose ends are read again end at once."""
    wait = lab.time.stop.wait

    def pressed(timeout: float | None = None) -> bool:
        lab.time.stop.set()
        return wait(timeout)

    lab.time.stop.wait = pressed  # type: ignore[method-assign]
    done = lab.scan(
        [r for r in LAB if r.ask != IAM] + [changed(LAB, IAM, lambda c: c["RoleDetailList"].clear())]
    )
    assert done.asked.count(IAM) == 1
    assert done.row["status"] == "stopped"
    assert done.kinds[-2:] == ["settling", "stopped"]


def test_a_stopped_scan_is_not_finished_by_the_next(lab: Lab) -> None:
    """The person wanted it to end. What it read is a fact of then, so a new scan reads it again."""
    _, _, _, scan = press(lab, at=60)
    lab.time.stop.clear()
    again = lab.scan(LAB)
    assert lab.tried(scan) - lab.tried(again.id) == set()
    assert WHO in lab.tried(again.id)
