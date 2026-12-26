"""Reads many asks side by side, and gives those that AWS didn't answer in time a second chance."""

from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from threading import Event

from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.pages import Stopped
from cloudsentinel.collect.reader import AwsReader

AGAIN = {Status.THROTTLED, Status.TIMEOUT}
PAUSE = 30.0  # seconds before the second chance


def read_all(
    reader: AwsReader, asks: Iterable[Ask], *, workers: int, stop: Event, done: Callable[[Reply], None]
) -> None:
    """Calls `done` for each reply as it comes, always from this thread. After a stop, some asks have no reply.

    When the sign-in ends, what is still on its way is kept, and then the UserProblem is raised.
    """
    unlucky: list[Reply] = []

    def first(reply: Reply) -> None:
        if reply.status in AGAIN:
            unlucky.append(reply)
        else:
            done(reply)

    try:
        _side_by_side(reader, asks, workers, stop, first)
    except Exception:
        for reply in unlucky:
            done(reply)
        raise
    if not unlucky:
        return
    left = {reply.ask: reply for reply in unlucky}

    def second(reply: Reply) -> None:
        left.pop(reply.ask)
        done(reply)

    try:
        if not stop.wait(PAUSE):
            _side_by_side(reader, list(left), workers, stop, second)
    finally:
        for reply in left.values():  # no second chance after all, so the first answer stays
            done(reply)


def _side_by_side(
    reader: AwsReader, asks: Iterable[Ask], workers: int, stop: Event, done: Callable[[Reply], None]
) -> None:
    trouble: Exception | None = None
    with ThreadPoolExecutor(workers, thread_name_prefix="read") as pool:
        jobs: list[Future[Reply]] = [pool.submit(reader.read, ask, stop) for ask in asks]
        for job in as_completed(jobs):
            if job.cancelled():
                continue
            try:
                done(job.result())
            except Stopped:
                pass
            except Exception as error:
                trouble = trouble or error
                for other in jobs:
                    other.cancel()
    if trouble:
        raise trouble
