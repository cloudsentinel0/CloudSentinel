"""One scan at a time, in its own thread, next to the web server."""

import threading
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Protocol

from cloudsentinel.analyse import steps
from cloudsentinel.api.events import EventLog
from cloudsentinel.api.log import Log
from cloudsentinel.api.schemas import ScanLine
from cloudsentinel.aws.caller import Caller
from cloudsentinel.aws.session import Profile, Region
from cloudsentinel.collect.progress import Done, Event, Failed, Progress, StoppedEarly
from cloudsentinel.collect.reader import AwsReader
from cloudsentinel.errors import Problem, UserProblem
from cloudsentinel.outcome import saving_results
from cloudsentinel.scan import READY, run_scan, with_rules
from cloudsentinel.settings import Settings
from cloudsentinel.store.db import Store
from cloudsentinel.store.results import paths_per_scan
from cloudsentinel.store.scans import ScanRow, scans


class Aws(Protocol):
    """The way to AWS. `collect.live.LiveAws` is the real one. Tests have saved accounts."""

    def profiles(self) -> list[Profile]: ...
    def look(self, profile: str) -> tuple[Caller, list[Region] | None]: ...
    def open(self, profile: str, progress: Progress) -> tuple[Caller, AwsReader]: ...


class _Run:
    """One scan: its thread, its events, its stop button."""

    def __init__(self) -> None:
        self.events = EventLog()
        self.stop = threading.Event()
        self.begun = threading.Event()  # it has an ID, or it never will
        self.id: str | None = None
        self.error: Exception | None = None  # why it never began
        self.thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive() and not self.events.finished


class Runner:
    def __init__(
        self, store: Store, aws: Aws, settings: Settings, clock: Callable[[], datetime], log: Log
    ) -> None:
        steps()  # a broken file with attack steps must stop the app now, not in the middle of a scan
        self._store = store
        self._aws = aws
        self._settings = settings
        self._clock = clock
        self._log = log
        self._starting = threading.Lock()
        self._run: _Run | None = None  # the running scan, or the last one: a reload still gets its events

    def start(self, profile: str, service: str, region: str) -> ScanLine:
        """Checks the sign-in first. Two quick clicks give one scan: the second waits here, and then sees the first."""
        if service not in READY:
            raise UserProblem("bad_input", "Scans can't start from this service yet.", "Choose EC2.")
        with self._starting:
            if self._run and self._run.running:
                raise UserProblem(
                    "scan_running",
                    "A scan is already running.",
                    "Wait until it is done, or stop it.",
                    scan=self._run.id,
                )
            run = _Run()

            def progress(event: Event) -> None:
                self._write_down(event)
                run.events.add(event)
                if event.kind == "started":
                    run.id = event.scan
                    run.begun.set()

            caller, reader = self._aws.open(profile, progress)

            def work() -> None:
                try:
                    run_scan(
                        self._store,
                        reader,
                        caller=caller,
                        service=service,
                        region=region,
                        settings=self._settings,
                        progress=progress,
                        stop=run.stop,
                        clock=self._clock,
                        think=with_rules(caller.account, self._settings),
                        conclude=saving_results(self._store, self._settings, self._clock),
                        name=profile or None,
                        note=self._log.bug,
                    )
                except Exception as error:
                    self._log.bug(error)  # the page already knows, from the last event
                    run.error = error
                finally:
                    run.begun.set()

            run.thread = threading.Thread(target=work, name="scan", daemon=True)
            run.thread.start()
            run.begun.wait()
            if run.id is None:
                raise run.error or RuntimeError("the scan ended before it began")
            self._run = run
        return self.line(run.id)

    def stop(self, scan: str) -> tuple[ScanLine, bool]:
        """The scan's line, and whether there was something to stop."""
        run = self._run
        if stopping := run is not None and run.id == scan and run.running:
            run.stop.set()
        return self.line(scan), stopping

    def line(self, scan: str) -> ScanLine:
        found = scans(self._store, scan=scan)
        if not found:
            raise not_found()
        return self._line(found[0], paths_per_scan(self._store))

    def lines(self, account: str | None = None) -> list[ScanLine]:
        paths = paths_per_scan(self._store)
        return [self._line(row, paths) for row in scans(self._store, account=account)]

    def events(self, scan: str) -> EventLog:
        """Of a scan that is no longer in memory only the end is left."""
        if (run := self._run) and run.id == scan:
            return run.events
        line = self.line(scan)
        if line.status == "done":
            return EventLog([Done()])
        if line.status == "failed" and line.problem:
            return EventLog([Failed(problem=line.problem)])
        return EventLog([StoppedEarly(problem=line.problem)])

    def close(self) -> None:
        """At Ctrl+C: presses Stop and ends the streams. Called by a signal handler, so it takes no lock."""
        if run := self._run:
            run.stop.set()
            run.events.close()

    def wait(self, seconds: float) -> None:
        """For the scan to save what is still on its way."""
        if self._run and self._run.thread:
            self._run.thread.join(seconds)

    def _line(self, row: ScanRow, paths: Mapping[str, int]) -> ScanLine:
        run = self._run
        live = row.status == "running" and run is not None and run.id == row.id
        return ScanLine(
            id=row.id,
            account=row.account,
            service=row.service,
            region=row.region,
            status=row.status,
            started_at=row.started_at,
            ended_at=row.ended_at,
            rounds=run.events.rounds if live and run else row.rounds,
            calls=row.calls,
            paths=paths.get(row.id),
            problem=Problem.model_validate_json(row.error) if row.error else None,
        )

    def _write_down(self, event: Event) -> None:
        """Names of calls, never what they were about."""
        if event.kind == "reply":
            self._log.line(f"{event.call} {event.status} {event.ms}ms")
        elif event.kind == "started":
            self._log.line(f"scan {event.scan} started")
        elif event.kind in ("done", "stopped", "failed"):
            self._log.line(f"scan {event.kind}")


def not_found() -> UserProblem:
    return UserProblem("not_found", "There is nothing here.", "Go back to the Start page.")
