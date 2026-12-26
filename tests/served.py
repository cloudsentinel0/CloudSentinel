"""The whole app in front of saved accounts: `from served import Served, SavedAws`. Nothing here can reach AWS."""

import json
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from threading import Event
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient
from saved import load
from scans import Ticking

from cloudsentinel.api.app import add_page, build_routes
from cloudsentinel.api.context import Context
from cloudsentinel.api.door import Door
from cloudsentinel.api.log import NAME, Log
from cloudsentinel.api.runner import Runner
from cloudsentinel.api.shell import Shell
from cloudsentinel.aws.caller import Caller
from cloudsentinel.aws.session import Profile, Region
from cloudsentinel.collect.asks import Ask, Reply
from cloudsentinel.collect.progress import Progress
from cloudsentinel.collect.replay import ReplayReader
from cloudsentinel.settings import Settings
from cloudsentinel.store.db import Store

ACCOUNT = "aws:111122223333"
ARN = "arn:aws:sts::111122223333:assumed-role/CloudSentinelRead/acme"
CALLER = Caller(ACCOUNT, "aws", ARN, "role", "CloudSentinelRead")
START = {"profile": "lab", "service": "ec2", "region": "us-east-1"}
SOON = 10.0  # seconds. Longer means that it will never happen


class Held(ReplayReader):
    """Stands still after some calls, until somebody says go or presses Stop."""

    after: int | None = None
    go: Event
    held: Event  # it stands still now
    deaf: bool  # doesn't hear Stop, like a call that is on its way
    lingers: float  # seconds that such a call still takes after Stop

    def read(self, ask: Ask, stop: Event) -> Reply:
        while self.after is not None and len(self.asked) >= self.after:
            self.held.set()
            if self.go.wait(0.01) or (stop.is_set() and not self.deaf):
                time.sleep(self.lingers)
                break
        return super().read(ask, stop)


@dataclass
class SavedAws:
    """What `LiveAws` is in the real app. `trouble` is raised instead of signing in."""

    clock: Callable[[], datetime]
    replies: list[Reply] = field(default_factory=lambda: load("lab1"))
    regions: list[Region] | None = field(
        default_factory=lambda: [Region("us-east-1", True), Region("me-south-1", False)]
    )
    hold_after: int | None = None
    go: Event = field(default_factory=Event)
    held: Event = field(default_factory=Event)
    deaf: bool = False
    lingers: float = 0
    trouble: Exception | None = None
    opened: int = 0

    def profiles(self) -> list[Profile]:
        return [Profile("lab", "keys", "us-east-1"), Profile("work", "sso", None)]

    def look(self, profile: str) -> tuple[Caller, list[Region] | None]:
        if self.trouble:
            raise self.trouble
        return CALLER, self.regions

    def open(self, profile: str, progress: Progress) -> tuple[Caller, Held]:
        if self.trouble:
            raise self.trouble
        self.opened += 1
        reader = Held(self.replies, clock=self.clock)
        reader.after, reader.go, reader.held = self.hold_after, self.go, self.held
        reader.deaf, reader.lingers = self.deaf, self.lingers
        return CALLER, reader


class Served:
    def __init__(
        self, store: Store, at: Ticking, pages: Path, port: int = 8750, dev_port: int | None = None
    ) -> None:
        self.time = at
        self.aws = SavedAws(at.now)
        self.log = Log(store.folder, at.now)
        self.door = Door(port, at.now, dev_port)
        settings = Settings()
        self.runner = Runner(store, self.aws, settings, at.now, self.log)
        self.context = Context(store, self.aws, self.runner, self.door, settings, at.now, self.log, pages)
        self.routes: FastAPI = build_routes(self.context)
        add_page(self.routes, self.context)
        self.app = Shell(self.routes, self.log)
        self.origin = {"origin": self.door.address}

    def new_client(self) -> TestClient:
        return TestClient(self.app, base_url=self.door.address, headers=self.origin, follow_redirects=False)

    def code(self) -> str:
        return self.door.new_link().split("#code=")[1]

    def connected(self) -> TestClient:
        """A browser that opened the link."""
        client = self.new_client()
        assert client.post("/api/session", json={"code": self.code()}).status_code == 204
        return client

    def log_text(self) -> str:
        return (self.context.store.folder / NAME).read_text()

    def finish(self) -> None:
        """Lets a scan that stands still go on, and waits for its end."""
        self.aws.go.set()
        self.runner.wait(SOON)

    def close(self) -> None:
        self.runner.close()
        self.finish()
        self.log.close()


@contextmanager
def really(served: Served, listening: Any) -> Iterator[httpx.Client]:
    """A real server on a real port, in a thread. The test client can't show a stream while it is running."""
    config = uvicorn.Config(
        served.app, log_config=None, lifespan="off", ws="none", timeout_graceful_shutdown=2
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listening]}, daemon=True)
    thread.start()
    with httpx.Client(
        base_url=served.door.address, headers=served.origin, timeout=SOON, trust_env=False
    ) as client:
        answer = client.post("/api/session", json={"code": served.code()})
        # httpx keeps no cookies for a bare address with SameSite, so we carry it ourselves
        client.headers["cookie"] = answer.headers["set-cookie"].split(";")[0]
        client.cookies.clear()
        yield client
    server.should_exit = True
    thread.join(SOON)
    assert not thread.is_alive()


def heard(text: str) -> list[dict[str, Any]]:
    """The events in what a stream sent, as the browser would see them."""
    found = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        lines = dict(line.split(": ", 1) for line in block.split("\n") if line and not line.startswith(":"))
        if "data" in lines:
            data = json.loads(lines["data"])
            assert (lines["event"], lines["id"]) == (data["kind"], str(data["n"]))
            found.append(data)
    return found


def until(what: Callable[[], object]) -> None:
    ends = time.monotonic() + SOON
    while not what():
        assert time.monotonic() < ends, "it never happened"
        time.sleep(0.005)
