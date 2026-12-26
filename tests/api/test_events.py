"""Watching a scan: nothing is lost, nothing comes twice, and nobody who watches can disturb it."""

import asyncio
import socket
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from scans import Ticking
from served import SOON, START, Served, heard, really, until

from cloudsentinel.api.events import EventLog
from cloudsentinel.collect.progress import Done, Settling
from cloudsentinel.errors import UserProblem
from cloudsentinel.store.db import Store


def scanned(served: Served, client: TestClient) -> str:
    """A finished scan."""
    scan = str(client.post("/api/scans", json=START).json()["id"])
    served.finish()
    return scan


def take(log: EventLog, after: int = 0, most: int = 10) -> list[str | None]:
    """The numbers that a listener gets. Gives up after `most`, or when nothing comes for a second."""

    async def listen() -> list[str | None]:
        numbers: list[str | None] = []
        async for event in log.follow(after):
            numbers.append(event.id)
            if len(numbers) == most:
                break
        return numbers

    async def with_a_limit() -> list[str | None]:
        return await asyncio.wait_for(listen(), 1)

    return asyncio.run(with_a_limit())


def test_a_listener_hears_each_event_once_and_then_the_end() -> None:
    log = EventLog([Settling(), Settling(), Done()])
    assert take(log) == ["1", "2", "3"]
    assert take(log, after=2) == ["3"]
    assert take(log, after=3) == []


def test_closing_ends_a_stream_that_has_no_end_yet() -> None:
    log = EventLog([Settling()])
    log.close()
    assert take(log, after=1) == []


def test_everything_in_order(served: Served, client: TestClient) -> None:
    scan = scanned(served, client)
    reply = client.get(f"/api/scans/{scan}/events")
    assert reply.headers["content-type"].startswith("text/event-stream")
    events = heard(reply.text)
    assert [e["n"] for e in events] == list(range(1, len(events) + 1))
    kinds = [e["kind"] for e in events]
    assert (kinds[0], kinds[-1]) == ("started", "done")
    assert {"round", "reply", "picture", "settling"} <= set(kinds)
    assert events[0]["scan"] == scan
    assert not set(kinds) & {"error", "open", "message"}  # the browser has its own events with these names


def test_going_on_after_a_number(served: Served, client: TestClient) -> None:
    address = f"/api/scans/{scanned(served, client)}/events"
    everything = heard(client.get(address).text)
    rest = heard(client.get(address, headers={"last-event-id": "3"}).text)
    assert rest == everything[3:]
    for odd in ("", "x", "-1", "9" * 30):
        assert heard(client.get(address, headers={"last-event-id": odd}).text) == everything


def test_after_the_last_one_the_browser_is_sent_away(served: Served, client: TestClient) -> None:
    address = f"/api/scans/{scanned(served, client)}/events"
    last = heard(client.get(address).text)[-1]["n"]
    over = client.get(address, headers={"last-event-id": str(last)})
    assert (over.status_code, over.content) == (
        204,
        b"",
    )  # anything else, and it would connect again for ever


@pytest.mark.parametrize("last", [None, "57"])  # 57: it was watching when the next scan pushed this one out
def test_of_an_older_scan_only_the_end_is_left(served: Served, client: TestClient, last: str | None) -> None:
    first = scanned(served, client)
    scanned(served, client)
    address = f"/api/scans/{first}/events"
    events = heard(client.get(address, headers={"last-event-id": last} if last else {}).text)
    assert [(e["n"], e["kind"]) for e in events] == [(1, "done")]
    assert client.get(address, headers={"last-event-id": "1"}).status_code == 204


def test_the_end_of_an_older_scan_keeps_its_problem(served: Served, client: TestClient) -> None:
    served.aws.replies = [r for r in served.aws.replies if r.ask.operation != "DescribeInstances"]
    broken = scanned(served, client)
    live = heard(client.get(f"/api/scans/{broken}/events").text)[-1]
    scanned(served, client)
    old = heard(client.get(f"/api/scans/{broken}/events").text)[-1]
    assert old["problem"] == live["problem"]
    assert (old["kind"], old["problem"]["code"]) == ("failed", "bug")
    assert f"bug {old['problem']['ref']} NotSaved" in served.log_text()


def test_a_scan_that_was_cut_off(served: Served, client: TestClient, store: Store) -> None:
    scan = scanned(served, client)
    scanned(served, client)
    with store.write() as db:
        db.execute("UPDATE scan SET status = 'interrupted' WHERE id = ?", (scan,))
    events = heard(client.get(f"/api/scans/{scan}/events").text)
    assert [(e["kind"], e["problem"]) for e in events] == [("stopped", None)]


def test_an_unknown_scan(client: TestClient) -> None:
    assert client.get("/api/scans/x/events").json()["code"] == "not_found"


def test_nothing_comes_after_the_end() -> None:
    log = EventLog()
    log.add(Done())
    log.add(Settling())
    assert log.over(1)


# ---- while it runs


@pytest.fixture
def real(store: Store, now: datetime, pages: Path) -> Iterator[tuple[Served, httpx.Client]]:
    with socket.create_server(("127.0.0.1", 0)) as listening:
        served = Served(store, Ticking(now), pages, port=listening.getsockname()[1])
        served.aws.hold_after = 8
        with really(served, listening) as client:
            yield served, client
            served.close()


def read(client: httpx.Client, address: str, most: int) -> list[int]:
    """Listens until `most` events have come, then leaves."""
    numbers: list[int] = []
    with client.stream("GET", address) as stream:
        for line in stream.iter_lines():
            if line.startswith("id: "):
                numbers.append(int(line[4:]))
            if len(numbers) == most:
                break
    return numbers


@pytest.mark.row(162)
def test_a_reload_in_the_middle_loses_nothing(
    real: tuple[Served, httpx.Client], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("cloudsentinel.scan.LET_IT_SETTLE", 0)
    served, client = real
    scan = client.post("/api/scans", json=START).json()["id"]
    address = f"/api/scans/{scan}/events"
    assert read(client, address, 5) == [1, 2, 3, 4, 5]  # they come while the scan is still running
    assert client.get(f"/api/scans/{scan}").json()["status"] == "running"
    assert read(client, address, 5) == [1, 2, 3, 4, 5]  # the reloaded page starts from the beginning

    with client.stream("GET", address) as one, client.stream("GET", address) as two:
        served.aws.go.set()
        texts = [one.read().decode(), two.read().decode()]
    assert heard(texts[0]) == heard(texts[1])
    events = heard(texts[0])
    assert [e["n"] for e in events] == list(range(1, len(events) + 1))
    assert events[-1]["kind"] == "done"
    assert client.get(f"/api/scans/{scan}").json()["status"] == "done"


def test_a_digit_that_is_not_a_number(real: tuple[Served, httpx.Client]) -> None:
    """Python calls "²" a digit and can't turn it into a number. The test client can't send it, a real one can."""
    _, client = real
    scan = client.post("/api/scans", json=START).json()["id"]
    odd = {b"last-event-id": "²".encode("latin-1")}
    with client.stream("GET", f"/api/scans/{scan}/events", headers=odd) as stream:
        assert stream.status_code == 200
        assert next(stream.iter_lines()) == "event: started"


def test_somebody_who_leaves_does_not_stop_the_scan(
    real: tuple[Served, httpx.Client], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("cloudsentinel.scan.LET_IT_SETTLE", 0)
    served, client = real
    scan = client.post("/api/scans", json=START).json()["id"]
    read(client, f"/api/scans/{scan}/events", 1)
    served.aws.go.set()
    until(lambda: client.get(f"/api/scans/{scan}").json()["status"] == "done")


def test_closing_the_app_ends_the_streams(real: tuple[Served, httpx.Client]) -> None:
    """Also when the scan can't stop at once, because a call to AWS is on its way."""
    served, client = real
    served.aws.deaf = True
    scan = client.post("/api/scans", json=START).json()["id"]
    assert served.aws.held.wait(SOON)
    with client.stream("GET", f"/api/scans/{scan}/events") as stream:
        served.runner.close()
        stream.read()  # comes back
    assert client.get(f"/api/scans/{scan}").json()["status"] == "running"
    served.aws.go.set()
    until(lambda: client.get(f"/api/scans/{scan}").json()["status"] == "stopped")


def test_the_page_learns_why_the_sign_in_ended(served: Served, client: TestClient) -> None:
    problem = UserProblem("signed_out", "The sign-in has ended.", "Sign in again.", "aws login --profile lab")
    served.aws.hold_after = 4
    scan = client.post("/api/scans", json=START).json()["id"]

    def ended(*_: object) -> None:
        raise problem

    served.aws.go.wait = ended  # type: ignore[method-assign, assignment]
    served.runner.wait(10)
    last = heard(client.get(f"/api/scans/{scan}/events").text)[-1]
    assert (last["kind"], last["problem"]["command"]) == ("stopped", "aws login --profile lab")
    line = client.get(f"/api/scans/{scan}").json()
    assert (line["status"], line["problem"]) == ("partial", last["problem"])
