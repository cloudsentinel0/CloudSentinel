"""Scans over the API, from a saved account."""

import re
from concurrent.futures import ThreadPoolExecutor
from threading import Thread

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from served import ACCOUNT, SOON, START, Served

CHECK = {"profile": "lab", "region": "us-east-1"}


def test_from_start_to_end(served: Served, client: TestClient) -> None:
    reply = client.post("/api/scans", json=START)
    assert reply.status_code == 202
    began = reply.json()
    assert (began["account"], began["service"], began["region"]) == (ACCOUNT, "ec2", "us-east-1")
    served.finish()
    line = client.get(f"/api/scans/{began['id']}").json()
    assert (line["status"], line["problem"], line["paths"]) == ("done", None, None)
    assert line["rounds"] >= 1
    assert line["started_at"] < line["ended_at"]
    assert line["calls"]["ok"] > 5
    assert set(line["calls"]) <= {"ok", "none", "partial", "denied", "region_off", "unsupported", "failed"}
    assert client.get("/api/scans").json() == [line]


@pytest.mark.row(163)
def test_two_quick_clicks_give_one_scan(served: Served, client: TestClient) -> None:
    served.aws.hold_after = 3
    with ThreadPoolExecutor(4) as pool:
        replies = list(pool.map(lambda _: client.post("/api/scans", json=START), range(4)))
    assert sorted(r.status_code for r in replies) == [202, 409, 409, 409]
    scan = next(r.json()["id"] for r in replies if r.status_code == 202)
    assert [(r.json()["code"], r.json()["scan"]) for r in replies if r.status_code == 409] == [
        ("scan_running", scan)
    ] * 3
    assert served.aws.opened == 1
    served.finish()
    assert len(client.get("/api/scans").json()) == 1
    assert client.post("/api/scans", json=START).status_code == 202  # and now the next one may start


def test_stop(served: Served, client: TestClient) -> None:
    served.aws.hold_after = 6
    scan = client.post("/api/scans", json=START).json()["id"]
    assert served.aws.held.wait(SOON)
    assert client.post("/api/scans/x/stop").status_code == 404
    assert client.get(f"/api/scans/{scan}").json()["status"] == "running"
    assert client.post(f"/api/scans/{scan}/stop").status_code == 202
    served.runner.wait(10)
    line = client.get(f"/api/scans/{scan}").json()
    assert line["status"] == "stopped"
    assert sum(line["calls"].values()) >= 5  # what was read stays
    again = client.post(f"/api/scans/{scan}/stop")
    assert (again.status_code, again.json()) == (200, line)


def test_stopping_an_old_scan_leaves_the_running_one_alone(served: Served, client: TestClient) -> None:
    old = client.post("/api/scans", json=START).json()["id"]
    served.finish()
    served.aws.go.clear()
    served.aws.hold_after = 6
    running = client.post("/api/scans", json=START).json()["id"]
    assert client.post(f"/api/scans/{old}/stop").status_code == 200
    served.finish()
    assert client.get(f"/api/scans/{running}").json()["status"] == "done"


def test_a_running_scan_shows_its_rounds(served: Served, client: TestClient) -> None:
    served.aws.hold_after = 6
    line = client.post("/api/scans", json=START).json()
    assert (line["status"], line["ended_at"]) == ("running", None)
    while not served.runner.events(line["id"]).rounds:
        pass
    assert client.get(f"/api/scans/{line['id']}").json()["rounds"] == 1


def test_newest_first_and_only_this_account(served: Served, client: TestClient) -> None:
    ids = []
    for _ in range(3):
        ids.append(client.post("/api/scans", json=START).json()["id"])
        served.finish()
    assert [s["id"] for s in client.get("/api/scans", params={"account": ACCOUNT}).json()] == ids[::-1]
    assert client.get("/api/scans", params={"account": "aws:444455556666"}).json() == []


def test_a_mistake_of_ours_ends_the_scan_and_not_the_app(served: Served, client: TestClient) -> None:
    whole = served.aws.replies
    served.aws.replies = [r for r in whole if r.ask.operation != "DescribeInstances"]
    scan = client.post("/api/scans", json=START).json()["id"]
    served.finish()
    line = client.get(f"/api/scans/{scan}").json()
    assert (line["status"], line["problem"]["code"]) == ("failed", "bug")
    assert served.log_text().count(f"bug {line['problem']['ref']} NotSaved at ") == 1
    assert "DescribeInstances" not in line["problem"]["what"]
    served.aws.replies = whole
    assert client.post("/api/scans", json=START).status_code == 202


def test_a_scan_that_never_began(served: Served, client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("private")

    with monkeypatch.context() as m:
        m.setattr("cloudsentinel.scan.start_scan", broken)
        replies: list[Response] = []
        asking = Thread(target=lambda: replies.append(client.post("/api/scans", json=START)), daemon=True)
        asking.start()
        asking.join(10)
        assert replies, "it waits for a scan that will never begin"
        reply = replies[0]
    assert (reply.status_code, reply.json()["code"]) == (500, "bug")
    assert served.log_text().count("RuntimeError at ") == 1
    assert client.post("/api/scans", json=START).status_code == 202  # nothing stays locked


def test_the_log_of_a_scan_names_calls_and_nothing_else(served: Served, client: TestClient) -> None:
    client.post("/api/scans", json=START)
    served.finish()
    log = served.log_text()
    assert re.search(r"Z ec2:DescribeInstances ok \d+ms\n", log)
    for private in ("111122223333", "acme", "i-0", "sg-", "arn:"):
        assert private not in log


def test_the_sign_ins(client: TestClient) -> None:
    assert client.get("/api/profiles").json() == [
        {"name": "lab", "kind": "keys", "region": "us-east-1"},
        {"name": "work", "kind": "sso", "region": None},
    ]


def test_who_is_it(served: Served, client: TestClient) -> None:
    found = client.post("/api/check", json=CHECK).json()
    assert found == {
        "account": ACCOUNT,
        "number": "111122223333",
        "name": "lab",
        "who": "role/CloudSentinelRead",
        "kind": "role",
        "hint": None,
        "region": "us-east-1",
        "regions": [{"name": "us-east-1", "on": True}, {"name": "me-south-1", "on": False}],
        "services": [
            {"id": "ec2", "ready": True},
            {"id": "s3", "ready": False},
            {"id": "iam", "ready": False},
        ],
        "last_scan": None,
    }
    assert client.get("/api/scans").json() == []  # looking saves nothing
    scan = client.post("/api/scans", json=START).json()["id"]
    served.finish()
    served.aws.regions = None
    again = client.post("/api/check", json=CHECK).json()
    assert (again["last_scan"]["id"], again["regions"]) == (scan, None)


@pytest.mark.parametrize("service", ["s3", "iam"])
def test_services_that_are_not_ready(served: Served, client: TestClient, service: str) -> None:
    reply = client.post("/api/scans", json={**START, "service": service})
    assert (reply.status_code, reply.json()["code"]) == (400, "bad_input")
    assert served.aws.opened == 0
