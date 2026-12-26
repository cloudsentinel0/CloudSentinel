"""The scanned accounts, and what was read there."""

from datetime import datetime, timedelta

from fastapi.testclient import TestClient
from play_aws import SERVERS, reply
from served import ACCOUNT, START, Served

from cloudsentinel.collect.asks import Status
from cloudsentinel.store.db import Store
from cloudsentinel.store.replies import end_scan, save_reply, start_scan


def scanned(store: Store, at: datetime, account: str, region: str) -> str:
    scan = start_scan(
        store,
        account=account,
        service="ec2",
        region=region,
        caller_arn="arn",
        redactor_version=1,
        now=at,
        name="acme",
    )
    save_reply(store, scan, reply(SERVERS, Status.DENIED, at))
    end_scan(store, scan, "done", now=at, rounds=1)
    return scan


def test_nothing_was_scanned_yet(client: TestClient) -> None:
    assert client.get("/api/accounts").json() == []
    reply = client.get(f"/api/accounts/{ACCOUNT}/coverage?region=us-east-1")
    assert (reply.status_code, reply.json()["code"]) == (404, "no_result")


def test_the_newest_comes_first(client: TestClient, store: Store, now: datetime) -> None:
    hour = timedelta(hours=1)
    other = "aws:444455556666"
    scanned(store, now - 9 * hour, ACCOUNT, "us-east-1")
    east = scanned(store, now - 3 * hour, ACCOUNT, "us-east-1")
    there = scanned(store, now - 2 * hour, other, "us-east-1")
    west = scanned(store, now - 1 * hour, ACCOUNT, "eu-west-1")
    found = client.get("/api/accounts").json()
    assert [(a["id"], a["number"], a["name"]) for a in found] == [
        (ACCOUNT, "111122223333", "acme"),
        (other, "444455556666", "acme"),
    ]
    assert [[(r["region"], r["last_scan"]["id"]) for r in a["regions"]] for a in found] == [
        [("eu-west-1", west), ("us-east-1", east)],
        [("us-east-1", there)],
    ]


def test_what_a_scan_read(served: Served, client: TestClient) -> None:
    client.post("/api/scans", json=START)
    served.finish()
    found = client.get(f"/api/accounts/{ACCOUNT}/coverage", params={"region": "us-east-1"}).json()
    assert sum(line["answered"] for line in found["calls"]) == 40  # everything that a rule needs, and no more
    assert found["regions_not_looked"] == ["us-west-2"]  # the third one is switched off
    assert "Global Accelerator" in found["services_not_covered"]
    assert found["not_read"] == []
    elsewhere = client.get(f"/api/accounts/{ACCOUNT}/coverage", params={"region": "eu-west-1"})
    assert elsewhere.json()["code"] == "no_result"
