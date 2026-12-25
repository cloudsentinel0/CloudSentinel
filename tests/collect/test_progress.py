"""What the page hears. It builds itself only from these events."""

import json

from saved import load
from scans import SERVERS, Lab, about_buckets, changed

from cloudsentinel.collect.follow import first_list
from cloudsentinel.collect.progress import MOST_THINGS, Waiting
from cloudsentinel.errors import Problem, UserProblem

LAB = load("lab1")


def test_a_scan_tells_its_story_in_order(lab: Lab) -> None:
    done = lab.scan(LAB, think=about_buckets)
    size = len(first_list("ec2", "us-east-1"))
    assert done.kinds == [
        "started",
        "reply",  # who are we
        *["round", *["reply"] * size, "picture"],
        *["round", *["reply"] * 3, "picture"],
        *["round", "reply", "picture"],
        *["settling", "reply"],  # IAM once more
        "done",
    ]
    assert done.told[0].model_dump() == {
        "kind": "started",
        "scan": done.id,
        "account": "aws:111122223333",
        "service": "ec2",
        "region": "us-east-1",
    }
    rounds = [e for e in done.told if e.kind == "round"]
    assert [e.number for e in rounds] == [1, 2, 3]
    assert rounds[0].why != rounds[1].why == rounds[2].why


def test_a_reply_says_what_was_read_in_words(lab: Lab) -> None:
    told = lab.scan(LAB, think=about_buckets).told
    lines = {e.about: (e.status, e.rows) for e in told if e.kind == "reply"}
    assert lines["servers"] == ("ok", 1)
    assert lines["policy of acme-edge-logs-prod-111122223333-us-east-1"] == ("none", None)


def test_the_map_grows(lab: Lab) -> None:
    done = lab.scan(LAB)
    grew = next(e for e in done.told if e.kind == "picture")
    assert [t.kind for t in grew.things] == ["network", "server", "load_balancer", "role", *["bucket"] * 3]
    assert grew.more == 0
    ids = {t.id for t in grew.things}
    assert all(t.of in ids for t in grew.things if t.of)


def test_a_big_account_shows_the_first_sixty(lab: Lab) -> None:
    def many(content: dict[str, list[dict[str, list[dict[str, str]]]]]) -> None:
        one = content["Reservations"][0]["Instances"][0]
        content["Reservations"][0]["Instances"] = [{**one, "InstanceId": f"i-{n:017x}"} for n in range(100)]

    replies = [r for r in LAB if r.ask != SERVERS] + [changed(LAB, SERVERS, many)]
    grew = next(e for e in lab.scan(replies).told if e.kind == "picture")
    assert len(grew.things) == MOST_THINGS == 60
    assert len(grew.things) + grew.more == 1 + 100 + 1 + 1 + 3


def test_events_are_plain_json() -> None:
    assert json.loads(Waiting(lane="ec2", seconds=1.5).model_dump_json()) == {
        "kind": "waiting",
        "lane": "ec2",
        "seconds": 1.5,
    }
    problem = Problem.of(UserProblem("signed_out", "It ended.", "Sign in again.", "aws login"))
    assert problem.model_dump() == {
        "code": "signed_out",
        "what": "It ended.",
        "do": "Sign in again.",
        "command": "aws login",
        "scan": None,
        "ref": None,
    }
