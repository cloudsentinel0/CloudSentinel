"""The lab from end to end: saved replies, doors, permissions, attack steps, paths."""

import json

import pytest
from pictures import picture
from results import finish
from saved import load
from variants import BACKUPS, CUSTOMERS, LOGS, ROLE, SERVER, base, count, key, lab, look

from cloudsentinel.analyse import Way, behind
from cloudsentinel.engine.rules import Fact
from cloudsentinel.knowledge.questions import Look
from cloudsentinel.settings import Settings

THROUGH_SERVER = ("NET-FOOTHOLD", "EC2-ROLE-CREDENTIALS", "S3-READ")
NETWORK = {
    *("ec2:DescribeInstances", "ec2:DescribeNetworkInterfaces", "ec2:DescribeInternetGateways"),
    *("ec2:DescribeVpcBlockPublicAccessOptions", "ec2:DescribeRouteTables", "ec2:DescribeNetworkAcls"),
    "ec2:DescribeSecurityGroups",
}
OF_A_ROLE = {"iam:GetAccountAuthorizationDetails", "organizations:DescribeOrganization"}
OF_A_BUCKET = {"s3:ListBuckets", "s3:GetBucketPolicy", "s3:GetBucketEncryption"}
AGAINST_STRANGERS = {
    *("s3:GetBucketOwnershipControls", "s3:GetPublicAccessBlock", "s3control:GetPublicAccessBlock"),
}


def reads(bucket: str) -> str:
    return str(Fact("reads", (f"arn:aws:s3:::{bucket}",)))


def way(bucket: str, *rules: str) -> Way:
    return next(w for w in base().ways if key(w) == (reads(bucket), rules))


@pytest.mark.row(100)
@pytest.mark.row(101)
def test_exactly_three_paths() -> None:
    """Three open ports are one path. Two ways to the same bucket are two."""
    assert sorted(map(key, base().ways)) == sorted(
        [
            (reads(CUSTOMERS), THROUGH_SERVER),
            (reads(BACKUPS), THROUGH_SERVER),
            (reads(BACKUPS), ("S3-PUBLIC-READ",)),
        ]
    )
    assert count(base()) == (3, 0)
    assert [len(w.status.assumptions) for w in base().ways if len(w.steps) == 3] == [1, 1]


def test_the_things_on_the_way() -> None:
    steps = way(CUSTOMERS, *THROUGH_SERVER).steps
    assert [str(s.fact) for s in steps] == [f"runs_code({SERVER})", f"holds({ROLE})", reads(CUSTOMERS)]


def test_every_proof_leads_to_its_place_in_a_reply() -> None:
    contents = {str(ask): r.content for ask, r in lab().replies.items()}
    seen = 0
    for w in base().ways:
        for step in w.steps:
            for need, answer in step.checks:
                assert answer.because, need
                for proof in answer.because:
                    place = contents[proof.ask]
                    for part in proof.pointer.split("/")[1:]:
                        place = json.loads(place) if isinstance(place, str) else place
                        place = place[int(part)] if isinstance(place, list) else place[part]
                    assert place not in (None, "", [], {})
                    seen += 1
    assert seen > 20


@pytest.mark.parametrize(
    ("found", "calls"),
    [
        (way(CUSTOMERS, *THROUGH_SERVER), NETWORK | OF_A_ROLE | OF_A_BUCKET),
        (way(BACKUPS, *THROUGH_SERVER), NETWORK | OF_A_ROLE | OF_A_BUCKET),
        (
            way(BACKUPS, "S3-PUBLIC-READ"),
            {"organizations:DescribeOrganization"} | OF_A_BUCKET | AGAINST_STRANGERS,
        ),
    ],
    ids=["customers", "backups through the server", "backups directly"],
)
def test_a_path_rests_only_on_the_replies_it_needs(found: Way, calls: set[str]) -> None:
    """Else its age, its proof and "why is it gone?" would be about the whole account."""
    look = Look(picture(*load("lab1")), "aws:111122223333", Settings())
    asks = frozenset().union(*(behind(look, s) for s in found.steps))
    assert {f"{a.service}:{a.operation}" for a in asks} == calls
    bucket = found.target.args[0].rpartition(":")[2]
    assert {dict(a.params)["Bucket"] for a in asks if "Bucket" in dict(a.params)} == {bucket}
    assert asks <= base().behind_paths


def test_nothing_is_missing_and_nothing_is_lost() -> None:
    assert base().wanted == frozenset()
    assert base().outside.open_ends == []
    assert base().inside.open_ends == []


def test_the_logs_are_shut_and_we_say_why() -> None:
    why = {
        s.rule.id: s.answer.because[0].text
        for s in base().outside.blocked
        if s.env.get("B", "").endswith(LOGS)
    }
    assert why == {
        "S3-PUBLIC-READ": "no resource-based policy allows the s3:GetObject action",
        "S3-READ": "no identity-based policy allows the s3:GetObject action",
    }


def test_what_is_behind_a_shut_server_is_looked_at_too() -> None:
    account = lab(lambda a: a.group.update(IpPermissions=[]))
    found = look(account)
    assert count(found) == (1, 0)
    assert Fact("reads", (f"arn:aws:s3:::{CUSTOMERS}",)) in found.inside.facts


@pytest.mark.parametrize(
    ("settings", "paths"),
    [
        ({"start_internet": False}, 0),
        ({"start_anyone": False}, 3),
        ({"assumed_steps": 0}, 1),
        ({"own_addresses": ("0.0.0.0/0",)}, 1),
    ],
    ids=str,
)
def test_settings(settings: dict[str, object], paths: int) -> None:
    assert len(look(lab(), **settings).ways) == paths


def test_the_same_every_time() -> None:
    once, again = look(lab()), look(lab())
    assert [(key(w), w.status) for w in once.ways] == [(key(w), w.status) for w in again.ways]


@pytest.mark.row(110)
@pytest.mark.parametrize("servers", [True, False])
def test_a_public_bucket_needs_no_server(servers: bool) -> None:
    """It is a path of its own, so the screen lists it under "Also found, not through a server"."""
    account = lab() if servers else lab(lambda a: a.get("ec2", "DescribeInstances").update(Reservations=[]))
    found = finish(account)
    (one,) = [p for p in found.paths if p.through_server is None]
    assert (one.title, one.status) == ("Straight to payments backups", "confirmed")
    assert one.severity.level == "critical"
    assert len(found.paths) == (3 if servers else 1)


def test_the_finished_result_of_the_lab() -> None:
    found = finish()
    assert [(p.title, p.severity.level) for p in found.paths] == [
        ("Straight to payments backups", "critical"),
        ("Through the server to customer records", "critical"),
        ("Through the server to payments backups", "critical"),
    ]
    assert (found.complete, found.notices, found.open_ends) == (True, [], [])
    assert (found.coverage.not_read, found.coverage.regions_not_looked) == ([], ["us-west-2"])
    assert {p.change for p in found.paths} == {"first"}
