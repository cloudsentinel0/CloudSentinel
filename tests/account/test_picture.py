"""What we know, what was looked at, and what is missing."""

from datetime import datetime
from typing import Any

import pytest
from pictures import HERE, Known, picture
from saved import load
from scans import BUCKETS, IAM, SERVERS, changed, policy, refused

from cloudsentinel.account.first_look import loose_ends, things_seen
from cloudsentinel.account.picture import Picture
from cloudsentinel.answers import NotRead, Value
from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.knowledge.questions import QUESTIONS, Look
from cloudsentinel.settings import Settings

LOGS = "acme-edge-logs-prod-111122223333-us-east-1"  # has no policy
BACKUPS = "acme-payments-backups-prod-111122223333-us-east-1"


def lab() -> Picture[Known]:
    return picture(*load("lab1"))


# ---- three kinds of "nothing"


def test_there_is_one_there_is_none_and_nobody_knows() -> None:
    p = picture(*[r for r in load("lab1") if r.ask != policy(BACKUPS)])
    assert p.get("s3", "GetBucketPolicy", Bucket=LOGS) is None
    with pytest.raises(NotRead) as caught:
        p.get("s3", "GetBucketPolicy", Bucket=BACKUPS)["Policy"]
    assert caught.value.ask == str(policy(BACKUPS))
    assert lab().get("s3", "GetBucketPolicy", Bucket=BACKUPS)["Policy"]


def test_a_refused_list_is_not_an_empty_one() -> None:
    p = picture(refused(BUCKETS))
    with pytest.raises(NotRead, match="names of all buckets"):
        list(p.rows("s3", "ListBuckets"))
    assert picture(*load("empty")).rows("s3", "ListBuckets") == []


def test_a_reply_without_its_list_is_not_an_empty_one() -> None:
    p = picture(changed(load("lab1"), BUCKETS, lambda c: c.pop("Buckets")))
    with pytest.raises(NotRead, match="without its list"):
        len(p.rows("s3", "ListBuckets"))


def test_there_is_none_gives_an_empty_list() -> None:
    p = picture(refused(BUCKETS, Status.NONE, "NoSuchThing"))
    assert p.rows("s3", "ListBuckets") == []


ORIGINS = Ask.make("cloudfront", "ListVpcOrigins", "global")


@pytest.mark.parametrize(
    ("content", "rows"),
    [
        ({"VpcOriginList": {"Quantity": 1, "Items": [{"Id": "a"}]}}, [{"Id": "a"}]),
        ({"VpcOriginList": {"Quantity": 0}}, []),  # CloudFront leaves out what is empty
        ({"VpcOriginList": {"Quantity": 1}}, None),
        ({}, None),
    ],
)
def test_a_list_one_level_down(now: datetime, content: dict[str, Any], rows: list[Any] | None) -> None:
    found = picture(Reply(ORIGINS, Status.OK, content, now)).rows("cloudfront", "ListVpcOrigins")
    if rows is None:
        with pytest.raises(NotRead):
            len(found)
    else:
        assert found == rows


def test_rows_needs_a_call_with_one_list() -> None:
    with pytest.raises(ValueError, match="RoleDetailList"):
        lab().rows("iam", "GetAccountAuthorizationDetails")


@pytest.mark.parametrize("status", [Status.OK, Status.PARTIAL])
def test_only_a_whole_list_can_say_that_something_is_missing(now: datetime, status: Status) -> None:
    p = picture(Reply(BUCKETS, status, {"Buckets": [{"Name": "acme-a"}]}, now))
    assert p.rows("s3", "ListBuckets") == [{"Name": "acme-a"}]  # what is in it is there, either way
    assert p.complete("s3", "ListBuckets") == (status is Status.OK)


def test_an_old_list_that_was_refused_since_is_not_whole() -> None:
    p = picture(*load("lab1"), refused_since=frozenset({BUCKETS}))
    assert len(p.rows("s3", "ListBuckets")) == 3
    assert not p.complete("s3", "ListBuckets")
    assert not picture().complete("s3", "ListBuckets")


# ---- what is missing


def test_wanted_is_what_somebody_looked_at_and_nobody_read() -> None:
    p = picture(*load("empty"))
    p.get("ec2", "DescribeInstances")
    assert p.wanted == frozenset()
    p.get("s3", "GetBucketPolicy", Bucket=LOGS)
    assert p.wanted == {policy(LOGS)}


def test_an_old_reply_is_used_and_wanted_again() -> None:
    p = picture(*load("lab1"), is_fresh=lambda k: k.reply.ask != BUCKETS)
    assert len(p.rows("s3", "ListBuckets")) == 3
    p.get("ec2", "DescribeInstances")
    assert p.wanted == {BUCKETS}


def test_the_map_wants_nothing() -> None:
    p = picture()
    assert things_seen(p) == []
    assert p.wanted == frozenset()


# ---- what an answer rests on


def test_a_trace_holds_exactly_what_was_looked_at_inside() -> None:
    p = lab()
    p.get("ec2", "DescribeVpcs")
    with p.trace() as outer:
        p.get("ec2", "DescribeInstances")
        with p.trace() as inner:
            p.rows("s3", "ListBuckets")
            p.get("s3", "GetBucketPolicy", Bucket=LOGS)  # "there is none" is something we rest on, too
    assert inner == {BUCKETS, policy(LOGS)}
    assert outer == {SERVERS, BUCKETS, policy(LOGS)}


def test_whoever_uses_a_saved_value_rests_on_the_same_replies() -> None:
    p = lab()
    worked = []

    def names() -> list[str]:
        worked.append(1)
        return [b["Name"] for b in p.rows("s3", "ListBuckets")]

    with p.trace() as first:
        p.once("names", names)
    with p.trace() as second:
        again = p.once("names", names)
    assert len(again) == 3
    assert worked == [1]
    assert first == second == {BUCKETS}


def test_a_saved_value_that_uses_another() -> None:
    p = lab()
    with p.trace():
        p.once("inner", lambda: p.rows("s3", "ListBuckets"))
    with p.trace() as used:
        p.once("outer", lambda: (p.once("inner", list), p.get("ec2", "DescribeInstances")))
    assert used == {BUCKETS, SERVERS}


def test_an_error_inside_leaves_the_trace_in_order() -> None:
    p = picture()
    with p.trace() as outer:
        with pytest.raises(NotRead), p.trace():
            len(p.rows("s3", "ListBuckets"))
        p.get("ec2", "DescribeInstances")
    assert outer == {BUCKETS, SERVERS}


# ---- the first look


def test_things_of_the_lab() -> None:
    found = [(t.kind, t.name, t.of) for t in things_seen(lab())]
    server, vpc = "i-0a1b2c3d4e5f60001", "vpc-0a1b2c3d4e5f60001"
    assert found[:4] == [
        ("network", "acme-payments-prod-vpc", ()),
        ("server", "acme-payments-api-prod-01", (vpc,)),
        ("load_balancer", "acme-payments-edge-prod-alb", (vpc,)),
        ("role", "acme-payments-api-prod-role", (server,)),
    ]
    assert [kind for kind, _, _ in found[4:]] == ["bucket"] * 3


def deleted(content: dict[str, Any]) -> None:
    content["Reservations"][0]["Instances"][0]["State"]["Name"] = "terminated"


def test_a_deleted_server_is_no_longer_on_the_map() -> None:
    p = picture(*[r for r in load("lab1") if r.ask != SERVERS], changed(load("lab1"), SERVERS, deleted))
    assert not {t.kind for t in things_seen(p)} & {"server", "role"}


def test_everything_that_is_named_is_there() -> None:
    for name in ("lab1", "empty"):
        assert loose_ends(picture(*load(name)), HERE) == frozenset()


@pytest.mark.parametrize(
    ("operation", "field"),
    [
        ("DescribeSecurityGroups", "SecurityGroups"),
        ("DescribeSubnets", "Subnets"),
        ("DescribeVpcs", "Vpcs"),
        ("DescribeInstances", "Reservations"),
        ("GetAccountAuthorizationDetails", "RoleDetailList"),
    ],
)
def test_a_name_that_leads_nowhere(operation: str, field: str) -> None:
    ask = next(r.ask for r in load("lab1") if r.ask.operation == operation)
    without = changed(load("lab1"), ask, lambda c: c[field].clear())
    others = [r for r in load("lab1") if r.ask != ask]
    assert loose_ends(picture(*others, without), HERE) == {ask}
    # Refused, or refused since: reading it again changes nothing
    assert loose_ends(picture(*others, refused(ask)), HERE) == frozenset()
    assert loose_ends(picture(*others, without, refused_since=frozenset({ask})), HERE) == frozenset()


def test_a_card_that_only_its_server_names() -> None:
    cards = Ask.make("ec2", "DescribeNetworkInterfaces", HERE)

    def name_a_card(content: dict[str, Any]) -> None:
        content["Reservations"][0]["Instances"][0]["NetworkInterfaces"] = [{"NetworkInterfaceId": "eni-0new"}]

    p = picture(*[r for r in load("lab1") if r.ask != SERVERS], changed(load("lab1"), SERVERS, name_a_card))
    assert loose_ends(p, HERE) == {cards}


def test_a_card_of_another_accounts_server_is_no_loose_end() -> None:
    cards = Ask.make("ec2", "DescribeNetworkInterfaces", HERE)

    def lend(content: dict[str, Any]) -> None:
        content["NetworkInterfaces"][0]["Attachment"] |= {
            "InstanceId": "i-0other",
            "InstanceOwnerId": "444455556666",
        }

    p = picture(*[r for r in load("lab1") if r.ask != cards], changed(load("lab1"), cards, lend))
    assert loose_ends(p, HERE) == frozenset()


def test_what_a_deleted_server_names_is_no_loose_end() -> None:
    def delete_and_rename(content: dict[str, Any]) -> None:
        deleted(content)
        content["Reservations"][0]["Instances"][0]["IamInstanceProfile"]["Arn"] = (
            "arn:aws:iam::111122223333:instance-profile/x"
        )

    p = picture(
        *[r for r in load("lab1") if r.ask != SERVERS], changed(load("lab1"), SERVERS, delete_and_rename)
    )
    assert IAM not in loose_ends(p, HERE)


# ---- what an answer rests on


@pytest.mark.row(113)
def test_a_rule_that_touches_what_nobody_has_read() -> None:
    """Unknown, and noted to be read. Never a crash, never "no"."""
    seen = picture()
    look = Look(seen, "aws:111122223333", Settings())
    server = "arn:aws:ec2:us-east-1:111122223333:instance/i-1"
    role = "arn:aws:iam::111122223333:role/acme"
    asked = {
        "reaches": ("internet", server),
        "server_role": (server, role),
        "metadata_on": (server,),
        "can": (role, "s3:GetObject", "arn:aws:s3:::acme"),
        "anyone_can": ("s3:GetObject", "arn:aws:s3:::acme"),
    }
    assert asked.keys() == QUESTIONS.keys()
    for name, args in asked.items():
        assert look.ask(name, args).value is Value.UNKNOWN, name
    assert {SERVERS, IAM} <= seen.wanted
    assert policy("acme") in seen.wanted


@pytest.mark.row(114)
def test_a_thing_that_a_policy_names_and_that_we_can_not_find() -> None:
    """Mentioned, but not found. Unknown, not "nothing there"."""

    def other_role(content: dict[str, Any]) -> None:
        content["RoleDetailList"][0]["RoleName"] = "another"
        content["RoleDetailList"][0]["Arn"] = "arn:aws:iam::111122223333:role/another"

    replies = [changed(load("lab1"), IAM, other_role) if r.ask == IAM else r for r in load("lab1")]
    look = Look(picture(*replies), "aws:111122223333", Settings())
    role = "arn:aws:iam::111122223333:role/acme-payments-api-prod-role"
    answer = look.ask("can", (role, "s3:GetObject", f"arn:aws:s3:::{BACKUPS}"))
    assert answer.value is Value.UNKNOWN
    assert [m.what for m in answer.missing] == ["role/acme-payments-api-prod-role, which something names"]


def test_a_value_that_was_worked_out_once_keeps_what_it_rests_on() -> None:
    p, worked = lab(), []

    def work() -> int:
        worked.append(1)
        return len(p.rows("s3", "ListBuckets"))

    for _ in range(2):
        with p.trace() as used:
            assert p.once("buckets", work) == 3
        assert used == {BUCKETS}
    assert worked == [1]


def test_looking_aside_leaves_no_trace_until_somebody_says_so() -> None:
    p = lab()
    with p.trace() as used:
        with p.aside() as beside:
            p.rows("s3", "ListBuckets")
            p.get("ec2", "DescribeInstances")
        assert beside == {BUCKETS, SERVERS}
        assert used == set()
        p.rests_on({SERVERS})
    assert used == {SERVERS}


def test_which_replies_are_old() -> None:
    p = picture(*load("lab1"), is_fresh=lambda k: k.reply.ask != IAM, refused_since=frozenset({BUCKETS}))
    found = p.old([BUCKETS, IAM, SERVERS, policy("acme-not-there")])
    assert [(o.ask, o.refused) for o in found] == [(IAM, False), (BUCKETS, True)]


def test_a_thing_in_another_region() -> None:
    p = picture()
    p.get("kms", "GetKeyPolicy", region="eu-west-1", KeyId="1")
    p.get("kms", "GetKeyPolicy", KeyId="1")
    assert {a.region for a in p.wanted} == {"eu-west-1", "us-east-1"}
