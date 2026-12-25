"""A list that isn't complete must never look complete."""

import json
from pathlib import Path
from typing import Any

import pytest
from botocore.session import Session
from fake_aws import FakeAws, FakeTime

from cloudsentinel.collect import pages
from cloudsentinel.collect.asks import GLOBAL, Ask, Reply, Status
from cloudsentinel.collect.catalogue import Call, call, load
from cloudsentinel.collect.lanes import Lanes
from cloudsentinel.collect.reader import LiveReader
from cloudsentinel.collect.redact import Redactor

VPCS = Ask.make("ec2", "DescribeVpcs", "us-east-1")
REGIONS = Ask.make("ec2", "DescribeRegions", "us-east-1")
EXCLUSIONS = Ask.make("ec2", "DescribeVpcBlockPublicAccessExclusions", "us-east-1")


def vpcs(reply: Reply) -> list[str]:
    assert reply.content is not None
    return [v["VpcId"] for v in reply.content["Vpcs"]]


def exclusions(*names: str, more: str = "") -> str:
    items = "".join(f"<item><exclusionId>{n}</exclusionId></item>" for n in names)
    token = f"<nextToken>{more}</nextToken>" if more else ""
    name = "DescribeVpcBlockPublicAccessExclusionsResponse"
    return f"<{name}><vpcBlockPublicAccessExclusionSet>{items}</vpcBlockPublicAccessExclusionSet>{token}</{name}>"


def test_all_pages_become_one_reply(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.vpcs("a", "b", more="1")
    aws.vpcs("c", more="2")
    aws.vpcs("d")
    reply = reader.read(VPCS, time.stop)
    assert reply.status is Status.OK
    assert vpcs(reply) == ["a", "b", "c", "d"]
    assert (reply.pages, reply.rows) == (3, 4)
    assert reply.content is not None
    assert set(reply.content) == {"Vpcs"}  # no token, nothing about sending
    assert "NextToken=2" in aws.sent[2][1]


def test_pages_that_boto3_does_not_know(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.say(exclusions("a", more="1"))
    aws.say(exclusions("b"))
    reply = reader.read(EXCLUSIONS, time.stop)
    assert (reply.status, reply.pages, reply.rows) == (Status.OK, 2, 2)
    assert "NextToken" not in aws.sent[0][1]
    assert "NextToken=1" in aws.sent[1][1]


@pytest.mark.row(18)
def test_page_three_of_five_fails(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.vpcs("a", more="1")
    aws.vpcs("b", more="2")
    aws.ec2_error("UnauthorizedOperation", "no", 403)
    reply = reader.read(VPCS, time.stop)
    assert reply.status is Status.PARTIAL
    assert vpcs(reply) == ["a", "b"]
    assert reply.error_code == "UnauthorizedOperation"
    assert reply.error_text == "page 3 failed: no"


def test_the_first_page_fails(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.ec2_error("UnauthorizedOperation", "no", 403)
    reply = reader.read(VPCS, time.stop)
    assert (reply.status, reply.content) == (Status.DENIED, None)


@pytest.mark.row(19)
@pytest.mark.parametrize("ask", [VPCS, EXCLUSIONS])
def test_the_same_token_twice(reader: LiveReader, aws: FakeAws, time: FakeTime, ask: Ask) -> None:
    for name in ("a", "b"):
        if ask == VPCS:
            aws.vpcs(name, more="again")
        else:
            aws.say(exclusions(name, more="again"))
    reply = reader.read(ask, time.stop)
    assert (reply.status, reply.rows) == (Status.PARTIAL, 2)
    assert reply.error_text == "AWS repeated a page"
    assert len(aws.sent) == 2


@pytest.mark.row(20)
def test_an_empty_page_with_a_token(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.vpcs(more="1")
    aws.vpcs(more="2")
    aws.vpcs("a")
    reply = reader.read(VPCS, time.stop)
    assert (reply.status, vpcs(reply)) == (Status.OK, ["a"])


def test_empty_pages_for_ever(
    reader: LiveReader, aws: FakeAws, time: FakeTime, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pages, "MOST_EMPTY", 3)
    for n in range(4):
        aws.vpcs(more=str(n))
    assert reader.read(VPCS, time.stop).status is Status.PARTIAL
    assert len(aws.sent) == 3


@pytest.mark.row(21)
def test_a_complete_reply_with_a_token(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    client: Any = reader._client(call("ec2", "DescribeRegions"), "us-east-1")
    region = {"RegionName": "us-east-1"}
    client.meta.events.register(
        "after-call.ec2.DescribeRegions", lambda parsed, **_: parsed.update(NextToken="more")
    )  # AWS may add one, and our boto3 would only see it after an update
    aws.say(f"<R><regionInfo><item><regionName>{region['RegionName']}</regionName></item></regionInfo></R>")
    reply = reader.read(REGIONS, time.stop)
    assert reply.status is Status.PARTIAL
    assert reply.content == {"Regions": [region]}


@pytest.mark.row(22)
def test_too_many_rows(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.vpcs("a", "b", "c", more="1")
    aws.vpcs("d", "e", "f", more="2")
    reply = reader.read(VPCS, time.stop)
    assert (reply.status, reply.rows) == (Status.PARTIAL, 6)
    assert reply.error_text == "stopped at 5"


def test_the_limit_and_its_text(session: Any, lanes: Lanes, time: FakeTime) -> None:
    assert LiveReader(session, lanes, Redactor(b"test"), time.now)._most == 200_000
    assert f"stopped at {200_000:,}" == "stopped at 200,000"


def test_exactly_as_many_rows_as_allowed(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.vpcs("a", "b", "c", "d", "e")
    assert reader.read(VPCS, time.stop).status is Status.OK


def test_the_size_of_a_page(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    sized = [c for c in load().values() if c.size and c.service == "ec2" and not c.takes]
    assert sized
    aws.say("<R></R>")
    reader.read(sized[0].ask("us-east-1"), time.stop)
    assert f"MaxResults={sized[0].size}" in aws.sent[0][1]


def test_stop_between_two_pages(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.vpcs("a", more="1")
    client: Any = reader._client(call("ec2", "DescribeVpcs"), "us-east-1")
    client.meta.events.register("after-call.ec2.DescribeVpcs", lambda **_: time.stop.set())
    reply = reader.read(VPCS, time.stop)
    assert (reply.status, vpcs(reply), reply.error_text) == (Status.PARTIAL, ["a"], "stopped early")


def test_stop_before_the_first_page(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    time.stop.set()
    with pytest.raises(pages.Stopped):
        reader.read(VPCS, time.stop)
    assert not aws.sent


def test_times_and_policies_are_plain_json(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    policy = "%7B%22Version%22%3A%20%222012-10-17%22%7D"
    role = f"<RoleName>r</RoleName><CreateDate>2025-01-02T03:04:05Z</CreateDate><AssumeRolePolicyDocument>{policy}"
    aws.say(
        "<GetRoleResponse><GetRoleResult><Role>"
        f"{role}</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>"
    )
    reply = reader.read(Ask.make("iam", "GetRole", GLOBAL, RoleName="r"), time.stop)
    assert reply.content == {
        "Role": {
            "RoleName": "r",
            "CreateDate": "2025-01-02T03:04:05+00:00",
            "AssumeRolePolicyDocument": {"Version": "2012-10-17"},
        }
    }
    assert json.loads(json.dumps(reply.content)) == reply.content
    assert pages.plain({"a": (b"hi", 1)}) == {"a": ["aGk=", 1]}


def paged() -> list[Call]:
    return [c for c in load().values() if c.page == "auto"]


@pytest.mark.parametrize("one", paged(), ids=lambda c: c.name)
def test_we_see_every_token_that_boto3_uses(one: Call) -> None:
    """Otherwise a long list would be called complete after its first page."""
    loader: Any = Session().get_component("data_loader")
    config = loader.load_service_model(one.service, "paginators-1")["pagination"][one.operation]
    names = config["output_token"]
    for name in [names] if isinstance(names, str) else names:
        page: dict[str, Any] = {}
        *above, last = name.split(".")
        home = page
        for part in above:
            home = home.setdefault(part, {})
        home[last] = "more"
        assert pages._token(page, one) == "more"


def test_the_list_inside_a_list(tmp_path: Path) -> None:
    """CloudFront puts its rows and its token one level down."""
    origins = call("cloudfront", "ListVpcOrigins")
    first = {"VpcOriginList": {"Items": [1], "NextMarker": "m", "IsTruncated": True}}
    assert pages._token(first, origins) == "m"
    assert pages.token_parameter(origins.page) == "Marker"
    pages._join(first, {"VpcOriginList": {"Items": [2]}}, origins.rows)
    pages._tidy(first)
    assert first == {"VpcOriginList": {"Items": [1, 2]}}
