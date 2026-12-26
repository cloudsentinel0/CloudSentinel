"""Every saved account must look exactly like AWS. A made-up field would make all other tests worthless."""

import json
import re
from datetime import datetime
from typing import Any

import pytest
from botocore.model import ListShape, MapShape, Shape, StructureShape
from botocore.session import Session
from botocore.validate import ParamValidator
from saved import load, names

from cloudsentinel.collect.asks import GLOBAL, Reply, Status
from cloudsentinel.collect.catalogue import call


def as_boto_gives_it(value: Any, shape: Shape) -> Any:
    """The way back from JSON: times from text, and policies that boto3 already opened as text."""
    if isinstance(shape, StructureShape) and isinstance(value, dict):
        return {
            k: as_boto_gives_it(v, shape.members[k]) if k in shape.members else v for k, v in value.items()
        }
    if isinstance(shape, ListShape) and isinstance(value, list):
        return [as_boto_gives_it(v, shape.member) for v in value]
    if isinstance(shape, MapShape) and isinstance(value, dict):
        return {k: as_boto_gives_it(v, shape.value) for k, v in value.items()}
    if shape.type_name == "timestamp" and isinstance(value, str):
        return datetime.fromisoformat(value)
    if shape.name == "policyDocumentType" and isinstance(value, dict):
        return json.dumps(value)
    return value


def wrong(reply: Reply) -> str:
    """What isn't as in AWS's own description of the call. Empty if all is well."""
    operation = Session().get_service_model(reply.ask.service).operation_model(reply.ask.operation)
    shape = operation.output_shape
    report = ParamValidator().validate(as_boto_gives_it(reply.content, shape), shape)
    return str(report.generate_report())


ALL = [(name, reply) for name in names() for reply in load(name)]


def test_there_are_accounts() -> None:
    assert "lab1" in names()


@pytest.mark.parametrize(("name", "reply"), ALL, ids=lambda v: v if isinstance(v, str) else str(v.ask)[:60])
def test_shape(name: str, reply: Reply) -> None:
    known = call(reply.ask.service, reply.ask.operation)
    assert known.ask(reply.ask.region, **dict(reply.ask.params)) == reply.ask
    if reply.status is Status.NONE:
        assert reply.error_code in known.none
    if reply.content is not None:
        assert wrong(reply) == ""


@pytest.mark.parametrize("name", names())
def test_nothing_is_younger_than_the_reply_about_it(name: str) -> None:
    """Storage drops what was read before a thing was made. So an impossible date would quietly empty the account."""
    replies = load(name)
    read = min(r.read_at for r in replies)
    text = json.dumps([r.content for r in replies])
    times = re.findall(r'"(?:Create|Creation|Launch)(?:Date|Time)": "([^"]+)"', text)
    assert times
    assert all(datetime.fromisoformat(born) < read for born in times)


def test_a_mistake_would_be_seen() -> None:
    good = next(r for _, r in ALL if r.ask.operation == "DescribeVpcs")
    vpc = {"VpcId": 7, "Nmae": "typo"}
    bad = Reply(good.ask, Status.OK, {"Vpcs": [vpc]}, good.read_at)
    assert "VpcId" in wrong(bad)
    assert "Nmae" in wrong(bad)


@pytest.mark.parametrize("name", names())
def test_only_made_up_accounts(name: str) -> None:
    text = json.dumps([[str(r.ask), r.content] for r in load(name)])
    numbers = set(re.findall(r"(?<![0-9a-f])\d{12}(?![0-9a-f])", text))
    assert numbers <= {"111122223333", "444455556666", "100000000001"}
    assert all(r.ask.region in {GLOBAL, "us-east-1"} for r in load(name))
