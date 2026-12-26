"""Every call exists, only reads, and nothing else can be sent."""

import json
from dataclasses import replace
from typing import Any

import check_catalogue
import pytest
from play_aws import BUCKETS

from cloudsentinel.aws.session import AwsSession, NotInCatalogue
from cloudsentinel.collect.asks import GLOBAL
from cloudsentinel.collect.catalogue import call, lists, load, read


def test_every_call_is_real_and_only_reads() -> None:
    assert [f"{n}: {p}" for n, c in load().items() for p in check_catalogue.problems(c)] == []


@pytest.mark.parametrize(
    ("name", "change", "complaint"),
    [
        ("s3:GetBucketPolicy", {"operation": "PutBucketPolicy"}, "only reads"),
        ("s3:GetBucketPolicy", {"operation": "GetNothing"}, "doesn't know this call"),
        ("s3:GetBucketPolicy", {"takes": ("Bukket",)}, "unknown parameters"),
        ("s3:GetBucketPolicy", {"takes": ()}, "AWS needs"),
        ("ec2:DescribeInstances", {"send": {}}, "servers that AWS manages"),
        ("ec2:DescribeInstances", {"rows": ("Instances",)}, "no list Instances"),
        ("ec2:DescribeInstances", {"page": "all"}, "use page: auto"),
        ("ec2:DescribeRouteTables", {"size": 1000}, "at most 100"),
        ("iam:GetAccountAuthorizationDetails", {"rows": ("RoleDetailList",)}, "boto3 pages through"),
        ("s3control:ListAccessPoints", {"page": "one"}, "so it comes in pages"),
        ("s3control:ListAccessPoints", {"page": "Marker"}, "no token Marker"),
        ("s3control:ListAccessPoints", {"page": "auto"}, "can't page this one"),
        ("s3:ListBuckets", {"born": (replace(lists()[0], rows="Buckets", born="Made"),)}, "no field"),
    ],
)
def test_the_checker_notices(name: str, change: dict[str, Any], complaint: str) -> None:
    assert complaint in " ".join(check_catalogue.problems(replace(load()[name], **change)))


@pytest.mark.row(40)
def test_servers_that_aws_manages_are_included() -> None:
    for operation in ("DescribeInstances", "DescribeNetworkInterfaces", "DescribeVolumes"):
        assert call("ec2", operation).send["IncludeManagedResources"] is True


@pytest.mark.row(33)
def test_a_new_field_of_aws_is_noticed() -> None:
    known = json.loads(check_catalogue.KNOWN.read_text())
    now = check_catalogue.fields(load())
    assert check_catalogue.new_fields(known, now) == []
    known["ec2 Instance"].remove("PublicIpAddress")
    del known["s3 Bucket"]
    new = check_catalogue.new_fields(known, now)
    assert "ec2 Instance.PublicIpAddress" in new
    assert "s3 Bucket.Name" in new


@pytest.mark.row(34)
def test_a_call_that_is_not_in_the_list_does_not_exist() -> None:
    with pytest.raises(KeyError, match="s3:PutObject is not in the catalogue"):
        call("s3", "PutObject")


@pytest.mark.row(11, 34)
@pytest.mark.parametrize(
    ("service", "method", "params"),
    [
        ("s3", "put_object", {"Bucket": "acme", "Key": "k"}),
        ("s3", "get_object", {"Bucket": "acme", "Key": "k"}),
        ("ec2", "terminate_instances", {"InstanceIds": ["i-1"]}),
        ("secretsmanager", "get_secret_value", {"SecretId": "s"}),
        ("iam", "create_access_key", {}),
    ],
)
def test_even_an_administrator_sends_only_what_is_in_the_list(
    session: AwsSession, service: str, method: str, params: dict[str, Any], blocked: list[str]
) -> None:
    client = session.client(service, "us-east-1")
    with pytest.raises(NotInCatalogue):
        getattr(client, method)(**params)
    assert blocked == []


def test_a_call_from_the_list_gets_as_far_as_the_network(session: AwsSession, blocked: list[str]) -> None:
    with pytest.raises(BaseException, match="may not use the network"):
        session.client("sts", "us-east-1").get_caller_identity()  # type: ignore[attr-defined]
    assert "sts.us-east-1.amazonaws.com" in blocked
    blocked.clear()


def test_the_question_of_a_call() -> None:
    policy = call("s3", "GetBucketPolicy")
    assert call("s3", "ListBuckets").ask("eu-west-1") == BUCKETS
    ask = policy.ask("eu-west-1", Bucket="acme-backups")
    assert ask.region == GLOBAL  # a bucket's name is unique, so its policy counts for all regions
    assert policy.words(ask) == "policy of acme-backups"
    assert call("kms", "GetKeyPolicy").ask("eu-west-1", KeyId="k").region == "eu-west-1"
    assert call("ec2", "DescribeVpcs").ask("eu-west-1").region == "eu-west-1"


def test_a_question_must_be_complete() -> None:
    policy = call("s3", "GetBucketPolicy")
    with pytest.raises(ValueError, match="takes"):
        policy.ask("us-east-1")
    with pytest.raises(ValueError, match="takes"):
        policy.ask("us-east-1", Bucket="a", Key="b")
    with pytest.raises(ValueError, match="everything"):
        call("organizations", "ListPoliciesForTarget").ask("us-east-1", TargetId="1", Filter=[])


def test_which_lists_tell_that_a_name_is_still_the_same_thing() -> None:
    assert {(one.operation, one.param) for one in lists()} == {
        ("ListBuckets", "Bucket"),
        ("ListFunctions", "FunctionName"),
        ("GetAccountAuthorizationDetails", "UserName"),
        ("GetAccountAuthorizationDetails", "RoleName"),
        ("DescribeDBSnapshots", "DBSnapshotIdentifier"),
        ("DescribeDBClusterSnapshots", "DBClusterSnapshotIdentifier"),
    }


@pytest.mark.parametrize(
    ("line", "complaint"),
    [
        ("{batch: 1, page: one}", "about"),
        ("{batch: 9, about: x, page: one}", "batch 9"),
        ("{batch: 1, about: x, page: one, where: moon}", "moon"),
        ("{batch: 1, about: x, page: one, take: [A]}", "unknown field"),
        ("{batch: 1, about: 'x {B}', page: one, takes: [A]}", "names"),
        ("{batch: 1, about: x, page: one, takes: [A], send: {A: 1}}", "sent and taken"),
        ("{batch: 1, about: x, page: one, born: [[R, N, C, P]]}", "isn't in 'rows'"),
    ],
)
def test_a_mistake_in_the_file_stops_the_app(line: str, complaint: str) -> None:
    with pytest.raises(ValueError, match="s3:GetX in the catalogue") as caught:
        read(f"S3:\n  s3:GetX: {line}")
    assert complaint in str(caught.value)


def test_the_same_call_twice() -> None:
    line = "s3:GetX: {batch: 1, about: x, page: one}"
    with pytest.raises(ValueError, match="twice"):
        read(f"A:\n  {line}\nB:\n  {line}")
