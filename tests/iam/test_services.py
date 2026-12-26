"""Keys, buckets, queues, and calls that need several checks."""

from typing import Any

import pytest
from policy_cases import CASES
from policy_cases import requests as of_case

from cloudsentinel.answers import NotRead, Unread, Value
from cloudsentinel.iam import calls
from cloudsentinel.iam.decide import Policies, decide
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.public import is_public
from cloudsentinel.iam.request import ABSENT, ANONYMOUS, CHOSEN, STRANGER, Caller, Place, Request
from cloudsentinel.iam.special import AclGrant, Bucket, KeyGrant

MINE, THEIRS = "111122223333", "444455556666"
YES, MAYBE, NO = Value.ALLOWED, Value.UNKNOWN, Value.DENIED
ROLE_ARN = f"arn:aws:iam::{MINE}:role/app"
ROLE = Caller(ROLE_ARN, "role", MINE, session_arn=f"arn:aws:sts::{MINE}:assumed-role/app/i-1", tags={})
PARTNER = Caller(f"arn:aws:iam::{THEIRS}:role/x", "role", THEIRS, tags={})
KEY = f"arn:aws:kms:us-east-1:{MINE}:key/1"
FILE = "arn:aws:s3:::acme-data/a.csv"
AN_ACCESS_POINT = f"arn:aws:s3:*:{MINE}:accesspoint/*"
GAP = Unread("reading it", "a gap")


def doc(*statements: dict[str, Any]) -> Policy:
    full = [{"Effect": "Allow", "Action": "*", "Resource": "*", **s} for s in statements]
    return parse({"Version": "2012-10-17", "Statement": full}, "p", "x")


ALL_OF_IT, ONLY_EC2 = doc({}), doc({"Action": "ec2:*"})
OPEN = doc({"Principal": "*"})


def ask(who: Caller, action: str, thing: str, **p: Any) -> Value:
    return decide(Request(who, action, thing, MINE), Policies(**p)).value


# ---- keys


def key_grant(grantee: str, *, limited: bool = False, operation: str = "Decrypt") -> tuple[KeyGrant, ...]:
    return (KeyGrant(grantee, (operation,), limited, "kms ListGrants", "/Grants/0"),)


def test_a_grant_on_a_key() -> None:
    def may(grants: Any, who: Caller = ROLE, **p: Any) -> Value:
        return ask(who, "kms:Decrypt", KEY, grants=grants, **p)

    assert may(key_grant(ROLE_ARN)) is YES
    assert may(key_grant(ROLE.session_arn or "")) is YES
    assert may(key_grant(ROLE_ARN, operation="Encrypt")) is NO
    assert may(key_grant(ROLE_ARN, limited=True)) is MAYBE
    assert may(key_grant("dynamodb.us-east-1.amazonaws.com")) is NO
    assert may(key_grant(MINE)) is NO  # to the account: then the role's own policy must agree
    assert may(key_grant(MINE), identity=(ALL_OF_IT,)) is YES
    assert may(key_grant(ROLE_ARN), boundary=ONLY_EC2) is MAYBE  # AWS doesn't say
    assert may(key_grant(ROLE_ARN), boundary=ALL_OF_IT) is YES
    assert may(key_grant(PARTNER.arn), PARTNER) is MAYBE
    assert may(key_grant(PARTNER.arn), PARTNER, identity=(ALL_OF_IT,)) is YES
    got = decide(Request(ROLE, "kms:Decrypt", KEY, MINE), Policies(grants=GAP))
    assert got.value is MAYBE
    assert all(m.blind for m in got.missing)
    proof = decide(Request(ROLE, "kms:Decrypt", KEY, MINE), Policies(grants=key_grant(ROLE_ARN))).because
    assert ("kms ListGrants", "/Grants/0") in [(p.ask, p.pointer) for p in proof]


def test_what_never_works_from_another_account() -> None:
    queue = f"arn:aws:sqs:us-east-1:{MINE}:jobs"
    policies = {"identity": (ALL_OF_IT,), "resource": (OPEN,)}
    for action, thing, answer in (
        ("kms:Decrypt", KEY, YES),
        ("kms:GenerateDataKeyPair", KEY, YES),
        ("kms:PutKeyPolicy", KEY, NO),
        ("sqs:ReceiveMessage", queue, YES),
        ("SQS:DeleteQueue", queue, NO),
        ("iam:PassRole", ROLE_ARN, NO),
    ):
        assert ask(PARTNER, action, thing, **policies) is answer, action
        assert ask(ROLE, action, thing, **policies) is YES


def test_without_a_sign_in_some_services_never_answer() -> None:
    assert ask(ANONYMOUS, "s3:GetObject", FILE, resource=(OPEN,)) is YES
    assert ask(ANONYMOUS, "kms:Decrypt", KEY, resource=(OPEN,)) is NO
    assert ask(STRANGER, "kms:Decrypt", KEY, resource=(OPEN,)) is YES
    assert ask(ANONYMOUS, "sts:AssumeRole", ROLE_ARN, resource=(OPEN,)) is NO


# ---- buckets


def test_the_switch_against_public_buckets() -> None:
    named = doc({"Principal": {"AWS": THEIRS}})
    maybe = doc({"Principal": "*", "Condition": {"StringNotEquals": {"aws:SourceVpc": "vpc-1"}}})
    for restrict, policy, partner in (
        (True, named, YES),
        (True, OPEN, NO),
        (False, OPEN, YES),
        (GAP, OPEN, MAYBE),
        (GAP, named, YES),
    ):
        p = {"identity": (ALL_OF_IT,), "resource": (policy,), "bucket": Bucket(restrict_public=restrict)}
        assert ask(PARTNER, "s3:GetObject", FILE, **p) is partner
        assert ask(ROLE, "s3:GetObject", FILE, **p) is YES  # never stops roles of the account
    p = {"identity": (ALL_OF_IT,), "resource": (named, maybe), "bucket": Bucket(restrict_public=True)}
    assert ask(PARTNER, "s3:GetObject", FILE, **p) is MAYBE


def test_who_wrote_the_file() -> None:
    for writer, answer in ((None, YES), (MINE, YES), ("100000000001", NO), (GAP, MAYBE)):
        p = {"identity": (ALL_OF_IT,), "bucket": Bucket(file_owner=writer)}
        assert ask(ROLE, "s3:GetObject", FILE, **p) is answer
        assert ask(ROLE, "s3:ListBucket", "arn:aws:s3:::acme-data", **p) is YES
    p = {"identity": (ALL_OF_IT,), "resource": (OPEN,), "bucket": Bucket(file_owner=THEIRS)}
    assert ask(PARTNER, "s3:GetObject", FILE, **p) is MAYBE


@pytest.mark.parametrize(
    ("bucket", "nobody", "stranger", "a_file"),
    [
        ({}, NO, NO, NO),
        ({"acls": True}, YES, YES, MAYBE),
        ({"acls": True, "ignore_acls": True}, NO, NO, NO),
        ({"acls": True, "acl": "signed in"}, NO, YES, MAYBE),
        ({"acls": True, "acl": "somebody"}, NO, NO, MAYBE),
        ({"acls": True, "acl": "everyone", "may": "WRITE"}, NO, NO, MAYBE),
        ({"acls": True, "acl": "everyone", "may": "FULL_CONTROL"}, YES, YES, MAYBE),
        ({"acls": GAP}, MAYBE, MAYBE, MAYBE),
        ({"acls": True, "ignore_acls": GAP}, MAYBE, MAYBE, MAYBE),
    ],
)
def test_permissions_of_the_old_kind(
    bucket: dict[str, Any], nobody: Value, stranger: Value, a_file: Value
) -> None:
    given: dict[str, Any] = {**bucket}
    acl = (AclGrant(given.pop("acl", "everyone"), given.pop("may", "READ"), "s3 GetBucketAcl", "/Grants/0"),)
    p = {"bucket": Bucket(acl=acl, **given)}
    the_bucket = "arn:aws:s3:::acme-data"
    assert ask(ANONYMOUS, "s3:ListBucket", the_bucket, **p) is nobody
    assert ask(STRANGER, "s3:ListBucket", the_bucket, **p) is stranger
    assert ask(ANONYMOUS, "s3:GetObject", FILE, **p) is a_file
    assert ask(ROLE, "s3:ListBucket", the_bucket, **p) is NO


@pytest.mark.parametrize(
    ("statement", "answer"),
    [
        ({"Principal": "*"}, YES),
        ({"Principal": {"AWS": "*"}}, YES),
        ({"Principal": {"AWS": THEIRS}}, NO),
        ({"Principal": {"Service": "logging.s3.amazonaws.com"}}, NO),
        ({"NotPrincipal": {"AWS": THEIRS}}, YES),
        ({"Principal": "*", "Effect": "Deny"}, NO),
        ({"Principal": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}, NO),
        ({"Principal": "*", "Condition": {"StringLike": {"aws:PrincipalOrgID": "o-*"}}}, YES),
        ({"Principal": "*", "Condition": {"StringEquals": {"aws:SourceVpc": ["vpc-1", "vpc-2"]}}}, NO),
        ({"Principal": "*", "Condition": {"StringLike": {"aws:SourceVpc": ["vpc-1", "vpc-*"]}}}, YES),
        ({"Principal": "*", "Condition": {"StringEquals": {"aws:PrincipalArn": "${aws:PrincipalArn}"}}}, YES),
        ({"Principal": "*", "Condition": {"StringEquals": {"aws:UserAgent": "x"}}}, YES),
        ({"Principal": "*", "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}}, NO),
        ({"Principal": "*", "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/1"}}}, YES),
        ({"Principal": "*", "Condition": {"IpAddress": {"aws:SourceIp": "nonsense"}}}, YES),
        ({"Principal": "*", "Condition": {"StringEqualsIfExists": {"aws:SourceVpc": "vpc-1"}}}, MAYBE),
        ({"Principal": "*", "Condition": {"ArnLike": {"s3:DataAccessPointArn": AN_ACCESS_POINT}}}, NO),
        ({"Principal": "*", "Condition": {"ArnLike": {"s3:DataAccessPointArn": "arn:aws:s3:*:*:accesspoint/a"}}}, YES),
        ({"Principal": "*", "Condition": {"SoundsLike": {"a": "b"}}}, MAYBE),
    ],
)  # fmt: skip
def test_what_aws_calls_public(statement: dict[str, Any], answer: Value) -> None:
    full = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", **statement}
    (parsed,) = parse({"Version": "2012-10-17", "Statement": full}, "p", "x").statements
    assert is_public(parsed).value is answer


# ---- one call, several checks


@pytest.mark.parametrize("number", ["086", "099", "100"])
def test_our_table_asks_what_the_cases_ask(number: str) -> None:
    case = next(c for c in CASES if c["id"].endswith(number))
    first, *more = of_case(case)
    mine = calls.checks(first, key=calls.Key(more[0].resource, MINE))[1:]
    assert [(q.action, q.resource, q.place) for q in mine] == [(q.action, q.resource, q.place) for q in more]
    assert mine[0].value("kms:ViaService") == more[0].value("kms:ViaService")
    assert mine[0].value("aws:SourceVpce") is ABSENT  # the service comes its own way


def test_starting_a_server_asks_about_all_it_touches() -> None:
    first, *more = of_case(next(c for c in CASES if c["id"].endswith("104")))
    q = Request(ROLE, "ec2:RunInstances", first.resource, MINE, Place.SERVER)
    mine = calls.start_server(q, subnet="subnet-1", group="sg-1", role=ROLE_ARN)
    asked = {m.resource.replace("ami-picked", "ami-1") for m in mine if m.action == "ec2:RunInstances"}
    assert asked == {m.resource for m in (first, *more)}
    assert mine[0].value("ec2:InstanceType") is CHOSEN
    assert mine[1].value("ec2:InstanceType") is ABSENT
    assert (mine[-1].action, mine[-1].resource) == ("iam:PassRole", ROLE_ARN)
    assert {m.place for m in mine} == {Place.SERVER}
    small = doc({"Action": "ec2:*", "Condition": {"StringLikeIfExists": {"ec2:InstanceType": "t3.*"}}})
    ec2_only = Policies(identity=(small,))
    assert calls.may(calls.start_server(q, subnet="s", group="g", role=None), lambda _: ec2_only).value is YES
    assert calls.may(mine, lambda _: ec2_only).value is NO  # it can't hand over the role


def names(questions: tuple[Request, ...]) -> list[tuple[str, str]]:
    return [(q.action, q.resource.rpartition(":")[2]) for q in questions]


def test_other_calls_with_several_checks() -> None:
    def asked(action: str, thing: str, **more: Any) -> list[tuple[str, str]]:
        return names(calls.checks(Request(ROLE, action, thing, MINE), **more))[1:]

    secret = f"arn:aws:secretsmanager:us-east-1:{MINE}:secret:db"
    function = f"arn:aws:lambda:us-east-1:{MINE}:function:a"
    server = f"arn:aws:ec2:us-east-1:{MINE}:instance/i-1"
    key = calls.Key(KEY, MINE)
    assert asked("secretsmanager:BatchGetSecretValue", "*", secrets=(secret,)) == [
        ("secretsmanager:GetSecretValue", "db")
    ]
    assert asked("lambda:InvokeFunctionUrl", function) == [("lambda:InvokeFunction", "a")]
    assert asked("ssm:SendCommand", server) == [("ssm:SendCommand", "document/AWS-RunShellScript")]
    assert asked("s3:PutObject", FILE, key=key) == [("kms:GenerateDataKey", "key/1")]
    assert asked("sqs:SendMessage", "*", key=key) == [
        ("kms:GenerateDataKey", "key/1"),
        ("kms:Decrypt", "key/1"),
    ]
    assert asked("s3:ListBucket", FILE, key=key) == []
    assert asked("s3:GetObject", FILE) == []
    with pytest.raises(NotRead):  # we don't know the key: whoever asks must say "unknown"
        asked("s3:GetObject", FILE, key=GAP)


def test_a_later_no_settles_an_unknown() -> None:
    first, second = Request(ROLE, "s3:GetObject", FILE, MINE), Request(ROLE, "kms:Decrypt", KEY, MINE)
    unread, nothing = Policies(identity=GAP), Policies()
    assert calls.may((first, second), lambda q: unread if q is first else nothing).value is NO


def test_a_parameter_can_be_read_by_its_path() -> None:
    def ways(name: str) -> list[tuple[str, str]]:
        thing = f"arn:aws:ssm:us-east-1:{MINE}:parameter/{name}"
        return names(calls.ways_to_read_parameter(Request(ROLE, "ssm:x", thing, MINE)))

    by_path = "ssm:GetParametersByPath"
    assert ways("app/db/secret") == [
        ("ssm:GetParameter", "parameter/app/db/secret"),
        (by_path, "parameter/app/db"),
        (by_path, "parameter/app"),
        (by_path, "parameter/"),
    ]
    assert ways("plain") == [("ssm:GetParameter", "parameter/plain")]
