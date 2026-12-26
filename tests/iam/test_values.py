"""What a call carries, from where it comes, and what the caller picks."""

from typing import Any

import pytest

from cloudsentinel.answers import Value
from cloudsentinel.iam.decide import Policies, decide
from cloudsentinel.iam.document import parse
from cloudsentinel.iam.match import action_matches, like
from cloudsentinel.iam.request import ABSENT, ANONYMOUS, CHOSEN, Caller, Known, Place, Request, Unclear

MINE = "111122223333"
YES, MAYBE, NO = Value.ALLOWED, Value.UNKNOWN, Value.DENIED
ROLE = Caller(
    "arn:aws:iam::111122223333:role/team/app",
    "role",
    MINE,
    session_arn="arn:aws:sts::111122223333:assumed-role/app/i-1",
    id="AROAEXAMPLE",
    tags={"Team": "Red"},
)
USER = Caller("arn:aws:iam::111122223333:user/x/alice", "user", MINE, id="AIDAEXAMPLE", tags={})
FILE = "arn:aws:s3:::acme-data/a.csv"


def allowed_if(
    condition: dict[str, Any],
    who: Caller = ROLE,
    action: str = "s3:GetObject",
    thing: str = FILE,
    effect: str = "Allow",
    **more: Any,
) -> Value:
    statements = [{"Effect": effect, "Action": "*", "Resource": "*", "Condition": condition}]
    if effect == "Deny":
        statements.append({"Effect": "Allow", "Action": "*", "Resource": "*"})
    own = parse({"Version": "2012-10-17", "Statement": statements}, "p", "iam", identity=True)
    return decide(Request(who, action, thing, MINE, **more), Policies(identity=(own,))).value


@pytest.mark.parametrize(
    ("who", "key", "value"),
    [
        (ROLE, "aws:PrincipalArn", Known((ROLE.arn,))),
        (ROLE, "AWS:principalaccount", Known((MINE,))),
        (ROLE, "aws:userid", Known(("AROAEXAMPLE:i-1",))),
        (ROLE, "aws:username", ABSENT),
        (USER, "aws:username", Known(("alice",))),
        (USER, "aws:userid", Known(("AIDAEXAMPLE",))),
        (USER, "aws:MultiFactorAuthPresent", ABSENT),
        (USER, "ec2:SourceInstanceARN", ABSENT),
        (ROLE, "aws:PrincipalTag/team", Known(("Red",))),
        (ROLE, "aws:PrincipalTag/other", ABSENT),
        (ROLE, "aws:PrincipalType", Known(("AssumedRole",))),
        (ROLE, "aws:SourceArn", ABSENT),
        (ROLE, "kms:ViaService", ABSENT),
        (ROLE, "aws:ViaAWSService", Known(("false",))),
        (ROLE, "aws:ResourceAccount", Known((MINE,))),
        (ROLE, "sts:ExternalId", CHOSEN),
        (ROLE, "aws:RequestTag/x", CHOSEN),
        (ROLE, "s3:x-amz-acl", CHOSEN),
        (ANONYMOUS, "aws:PrincipalArn", ABSENT),
        (ANONYMOUS, "aws:PrincipalTag/team", ABSENT),
        (ANONYMOUS, "aws:PrincipalOrgID", ABSENT),
    ],
)
def test_known_absent_picked(who: Caller, key: str, value: object) -> None:
    assert Request(who, "s3:GetObject", FILE, MINE).value(key) == value


@pytest.mark.parametrize(
    "key",
    [
        *("aws:SomethingNew", "aws:TokenIssueTime", "aws:SourceOwner", "aws:SourceIp", "aws:SourceVpce"),
        *("aws:ResourceTag/env", "ec2:SourceInstanceARN", "aws:PrincipalOrgID", "aws:RequestedRegion"),
    ],
)
def test_never_a_guess(key: str) -> None:
    assert isinstance(Request(ROLE, "s3:GetObject", FILE, MINE).value(key), Unclear)
    assert allowed_if({"StringEquals": {key: "x"}}) is MAYBE
    assert allowed_if({"StringEquals": {key: "x"}}, effect="Deny") is MAYBE


@pytest.mark.parametrize(
    ("place", "address", "endpoint"),
    [
        (Place.SERVER, Unclear, ABSENT),
        (Place.ENDPOINT, ABSENT, Unclear),
        (Place.ELSEWHERE, Known, ABSENT),
        (Place.OWN_NETWORK, ABSENT, Known),
        (Place.THROUGH_AWS, Unclear, ABSENT),
    ],
)
def test_the_place_decides(place: Place, address: Any, endpoint: Any) -> None:
    request = Request(ROLE, "s3:GetObject", FILE, MINE, place)
    for key, wanted in (("aws:SourceIp", address), ("aws:SourceVpce", endpoint)):
        got = request.value(key)
        assert got is wanted or type(got) is wanted, key


@pytest.mark.parametrize(
    ("allowed", "answer"),
    [
        ("198.51.100.0/24", NO),
        ("0.0.0.0/0", YES),
        (["0.0.0.0/1", "128.0.0.0/1"], YES),
        ("52.0.0.0/8", MAYBE),  # large enough to rent a server in it
        ("10.0.0.0/8", NO),  # nobody comes from there
        ("2600::/12", MAYBE),
        ("nonsense", MAYBE),
    ],
)
def test_a_copied_login_and_a_rule_on_addresses(allowed: Any, answer: Value) -> None:
    assert allowed_if({"IpAddress": {"aws:SourceIp": allowed}}, place=Place.ELSEWHERE) is answer


def test_the_attackers_own_network() -> None:
    """A rule that only asks for "some endpoint" or "a private address" is met from the attacker's own network."""
    there: dict[str, Any] = {"place": Place.OWN_NETWORK}
    assert allowed_if({"Null": {"aws:SourceVpce": "false"}}, **there) is YES
    assert allowed_if({"IpAddress": {"aws:VpcSourceIp": "10.0.0.0/8"}}, **there) is YES
    assert allowed_if({"StringEquals": {"aws:SourceVpc": "vpc-1"}}, **there) is NO
    assert allowed_if({"Null": {"aws:SourceVpce": "false"}}, place=Place.ELSEWHERE) is NO


def test_the_caller_picks_what_fits() -> None:
    assert allowed_if({"StringEquals": {"sts:ExternalId": "x-42"}}) is YES
    assert allowed_if({"StringEquals": {"sts:ExternalId": "x-42"}}, effect="Deny") is YES
    assert allowed_if({"StringNotEquals": {"sts:ExternalId": "x-42"}}, effect="Deny") is YES
    assert allowed_if({"Null": {"aws:UserAgent": "true"}}) is YES
    assert allowed_if({"NumericLessThan": {"s3:max-keys": "10"}}) is YES
    assert allowed_if({"Bool": {"aws:SecureTransport": "false"}}, effect="Deny") is YES
    assert allowed_if({"StringEquals": {"aws:RequestTag/a": "1"}, "Null": {"aws:RequestTag/a": "true"}}) is NO


def test_one_pick_must_fit_every_rule() -> None:
    both = {
        "StringEquals": {"aws:RequestTag/team": "red"},
        "ForAllValues:StringEquals": {"aws:TagKeys": ["env"]},
    }
    assert allowed_if(both) is NO  # a call with the tag "team" can't say that it has only "env"
    both["ForAllValues:StringEquals"] = {"aws:TagKeys": ["team"]}
    assert allowed_if(both) is YES


def test_the_proof_says_what_was_picked() -> None:
    raw = {
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*",
        "Condition": {"StringLike": {"sts:ExternalId": "a-*"}},
    }
    own = parse({"Statement": raw}, "p", "iam", identity=True)
    got = decide(
        Request(ROLE, "sts:AssumeRole", "arn:aws:iam::111122223333:role/x", MINE), Policies(identity=(own,))
    )
    assert got.because[-1].text == "the caller sends sts:externalid = a-x"


def test_too_many_picks_are_no_sure_no() -> None:
    many = {f"aws:RequestTag/{i}": [str(n) for n in range(9)] for i in range(5)}
    assert allowed_if({"StringEquals": {**many, "aws:PrincipalArn": "nobody"}}) is MAYBE


def test_a_servers_login_and_mfa() -> None:
    """AWS doesn't say whether the key is missing or "false". Where both give the same answer, it is sure."""
    key = "aws:MultiFactorAuthPresent"
    assert allowed_if({"Bool": {key: "true"}}) is NO
    assert allowed_if({"BoolIfExists": {key: "false"}}, effect="Deny") is NO
    assert allowed_if({"Bool": {key: "false"}}, effect="Deny") is MAYBE


@pytest.mark.parametrize(
    ("condition", "answer"),
    [
        ({"StringEqualsIgnoreCase": {"aws:PrincipalTag/team": "rED"}}, YES),
        ({"StringNotEqualsIgnoreCase": {"aws:PrincipalTag/team": "rED"}}, NO),
        ({"StringNotLike": {"aws:PrincipalTag/team": "R*"}}, NO),
        ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/team/*"}}, YES),
        ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*"}}, NO),  # a star can't stand for two parts
        ({"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/team/*"}}, NO),
        ({"DateGreaterThan": {"x:when": "2026-01-01T00:00:00Z"}}, YES),
        ({"DateLessThan": {"x:when": "1767225600"}}, NO),
        ({"DateEquals": {"x:when": "2026-06-01"}}, YES),
        ({"NumericEquals": {"x:number": 5}}, YES),
        ({"NumericNotEquals": {"x:number": "5.0"}}, NO),
        ({"NumericLessThanEquals": {"x:number": "5"}}, YES),
        ({"NumericGreaterThan": {"x:number": "5"}}, NO),
        ({"NumericGreaterThanEquals": {"x:number": "five"}}, MAYBE),
        ({"Bool": {"aws:ViaAWSService": False}}, YES),
        ({"Null": {"aws:username": "perhaps"}}, MAYBE),
        ({"ForAnyValue:StringEquals": {"x:many": ["b", "z"]}}, YES),
        ({"ForAllValues:StringEquals": {"x:many": ["a", "z"]}}, NO),
        ({"ForAnyValue:StringNotEquals": {"x:many": ["a"]}}, YES),
        ({"ForAnyValue:StringNotEquals": {"aws:username": ["a"]}}, NO),
        ({"StringEquals": {"x:number": []}}, NO),
        ({"StringEquals": {"aws:PrincipalTag/team": "${aws:PrincipalTag/Team}"}}, YES),
        ({"StringEquals": {"aws:PrincipalTag/team": "${aws:SomethingNew}"}}, MAYBE),
        ({"StringEquals": {"aws:PrincipalTag/team": "${aws:username}"}}, NO),
    ],
)
def test_comparisons(condition: dict[str, Any], answer: Value) -> None:
    extra = {"x:when": "2026-06-01T00:00:00Z", "x:number": "5", "x:many": ["a", "b"]}
    assert allowed_if(condition, extra=extra) is answer


def test_a_star_from_a_value_is_a_plain_star() -> None:
    raw = {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::acme/${aws:PrincipalTag/home}/*"}
    own = parse({"Version": "2012-10-17", "Statement": raw}, "p", "iam", identity=True)
    for home, thing, answer in (("*", "bob", NO), ("*", "*", YES), ("bob", "bob", YES), ("b.b", "bob", NO)):
        who = Caller(ROLE.arn, "role", MINE, tags={"home": home})
        got = decide(
            Request(who, "s3:GetObject", f"arn:aws:s3:::acme/{thing}/x", MINE), Policies(identity=(own,))
        )
        assert got.value is answer, (home, thing)


def test_wildcards() -> None:
    assert action_matches("IAM:*accesskey?", "iam:ListAccessKeys")
    assert not action_matches("s3:Get", "s3:GetObject")
    assert like("a**b", "a/x\ny/b")
    assert not like("a.c", "abc")


def test_a_region() -> None:
    def region(action: str, thing: str) -> object:
        return Request(ROLE, action, thing, MINE).value("aws:RequestedRegion")

    assert region("iam:CreateUser", "*") == Known(("us-east-1",))
    assert region("sqs:SendMessage", "arn:aws:sqs:eu-west-1:111122223333:jobs") == Known(("eu-west-1",))
    assert region("ec2:RunInstances", "*") is CHOSEN


def test_tags_of_the_thing() -> None:
    tags = {"env": "prod"}
    thing = "arn:aws:secretsmanager:us-east-1:111122223333:secret:acme-1"
    wanted = {"StringEquals": {"aws:ResourceTag/Env": "prod"}}
    assert allowed_if(wanted, action="secretsmanager:GetSecretValue", thing=thing, resource_tags=tags) is YES
    assert allowed_if(wanted, action="secretsmanager:GetSecretValue", thing=thing, resource_tags={}) is NO
    assert allowed_if(wanted, resource_tags=tags) is MAYBE  # the tags of a bucket aren't those of its files
    assert allowed_if(wanted, action="iam:PassRole", thing=ROLE.arn, resource_tags=tags) is MAYBE
    two = {"env": "prod", "Env": "test"}
    assert allowed_if(wanted, action="secretsmanager:GetSecretValue", thing=thing, resource_tags=two) is MAYBE
    assert allowed_if(wanted, action="secretsmanager:GetSecretValue", thing=thing) is MAYBE  # not read


def test_true_without_quotes() -> None:
    assert allowed_if({"StringEquals": {"aws:PrincipalIsAWSService": False}}) is YES


def test_variables_without_a_value() -> None:
    def may(resource: str, thing: str) -> Value:
        raw = {"Effect": "Allow", "Action": "*", "Resource": f"arn:aws:s3:::acme/{resource}"}
        own = parse({"Version": "2012-10-17", "Statement": raw}, "p", "iam", identity=True)
        return decide(
            Request(ROLE, "s3:GetObject", f"arn:aws:s3:::acme/{thing}", MINE), Policies(identity=(own,))
        ).value

    assert may("${aws:username}", "") is NO  # a role has no user name, and that isn't the empty name
    assert may("${aws:username, 'all'}/*", "all/x") is YES
    assert may("${*}", "x") is NO
    assert may("${*}", "*") is YES
    assert may("${aws:SomethingNew}", "x") is MAYBE
