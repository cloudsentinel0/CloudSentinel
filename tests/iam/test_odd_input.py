"""What we can't read counts as "unknown", with its name. Never a crash, never "no permissions"."""

import json
from typing import Any

import pytest

from cloudsentinel.answers import Answer, Unread, Value
from cloudsentinel.iam.decide import Policies, decide
from cloudsentinel.iam.document import parse
from cloudsentinel.iam.request import Caller, Request

ROLE = Caller("arn:aws:iam::111122223333:role/app", "role", "111122223333")
ALLOW = {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}


def ask(*documents: object) -> Answer:
    own = tuple(parse(d, f"own policy {i}", "iam", identity=True) for i, d in enumerate(documents, 1))  # type: ignore[arg-type]
    request = Request(ROLE, "s3:GetObject", "arn:aws:s3:::acme-data/a.csv", "111122223333")
    return decide(request, Policies(identity=own))


def policy(*statements: object) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


@pytest.mark.row(32)
@pytest.mark.parametrize(
    "broken",
    [
        "{not json",
        "",
        "[]",
        "5",
        '{"Version": "2012-10-17"}',
        '{"Statement": [{"Effect": "Allow", "Effect": "Deny", "Action": "*", "Resource": "*"}]}',
        policy("text"),
        policy({"Action": "s3:*", "Resource": "*"}),
        policy({**ALLOW, "Effect": "allow"}),
        policy({**ALLOW, "NotAction": "s3:Put*"}),
        policy({**ALLOW, "NotResource": "x"}),
        policy({"Effect": "Allow", "Resource": "*"}),
        policy({"Effect": "Allow", "Action": "s3:*"}),
        policy({"Effect": "Allow", "Action": "s3:*", "Resource": []}),
        policy({**ALLOW, "Action": [{"a": 1}]}),
        policy({**ALLOW, "Conditions": {}}),
        policy({**ALLOW, "Condition": "x"}),
        policy({**ALLOW, "Condition": {"StringSoundsLike": {"aws:username": "x"}}}),
        policy({**ALLOW, "Condition": {"ForSomeValues:StringLike": {"aws:username": "x"}}}),
        policy({**ALLOW, "Condition": {"StringLike": "x"}}),
        policy({**ALLOW, "Condition": {"StringLike": {"aws:PrincipalArn": {"a": 1}}}}),
        policy({**ALLOW, "Principal": "somebody"}),
        policy({**ALLOW, "Principal": {"Robot": "x"}}),
    ],
)
def test_a_policy_we_do_not_understand(broken: object) -> None:
    alone, beside_an_allow = ask(broken), ask(broken, policy(ALLOW))
    assert alone.value is Value.UNKNOWN
    assert any("own policy 1" in m.what for m in alone.missing)
    assert beside_an_allow.value is not Value.DENIED
    denied = ask(broken, policy({**ALLOW, "Effect": "Deny"}))
    assert denied.value is Value.DENIED  # what we do understand still counts


def test_an_odd_deny_is_a_maybe() -> None:
    odd = policy({**ALLOW, "Effect": "Deny", "Condition": {"StringSoundsLike": {"aws:username": "x"}}})
    assert ask(odd, policy(ALLOW)).value is Value.UNKNOWN


def test_an_odd_statement_about_something_else_changes_nothing() -> None:
    odd = {**ALLOW, "Effect": "Deny", "Action": "sqs:*", "Condition": {"StringSoundsLike": {"a": "x"}}}
    assert ask(policy(odd, ALLOW)).value is Value.ALLOWED
    false_and_odd = {"StringLike": {"aws:PrincipalArn": "nobody"}, "StringSoundsLike": {"a": "x"}}
    assert ask(policy({**ALLOW, "Condition": false_and_odd})).value is Value.DENIED


def test_text_and_document_are_the_same() -> None:
    assert ask(json.dumps(policy(ALLOW))) == ask(policy(ALLOW))


def test_the_proof_names_its_place() -> None:
    raw = policy({**ALLOW, "Action": "sqs:*"}, ALLOW)
    own = parse(raw, "role policy 'app'", "iam GetX", "/Roles/3/Policy", identity=True)
    request = Request(ROLE, "s3:GetObject", "arn:aws:s3:::acme-data/a.csv", "111122223333")
    (proof,) = decide(request, Policies(identity=(own,))).because
    assert (proof.ask, proof.pointer) == ("iam GetX", "/Roles/3/Policy/Statement/1")
    assert proof.text == "role policy 'app', statement 2 allows s3:GetObject on arn:aws:s3:::acme-data/a.csv"
    alone = parse({"Statement": ALLOW}, "p", "iam", "/P", identity=True)
    assert alone.statements[0].pointer == "/P/Statement"


def test_policies_that_were_refused() -> None:
    request = Request(ROLE, "s3:GetObject", "arn:aws:s3:::acme-data/a.csv", "111122223333")
    got = decide(request, Policies(identity=Unread("iam GetX", "permissions of the role")))
    assert got.value is Value.UNKNOWN
    assert {(m.what, m.blind) for m in got.missing} >= {("permissions of the role", True)}


@pytest.mark.parametrize("broken", ["{not json", policy("text"), policy({**ALLOW, "Effect": "allow"})])
def test_what_we_can_not_read_may_also_deny(broken: object) -> None:
    assert ask(broken, policy(ALLOW)).value is Value.UNKNOWN


def test_a_short_arn_is_only_filled_up_where_aws_does_it() -> None:
    raw = policy({"Effect": "Allow", "Action": "*", "Resource": ["arn:aws:s3", "arn:aws:s3:::x"]})
    assert parse(raw, "p", "iam", identity=True).statements[0].resources == (
        "arn:aws:s3:*:*:*",
        "arn:aws:s3:::x",
    )
    assert parse(raw, "p", "s3").statements[0].resources == ("arn:aws:s3", "arn:aws:s3:::x")


@pytest.mark.row(96)
def test_the_owner_must_be_named() -> None:
    with pytest.raises(TypeError, match="owner"):
        Request(ROLE, "s3:GetObject", "*")  # type: ignore[call-arg]
