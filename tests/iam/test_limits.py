"""Whom a policy names, and the limits: boundary, session policy, organization, VPC endpoint."""

from typing import Any

import pytest

from cloudsentinel.answers import Answer, Unread, Value
from cloudsentinel.iam.decide import Level, Policies, decide
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.request import ANONYMOUS, STRANGER, Caller, Place, Request

MINE, THEIRS = "111122223333", "444455556666"
YES, MAYBE, NO = Value.ALLOWED, Value.UNKNOWN, Value.DENIED
ROLE_ARN = f"arn:aws:iam::{MINE}:role/team/app"
SESSION = f"arn:aws:sts::{MINE}:assumed-role/app/i-1"
ROLE = Caller(ROLE_ARN, "role", MINE, session_arn=SESSION, id="AROAEXAMPLE", tags={})
USER = Caller(f"arn:aws:iam::{MINE}:user/alice", "user", MINE, id="AIDAEXAMPLE", tags={})
PARTNER = Caller(f"arn:aws:iam::{THEIRS}:role/x", "outsider", THEIRS)
FILE = "arn:aws:s3:::acme-data/a.csv"
KEY = f"arn:aws:kms:us-east-1:{MINE}:key/1"
GAP = Unread("reading it", "a policy")


def doc(*statements: dict[str, Any], name: str = "p", identity: bool = False) -> Policy:
    full = [{"Effect": "Allow", "Action": "*", "Resource": "*", **s} for s in statements]
    return parse({"Version": "2012-10-17", "Statement": full}, name, "x", identity=identity)


ALL_OF_IT = doc({})
FORBIDDEN = doc({}, {"Effect": "Deny"})
ONLY_EC2 = doc({"Action": "ec2:*"})


def ask(
    who: Caller = ROLE, action: str = "s3:GetObject", thing: str = FILE, place: Any = None, **p: Any
) -> Answer:
    return decide(Request(who, action, thing, MINE, place), Policies(**p))


@pytest.mark.parametrize(
    ("named", "alone", "with_a_boundary"),
    [
        ("*", YES, YES),
        (SESSION, YES, YES),
        (ROLE_ARN, YES, NO),
        ("AROAEXAMPLE", YES, NO),
        (MINE, NO, NO),
        (f"arn:aws:iam::{MINE}:root", NO, NO),
        ("AROASOMEBODYELSE", NO, NO),
        (f"arn:aws:iam::{MINE}:role/app", NO, NO),  # another role: the path is missing
        (f"arn:aws:sts::{MINE}:assumed-role/app/i-2", NO, NO),
        (f"arn:aws:sts::{MINE}:assumed-role/other/i-1", NO, NO),
        (f"arn:aws:sts::{THEIRS}:assumed-role/app/i-1", NO, NO),
        (THEIRS, NO, NO),
    ],
)
def test_whom_the_policy_names(named: str, alone: Value, with_a_boundary: Value) -> None:
    policy = (doc({"Principal": {"AWS": named}}),)
    assert ask(resource=policy).value is alone
    assert ask(resource=policy, boundary=ONLY_EC2).value is with_a_boundary
    if alone is NO and named in (MINE, f"arn:aws:iam::{MINE}:root"):
        assert ask(resource=policy, identity=(ALL_OF_IT,)).value is YES


def test_what_we_do_not_know_about_the_caller() -> None:
    who = Caller(ROLE_ARN, "role", MINE)
    for named in (SESSION, "AROAEXAMPLE"):
        assert ask(who, resource=(doc({"Principal": {"AWS": named}}),)).value is MAYBE
    assert ask(who, resource=(doc({"Principal": {"CanonicalUser": "abc"}}),)).value is MAYBE
    for nobody in ({"Service": "ec2.amazonaws.com"}, {"Federated": "accounts.google.com"}):
        assert ask(who, resource=(doc({"Principal": nobody}),)).value is NO
    assert ask(who, resource=(ALL_OF_IT,)).value is NO  # a policy on a thing must name somebody


def test_a_user_is_named_directly() -> None:
    for named in (USER.arn, "AIDAEXAMPLE"):
        policy = (doc({"Principal": {"AWS": named}}),)
        assert ask(USER, resource=policy, boundary=ONLY_EC2).value is YES
        assert ask(ROLE, resource=policy).value is NO


def test_no_sign_in() -> None:
    assert ask(ANONYMOUS, resource=(doc({"Principal": "*"}),)).value is YES
    for named in (MINE, ROLE_ARN, SESSION):
        assert ask(ANONYMOUS, resource=(doc({"Principal": {"AWS": named}}),)).value is NO
    assert ask(ANONYMOUS, identity=(ALL_OF_IT,)).value is NO


def test_somebody_with_another_account() -> None:
    for named in (THEIRS, f"arn:aws:iam::{THEIRS}:root", f"arn:aws:iam::{THEIRS}:role/any", "*"):
        policy = (doc({"Principal": {"AWS": named}}),)
        assert ask(PARTNER, resource=policy).value is YES
        assert ask(STRANGER, resource=policy).value is (YES if named == "*" else NO)
    assert ask(PARTNER).value is NO
    assert ask(PARTNER, resource=GAP).missing[0].blind


def test_a_stranger_picks_names_and_tags_but_not_the_account() -> None:
    def may(condition: dict[str, Any]) -> Value:
        return ask(STRANGER, resource=(doc({"Principal": "*", "Condition": condition}),)).value

    assert may({"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/admin"}}) is YES
    assert may({"ArnEquals": {"aws:PrincipalArn": ROLE_ARN}}) is NO
    assert may({"StringEquals": {"aws:PrincipalTag/team": "red"}}) is YES
    assert may({"StringEquals": {"aws:PrincipalAccount": MINE}}) is NO
    assert may({"StringEquals": {"aws:PrincipalOrgID": "o-acme"}}) is NO
    assert may({"StringNotEquals": {"aws:PrincipalOrgID": "o-acme"}}) is YES
    assert may({"Null": {"aws:PrincipalOrgID": "false"}}) is MAYBE


def test_everybody_except() -> None:
    def spared(*named: str, **p: Any) -> Value:
        deny = doc({"Effect": "Deny", "NotPrincipal": {"AWS": list(named)}})
        return ask(resource=(deny,), identity=(ALL_OF_IT,), **p).value

    root = f"arn:aws:iam::{MINE}:root"
    assert spared(ROLE_ARN, root) is YES
    assert spared(ROLE_ARN) is MAYBE  # AWS asks for both
    assert spared(root) is MAYBE
    assert spared(THEIRS) is NO
    assert spared(ROLE_ARN, root, boundary=ALL_OF_IT) is NO
    all_but_one = doc({"NotPrincipal": {"AWS": [ROLE_ARN, root]}})
    assert ask(resource=(all_but_one,)).value is NO
    assert ask(resource=(all_but_one,), boundary=ALL_OF_IT).value is NO
    assert ask(USER, resource=(doc({"NotPrincipal": {"AWS": THEIRS}}),)).value is YES


def test_limits_give_nothing_and_must_all_say_yes() -> None:
    mine: dict[str, Any] = {"identity": (ALL_OF_IT,)}
    ok, forbidden, silent = (Level("root", (p,)) for p in (ALL_OF_IT, FORBIDDEN, ONLY_EC2))
    assert ask(**mine).value is YES
    assert ask(boundary=ALL_OF_IT, session=(ALL_OF_IT,), scps=(ok,), rcps=(ok,)).value is NO
    for bad in (
        *(
            {"boundary": FORBIDDEN},
            {"boundary": ONLY_EC2},
            {"session": (FORBIDDEN,)},
            {"session": (ONLY_EC2,)},
        ),
        *({"scps": (ok, forbidden)}, {"scps": (ok, silent, ok)}, {"scps": (silent,)}),
        {"rcps": (ok, forbidden)},
    ):
        assert ask(**mine, **bad).value is NO, bad
    assert ask(**mine, scps=(ok, ok), rcps=(ok,)).value is YES


@pytest.mark.parametrize("field", ["identity", "boundary", "session", "resource", "scps", "rcps"])
def test_what_nobody_could_read_never_gives_a_yes(field: str) -> None:
    with_the_rest = {"identity": (ALL_OF_IT,), field: GAP}
    got = ask(**with_the_rest)
    assert got.value is MAYBE
    assert not any(m.blind for m in got.missing) or field == "identity"
    assert {m.scope for m in got.missing} == {"account" if field in ("scps", "rcps") else "step"}
    denied = ask(
        **{
            **with_the_rest,
            "session" if field != "session" else "boundary": FORBIDDEN
            if field == "session"
            else (FORBIDDEN,),
        }
    )
    assert denied.value is NO


def test_nothing_says_yes_but_we_did_not_see_all() -> None:
    assert all(m.blind for m in ask(resource=GAP).missing)
    maybe = doc({"Condition": {"StringEquals": {"aws:SomethingNew": "x"}}})
    assert not any(m.blind for m in ask(resource=GAP, identity=(maybe,)).missing)


def test_who_is_free_of_organization_limits() -> None:
    bad = {"identity": (ALL_OF_IT,), "scps": (Level("root", (FORBIDDEN,)),)}
    for free in ({"management": True}, {"service_linked": True}):
        assert ask(Caller(ROLE_ARN, "role", MINE, **free), **bad).value is YES  # type: ignore[arg-type]
    policy = (doc({"Principal": {"AWS": THEIRS}}),)
    assert ask(PARTNER, resource=policy, scps=(Level("root", (FORBIDDEN,)),)).value is YES
    assert ask(PARTNER, resource=policy, rcps=(Level("root", (FORBIDDEN,)),)).value is NO


@pytest.mark.parametrize(
    ("action", "thing", "answer"),
    [
        ("lambda:InvokeFunction", f"arn:aws:lambda:us-east-1:{MINE}:function:a", YES),
        ("s3:GetObject", FILE, NO),
        ("kinesis:GetRecords", f"arn:aws:kinesis:us-east-1:{MINE}:stream/a", MAYBE),
    ],
)
def test_limits_on_things_cover_some_services_only(action: str, thing: str, answer: Value) -> None:
    got = ask(ROLE, action, thing, identity=(ALL_OF_IT,), rcps=(Level("root", (FORBIDDEN,)),))
    assert got.value is answer


def test_a_limit_that_allows_single_things() -> None:
    scoped = Level("root", (doc({"Resource": "arn:aws:s3:::acme-data/*"}),))
    assert ask(identity=(ALL_OF_IT,), scps=(scoped,)).value is MAYBE


@pytest.mark.parametrize(
    ("place", "named", "gateway", "answer"),
    [
        (Place.ENDPOINT, "*", True, YES),
        (Place.ENDPOINT, MINE, True, NO),
        (Place.ENDPOINT, MINE, False, YES),
        (Place.ELSEWHERE, MINE, True, YES),
        (None, MINE, True, MAYBE),
        (None, "*", True, YES),
    ],
)
def test_the_policy_of_an_endpoint(place: Any, named: str, gateway: bool, answer: Value) -> None:
    endpoint = doc({"Principal": {"AWS": named}})
    assert ask(place=place, identity=(ALL_OF_IT,), endpoint=endpoint, gateway=gateway).value is answer
    shut = doc({"Principal": "*"}, {"Principal": "*", "Effect": "Deny"})
    if place is Place.ENDPOINT:
        assert ask(place=place, identity=(ALL_OF_IT,), endpoint=shut).value is NO
        assert ask(place=place, identity=(ALL_OF_IT,), endpoint=GAP).value is MAYBE


def test_keys_and_roles_listen_to_their_own_policy_only() -> None:
    role = f"arn:aws:iam::{MINE}:role/admin"
    for action, thing in (("kms:Decrypt", KEY), ("sts:AssumeRole", role)):
        for named, answer in ((None, NO), (THEIRS, NO), (MINE, YES), (ROLE_ARN, YES)):
            policy = (doc({"Principal": {"AWS": named}}),) if named else ()
            assert ask(ROLE, action, thing, identity=(ALL_OF_IT,), resource=policy).value is answer, (
                action,
                named,
            )
    assert ask(ROLE, "kms:ListKeys", "*", identity=(ALL_OF_IT,)).value is YES


def test_a_user_with_a_boundary_and_a_trust_policy() -> None:
    trust = (doc({"Principal": {"AWS": USER.arn}, "Action": "sts:AssumeRole"}),)
    asked = (USER, "sts:AssumeRole", f"arn:aws:iam::{MINE}:role/admin")
    assert ask(*asked, resource=trust, boundary=ONLY_EC2).value is MAYBE  # AWS's pages disagree
    assert ask(*asked, resource=trust, boundary=ALL_OF_IT).value is YES
    assert ask(*asked, resource=trust, boundary=FORBIDDEN).value is NO


def test_a_no_in_the_words_of_aws() -> None:
    def why(**p: Any) -> list[str]:
        return [proof.text for proof in ask(**p).because]

    assert "no identity-based policy allows the s3:GetObject action" in why()
    assert why(identity=(ALL_OF_IT,), boundary=ONLY_EC2) == [
        "no permissions boundary allows the s3:GetObject action"
    ]
    assert why(identity=(ALL_OF_IT,), boundary=FORBIDDEN) == [f"p, statement 2 denies s3:GetObject on {FILE}"]
