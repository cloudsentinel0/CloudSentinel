"""Who are we, and may we go on?"""

from datetime import datetime

import pytest
from botocore.stub import Stubber

from cloudsentinel.aws.caller import Caller, read_arn, who_am_i
from cloudsentinel.aws.session import AwsSession
from cloudsentinel.errors import UserProblem

A = "aws:111122223333"


@pytest.mark.parametrize(
    ("arn", "account", "kind", "name"),
    [
        ("arn:aws:iam::111122223333:user/acme", A, "user", "acme"),
        ("arn:aws:iam::111122223333:user/team/dev/acme", A, "user", "acme"),
        ("arn:aws:sts::111122223333:assumed-role/CloudSentinelRead/me@acme", A, "role", "CloudSentinelRead"),
        ("arn:aws:sts::111122223333:federated-user/acme", A, "federated", "acme"),
        ("arn:aws-cn:iam::111122223333:user/acme", "aws-cn:111122223333", "user", "acme"),
    ],
)
def test_who(session: AwsSession, now: datetime, arn: str, account: str, kind: str, name: str) -> None:
    with Stubber(session.client("sts", "us-east-1")) as aws:
        aws.add_response("get_caller_identity", {"Arn": arn, "Account": "111122223333", "UserId": "x"})
        found = who_am_i(session, now)
    assert (found.account, found.kind, found.name, found.arn) == (account, kind, name, arn)
    assert found.partition == account.split(":")[0]


@pytest.mark.row(4)
def test_the_root_user_is_sent_away(session: AwsSession, now: datetime) -> None:
    with Stubber(session.client("sts", "us-east-1")) as aws:
        aws.add_response("get_caller_identity", {"Arn": "arn:aws:iam::111122223333:root"})
        with pytest.raises(UserProblem, match="read-only role") as caught:
            who_am_i(session, now)
        aws.assert_no_pending_responses()
    assert caught.value.code == "root_user"


def test_a_user_who_is_called_root_is_no_root_user() -> None:
    assert read_arn("arn:aws:iam::111122223333:user/root").name == "root"


@pytest.mark.row(11)
@pytest.mark.parametrize(
    ("name", "hint"),
    [
        ("AWSReservedSSO_AdministratorAccess_1a2b", True),
        ("PowerUserRole", True),
        ("CloudSentinelRead", False),
    ],
)
def test_a_sign_in_that_can_do_more_gets_a_hint(name: str, hint: bool) -> None:
    caller = Caller(A, "aws", "arn", "role", name)
    assert (caller.hint is not None) == hint


@pytest.mark.parametrize("arn", ["", "acme", "arn:aws:iam::111122223333:group/x"])
def test_something_we_do_not_know(arn: str) -> None:
    with pytest.raises(ValueError, match="AWS calls us"):
        read_arn(arn)


def test_an_error_that_is_not_about_signing_in_is_not_hidden(session: AwsSession, now: datetime) -> None:
    with Stubber(session.client("sts", "us-east-1")) as aws:
        aws.add_client_error("get_caller_identity", "InternalFailure")
        with pytest.raises(Exception, match="InternalFailure"):
            who_am_i(session, now)
