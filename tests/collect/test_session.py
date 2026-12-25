"""Signing in. Every problem gets a text with a next step."""

import json
import shlex
from collections.abc import Callable
from datetime import datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import pytest
from botocore import exceptions as boto
from botocore.exceptions import ClientError
from botocore.stub import Stubber
from play_aws import KEY

from cloudsentinel.aws import problems
from cloudsentinel.aws.caller import who_am_i
from cloudsentinel.aws.session import TERMINAL, AwsSession, Profile, Region, profiles
from cloudsentinel.collect.catalogue import load
from cloudsentinel.errors import UserProblem

AwsFiles = Callable[..., None]

ROLE = "role_arn = arn:aws:iam::111122223333:role/CloudSentinelRead\n"
SSO = (
    "sso_start_url = https://acme.awsapps.com/start\nsso_region = us-east-1\n"
    "sso_account_id = 111122223333\nsso_role_name = Read\n"
)
LOGIN = "login_session = arn:aws:iam::111122223333:user/acme\n"


def problem(profile: str, now: datetime) -> UserProblem:
    """What the person sees when they pick this profile and AWS is asked who they are."""
    with pytest.raises(UserProblem) as caught:
        who_am_i(AwsSession.open(profile, load()), now)
    return caught.value


def aws_says(
    code: str, text: str = "", date: datetime | None = None, operation: str = "GetCallerIdentity"
) -> ClientError:
    headers = {"date": format_datetime(date, usegmt=True)} if date else {}
    response: Any = {"Error": {"Code": code, "Message": text}, "ResponseMetadata": {"HTTPHeaders": headers}}
    return ClientError(response, operation)


# ---- which profiles are there


def test_names_and_kinds(aws_files: AwsFiles, monkeypatch: pytest.MonkeyPatch) -> None:
    aws_files(
        f"[default]\nregion = eu-west-1\n{LOGIN}[profile work]\n{SSO}[profile read]\n{ROLE}source_profile = lab\n"
        "[profile tool]\ncredential_process = /bin/get-keys\n[profile only-a-region]\nregion = us-east-1\n"
        "[sso-session acme]\nsso_region = us-east-1\n",
        f"[lab]\n{KEY}",
    )
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    assert profiles() == [
        Profile(TERMINAL, "environment", "us-west-2"),
        Profile("default", "login", "eu-west-1"),
        Profile("lab", "keys", None),
        Profile("read", "role", None),
        Profile("tool", "process", None),
        Profile("work", "sso", None),
    ]


def test_an_old_key_wins_over_a_login_so_we_say_keys(aws_files: AwsFiles) -> None:
    aws_files(f"[profile lab]\n{LOGIN}", f"[lab]\n{KEY}")
    assert [p.kind for p in profiles()] == ["keys"]
    core: Any = AwsSession.open("lab", load())._core
    assert core.get_credentials().method == "shared-credentials-file"


def test_no_key_leaves_the_aws_files(aws_files: AwsFiles) -> None:
    aws_files(credentials=f"[lab]\n{KEY}")
    session = AwsSession.open("lab", load())
    for shown in (repr(profiles()), repr(session.sign_in), repr(vars(session))):
        assert "wJalrXUtnFEMI" not in shown
        assert "AKIA" not in shown


@pytest.mark.row(1)
def test_no_sign_in_at_all() -> None:
    assert profiles() == []
    ways = problems.ways_to_sign_in()
    assert [w.command for w in ways] == [
        "aws login --profile lab",
        "aws configure sso --profile work",
        "aws configure --profile lab",
    ]


@pytest.mark.row(186)
@pytest.mark.parametrize(
    ("says", "part"),
    [
        (None, "isn't on this computer"),
        ("aws-cli/2.31.9 Python/3.13", "2.31.9, and `aws login` needs 2.32"),
        ("aws-cli/1.44.0 Python/3.9", "1.44.0"),
        ("something else", "isn't on this computer"),
    ],
)
def test_the_cli_is_missing_or_too_old(tmp_path: Path, says: str | None, part: str) -> None:
    fake_cli(tmp_path, says)
    note = problems.ways_to_sign_in()[0].note
    assert note is not None
    assert part in note
    assert "https://docs.aws.amazon.com/" in note
    assert [w.note for w in problems.ways_to_sign_in()[1:]] == [None, None]  # these work with older ones


def test_a_new_cli_is_fine(tmp_path: Path) -> None:
    fake_cli(tmp_path, "aws-cli/2.34.3 Python/3.13.12 Darwin/27.3.0 source/arm64")
    assert problems.cli_problem() is None


def fake_cli(tmp_path: Path, says: str | None) -> None:
    if says is not None:
        program = tmp_path / "no-programs" / "aws"
        program.parent.mkdir(exist_ok=True)
        program.write_text(f"#!/bin/sh\necho '{says}'\n")
        program.chmod(0o755)


# ---- what can go wrong


@pytest.mark.row(2)
@pytest.mark.parametrize(
    ("config", "command"),
    [
        (f"[profile lab]\n{SSO}", "aws sso login --profile lab"),
        (f"[profile lab]\n{LOGIN}", "aws login --profile lab"),
        (
            f"[profile lab]\n{ROLE}source_profile = work\n[profile work]\n{SSO}",
            "aws sso login --profile work",
        ),
    ],
)
def test_the_sign_in_has_ended(
    aws_files: AwsFiles, now: datetime, tmp_path: Path, config: str, command: str
) -> None:
    """boto3 itself notices that there is no valid token. Nothing is sent."""
    fake_cli(tmp_path, "aws-cli/2.34.3")
    aws_files(config)
    found = problem("lab", now)
    assert (found.code, found.command) == ("signed_out", command)
    assert found.what == "The sign-in for lab has ended."
    assert found.do == "Sign in again in the terminal."


@pytest.mark.row(2)
@pytest.mark.parametrize("code", ["ExpiredToken", "ExpiredTokenException", "RequestExpired"])
def test_aws_says_that_it_ended(session: AwsSession, now: datetime, code: str) -> None:
    found = session.problem(aws_says(code, date=now), now)
    assert found is not None
    assert found.code == "signed_out"


@pytest.mark.row(186)
def test_signing_in_again_without_a_cli(aws_files: AwsFiles, now: datetime) -> None:
    aws_files(f"[profile lab]\n{LOGIN}")
    assert "isn't on this computer" in problem("lab", now).do


@pytest.mark.row(5)
def test_no_such_profile(aws_files: AwsFiles, now: datetime) -> None:
    aws_files(credentials=f"[lab]\n{KEY}")
    found = problem("lap", now)
    assert found.code == "no_profile"
    assert "lap" in found.what
    assert problem(TERMINAL, now).code == "no_profile"


@pytest.mark.row(5)
@pytest.mark.parametrize(
    ("line", "missing"),
    [
        ("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "a key ID but no secret key"),
        ("aws_secret_access_key = x", "a secret key but no key ID"),
    ],
)
def test_half_a_key(aws_files: AwsFiles, now: datetime, line: str, missing: str) -> None:
    aws_files(credentials=f"[lab]\n{line}\n")
    found = problem("lab", now)
    assert (found.code, found.command) == ("half_key", "aws configure --profile lab")
    assert found.what == f"The profile lab has {missing}."


@pytest.mark.row(6)
def test_a_profile_that_needs_a_code(aws_files: AwsFiles, now: datetime) -> None:
    """boto3 would ask in the terminal and wait for ever."""
    aws_files(
        f"[profile lab]\n{ROLE}source_profile = me\nmfa_serial = arn:aws:iam::111122223333:mfa/acme\n",
        f"[me]\n{KEY}",
    )
    found = problem("lab", now)
    assert (found.code, found.command) == ("mfa_needed", "aws sts get-caller-identity --profile lab")


@pytest.mark.row(6)
def test_after_the_code_was_typed_in_the_terminal(aws_files: AwsFiles, home: Path) -> None:
    """The AWS CLI saves that sign-in in its own folder, under a name that boto3 works out in the same way."""
    aws_files(
        f"[profile lab]\n{ROLE}source_profile = me\nmfa_serial = arn:aws:iam::111122223333:mfa/acme\n",
        f"[me]\n{KEY}",
    )
    # The name was worked out with the code of AWS CLI 2.34.3
    saved = home / ".aws" / "cli" / "cache" / "118df40f9452d57d198d0f1847ae7a1ef5d20266.json"
    saved.parent.mkdir(parents=True)
    keys = {
        "AccessKeyId": "ASIAEXAMPLE",
        "SecretAccessKey": "s",
        "SessionToken": "t",
        "Expiration": "2099-01-01T00:00:00Z",
    }
    saved.write_text(json.dumps({"Credentials": keys}))
    core: Any = AwsSession.open("lab", load())._core
    assert core.get_credentials().get_frozen_credentials().access_key == "ASIAEXAMPLE"


def test_a_role_that_we_took_ourselves_is_not_written_to_disk(aws_files: AwsFiles, home: Path) -> None:
    aws_files(f"[profile lab]\n{ROLE}source_profile = me\n", f"[me]\n{KEY}")
    core: Any = AwsSession.open("lab", load())._core
    cache = core.get_component("credential_provider").get_provider("assume-role").cache
    cache["name"] = {"Credentials": {}}
    assert "name" in cache
    assert cache["name"] == {"Credentials": {}}
    assert "other" not in cache
    assert not (home / ".aws" / "cli").exists()


@pytest.mark.row(7)
@pytest.mark.parametrize(
    ("code", "text"),
    [
        ("RequestTimeTooSkewed", ""),
        ("SignatureDoesNotMatch", "Signature expired: 20260115T115000Z is now earlier than 20260115T115200Z"),
        ("InvalidSignatureException", "Signature not yet current"),
        ("AuthFailure", "AWS was not able to validate the provided access credentials"),
        ("RequestExpired", "Request has expired."),
    ],
)
def test_the_clock_is_wrong(session: AwsSession, now: datetime, code: str, text: str) -> None:
    for off in (timedelta(minutes=7), -timedelta(minutes=7)):
        found = session.problem(aws_says(code, text, date=now + off), now)
        assert found is not None
        assert (found.code, "off by 7 minutes" in found.what) == ("wrong_clock", True)


@pytest.mark.row(7)
def test_the_clock_is_wrong_but_aws_sent_no_time(session: AwsSession, now: datetime) -> None:
    found = session.problem(aws_says("SignatureDoesNotMatch", "Signature expired: ..."), now)
    assert found is not None
    assert "clock is wrong" in found.what


@pytest.mark.parametrize("code", ["InvalidClientTokenId", "SignatureDoesNotMatch", "AuthFailure"])
def test_aws_does_not_accept_the_key(session: AwsSession, now: datetime, code: str) -> None:
    found = session.problem(aws_says(code, "wrong", date=now + timedelta(minutes=2)), now)
    assert found is not None
    assert (found.code, found.command) == ("wrong_key", "aws configure --profile lab")


@pytest.mark.row(8)
def test_a_fake_local_aws_is_ignored(aws_files: AwsFiles, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = "http://localhost:4566"
    aws_files(f"[profile lab]\nregion = us-east-1\nendpoint_url = {fake}\n", f"[lab]\n{KEY}")
    monkeypatch.setenv("AWS_ENDPOINT_URL", fake)
    session = AwsSession.open("lab", load())
    for service in ("sts", "ec2", "s3"):
        assert "amazonaws.com" in session.client(service, "us-east-1").meta.endpoint_url
    taking_roles: Any = session._core
    assert "amazonaws.com" in taking_roles.create_client("sts", region_name="us-east-1").meta.endpoint_url


@pytest.mark.row(9)
@pytest.mark.parametrize("name", ["my lab", "o'neil", 'a "b"', "x; rm -rf ~", "$(id)"])
def test_odd_profile_names(aws_files: AwsFiles, now: datetime, name: str) -> None:
    aws_files(f"[profile {shlex.quote(name)}]\n{SSO}")
    (found,) = profiles()
    command = problem(found.name, now).command
    assert found.name == name
    assert command is not None
    assert shlex.split(command) == ["aws", "sso", "login", "--profile", name]


@pytest.mark.parametrize(
    "config",
    [
        "no brackets",
        f"[profile lab]\n{ROLE}source_profile = lab2\n[profile lab2]\n{ROLE}source_profile = lab\n",
    ],
)
def test_aws_files_that_make_no_sense(aws_files: AwsFiles, now: datetime, config: str) -> None:
    aws_files(config)
    assert problem("lab", now).code == "broken_config"


def test_the_words_of_another_program_are_not_shown(session: AwsSession, now: datetime) -> None:
    error = boto.CredentialRetrievalError(provider="custom-process", error_msg="secret=hunter2")
    found = session.problem(error, now)
    assert found is not None
    assert found.code == "signed_out"
    assert "hunter2" not in str(found)


def test_a_role_that_may_not_be_taken(session: AwsSession, now: datetime) -> None:
    found = session.problem(aws_says("AccessDenied", operation="AssumeRole"), now)
    assert found is not None
    assert found.code == "role_refused"
    assert session.problem(aws_says("AccessDenied", operation="DescribeRegions"), now) is None


def test_a_profile_without_a_sign_in_never_uses_the_role_of_this_machine(session: AwsSession) -> None:
    core: Any = session._core
    ways = {p.METHOD for p in core.get_component("credential_provider").providers}
    assert not ways & {"iam-role", "container-role", "ec2-credentials-file", "boto-config", "env"}


# ---- clients and regions


def test_one_client_for_each_service_and_region(session: AwsSession) -> None:
    ec2 = session.client("ec2", "us-east-1")
    assert session.client("ec2", "us-east-1") is ec2
    assert session.client("ec2", "eu-west-1") is not ec2
    config: Any = ec2.meta.config
    assert (config.retries["mode"], config.read_timeout) == ("standard", 60)
    assert "cloudsentinel/" in config.user_agent_extra


@pytest.mark.parametrize(
    ("region", "expected"),
    [
        ("eu-west-1", "us-east-1"),
        ("us-gov-east-1", "us-gov-west-1"),
        ("cn-northwest-1", "cn-north-1"),
        ("mars", "us-east-1"),
    ],
)
def test_where_calls_go_that_are_the_same_everywhere(aws_files: AwsFiles, region: str, expected: str) -> None:
    aws_files(f"[profile lab]\nregion = {region}\n", f"[lab]\n{KEY}")
    session = AwsSession.open("lab", load())
    assert session.home() == expected
    if region == "eu-west-1":
        assert session.home("globalaccelerator") == "us-west-2"


def test_regions_on_and_off(session: AwsSession, now: datetime) -> None:
    with Stubber(session.client("ec2", "us-east-1")) as aws:
        regions = [
            {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
            {"RegionName": "me-south-1", "OptInStatus": "not-opted-in"},
            {"RegionName": "af-south-1", "OptInStatus": "opted-in"},
        ]
        aws.add_response("describe_regions", {"Regions": regions}, {"AllRegions": True})
        assert session.regions(now) == [
            Region("af-south-1", True),
            Region("me-south-1", False),
            Region("us-east-1", True),
        ]


def test_regions_that_may_not_be_listed(session: AwsSession, now: datetime) -> None:
    with Stubber(session.client("ec2", "us-east-1")) as aws:
        aws.add_client_error("describe_regions", "UnauthorizedOperation")
        assert session.regions(now) is None
        aws.add_client_error("describe_regions", "RequestExpired")
        with pytest.raises(UserProblem, match="has ended"):
            session.regions(now)


def test_which_services_exist_in_a_region(session: AwsSession) -> None:
    assert session.offers("ec2", "us-east-1")
    assert not session.offers("ec2", "mars")
    assert not session.offers(
        "network-security-manager", "us-east-1"
    )  # it exists. Such gaps are why we ask twice
