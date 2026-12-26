import pytest

from cloudsentinel.ids import Arn, account_id, split_account_id, stable_server_id

SERVER = Arn("aws", "ec2", "us-east-1", "111122223333", "instance/i-0abc")


@pytest.mark.parametrize(
    "text",
    [
        "arn:aws:iam::111122223333:role/path/app",
        "arn:aws:s3:::acme-customers/2026/*",
        "arn:aws:secretsmanager:us-east-1:111122223333:secret:acme/db-AbCdEf",  # colons stay in the resource
        "arn:aws-cn:s3:::acme",
        "arn:aws:iam::*:role/*",
    ],
)
def test_arns_come_back_unchanged(text: str) -> None:
    arn = Arn.parse(text)
    assert arn is not None
    assert str(arn) == text


def test_the_parts_of_an_arn() -> None:
    assert Arn.parse("arn:aws:ec2:us-east-1:111122223333:instance/i-0abc") == SERVER
    bucket = Arn.parse("arn:aws:s3:::acme")
    assert bucket is not None
    assert (bucket.region, bucket.account, bucket.resource) == ("", "", "acme")


@pytest.mark.parametrize(
    "text", ["", "*", "arn", "arn:aws:s3", "111122223333", "AROAEXAMPLE", "ARN:aws:s3:::acme"]
)
def test_not_an_arn(text: str) -> None:
    assert Arn.parse(text) is None


def test_account_ids() -> None:
    assert account_id("aws-us-gov", "111122223333") == "aws-us-gov:111122223333"
    assert split_account_id("aws:000000000001") == ("aws", "000000000001")  # zeros in front stay


@pytest.mark.parametrize(
    "bad", ["111122223333", "aws:123", "aws:11112222333a", ":111122223333", "aws:1111222233334"]
)
def test_bad_account_ids(bad: str) -> None:
    with pytest.raises(ValueError, match="12 digits"):
        split_account_id(bad)


def test_a_replaced_server_keeps_its_stable_name() -> None:
    group, template = {"aws:autoscaling:groupName": "web"}, {"aws:ec2launchtemplate:id": "lt-1"}
    after = Arn("aws", "ec2", "us-east-1", "111122223333", "instance/i-0def")
    assert stable_server_id(SERVER, group) == stable_server_id(after, group | template)
    assert stable_server_id(SERVER, template) == stable_server_id(after, template)
    assert stable_server_id(SERVER, {"Name": "web"}) == str(SERVER)
    assert len({stable_server_id(SERVER, t) for t in ({}, group, template)}) == 3


def test_equal_groups_elsewhere_are_not_the_same() -> None:
    tags = {"aws:autoscaling:groupName": "web"}
    places = [("us-east-1", "111122223333"), ("eu-west-1", "111122223333"), ("us-east-1", "444455556666")]
    assert len({stable_server_id(Arn("aws", "ec2", r, a, "instance/i-0abc"), tags) for r, a in places}) == 3
