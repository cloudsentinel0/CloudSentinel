from datetime import UTC, datetime, timedelta, timezone

import pytest

from cloudsentinel.collect.asks import Ask, Reply, Status

ASK = Ask.make("s3", "GetBucketPolicy", "global", Bucket="acme")


def test_the_same_call_is_the_same_ask() -> None:
    a = Ask.make("ec2", "X", "us-east-1", Ids=["b", "a"], Name="n")
    b = Ask.make("ec2", "X", "us-east-1", Name="n", Ids=("a", "b"))
    assert a == b
    assert len({a, b}) == 1


def test_an_ask_as_text() -> None:
    assert str(ASK) == "s3 GetBucketPolicy global Bucket=acme"
    assert str(Ask.make("ec2", "X", "us-east-1", Ids=["b", "a"])) == "ec2 X us-east-1 Ids=a,b"


@pytest.mark.parametrize("status", Status)
def test_only_ok_and_partial_have_content(status: Status, now: datetime) -> None:
    fits, other = ({}, None) if status in {Status.OK, Status.PARTIAL} else (None, {})
    assert Reply(ASK, status, fits, now).status == status
    with pytest.raises(ValueError, match="can't be"):
        Reply(ASK, status, other, now)


def test_times_are_utc() -> None:
    for wrong in (datetime(2026, 1, 15), datetime(2026, 1, 15, tzinfo=timezone(timedelta(hours=1)))):
        with pytest.raises(ValueError, match="UTC"):
            Reply(ASK, Status.NONE, None, wrong)
    assert Reply(ASK, Status.NONE, None, datetime(2026, 1, 15, tzinfo=UTC))
