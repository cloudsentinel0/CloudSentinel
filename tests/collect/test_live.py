"""From a profile to a reader. boto3 is real, its answers are not."""

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from threading import Event
from typing import Any

import pytest
from fake_aws import FakeAws
from play_aws import KEY

from cloudsentinel.aws.session import AwsSession
from cloudsentinel.collect.asks import Ask, Status
from cloudsentinel.collect.live import LiveAws
from cloudsentinel.collect.progress import Event as Told
from cloudsentinel.errors import UserProblem
from cloudsentinel.settings import Settings

AwsFiles = Callable[..., None]
WHO = (
    "<GetCallerIdentityResponse><GetCallerIdentityResult>"
    "<Arn>arn:aws:iam::111122223333:user/acme</Arn><UserId>x</UserId><Account>111122223333</Account>"
    "</GetCallerIdentityResult></GetCallerIdentityResponse>"
)
REGIONS = (
    "<DescribeRegionsResponse><regionInfo>"
    "<item><regionName>us-east-1</regionName><optInStatus>opt-in-not-required</optInStatus></item>"
    "<item><regionName>me-south-1</regionName><optInStatus>not-opted-in</optInStatus></item>"
    "</regionInfo></DescribeRegionsResponse>"
)


@pytest.fixture
def live(
    aws_files: AwsFiles, data_folder: Path, now: datetime, monkeypatch: pytest.MonkeyPatch
) -> tuple[LiveAws, FakeAws]:
    """Every sign-in that is opened talks to the made-up AWS."""
    aws_files("[profile lab]\nregion = us-east-1\n", f"[lab]\n{KEY}")
    fake, real = FakeAws(), AwsSession.open

    def opened(*args: Any) -> AwsSession:
        session = real(*args)
        fake.listen(session, ("sts", "us-east-1"), ("ec2", "us-east-1"), ("ec2", "me-south-1"))
        return session

    monkeypatch.setattr(AwsSession, "open", opened)
    return LiveAws(data_folder, Settings(), lambda: now), fake


def test_looking_takes_two_calls(live: tuple[LiveAws, FakeAws]) -> None:
    aws, fake = live
    fake.say(WHO)
    fake.say(REGIONS)
    caller, regions = aws.look("lab")
    assert caller.account == "aws:111122223333"
    assert regions is not None
    assert [(r.name, r.on) for r in regions] == [("me-south-1", False), ("us-east-1", True)]
    assert len(fake.sent) == 2


def test_the_reader_knows_which_regions_are_off(live: tuple[LiveAws, FakeAws]) -> None:
    aws, fake = live
    fake.say(WHO)
    fake.say(REGIONS)
    told: list[Told] = []
    _, reader = aws.open("lab", told.append)
    fake.ec2_error(
        "AuthFailure", status=401
    )  # what AWS says there. Without the list it would only be an error
    reply = reader.read(Ask.make("ec2", "DescribeVpcs", "me-south-1"), Event())
    assert reply.status is Status.REGION_OFF
    fake.vpcs("vpc-1")
    assert reader.read(Ask.make("ec2", "DescribeVpcs", "us-east-1"), Event()).status is Status.OK
    assert len(fake.sent) == 4


def test_long_waits_are_told(live: tuple[LiveAws, FakeAws], monkeypatch: pytest.MonkeyPatch) -> None:
    aws, fake = live
    fake.say(WHO)
    fake.say(REGIONS)
    told: list[Told] = []
    _, reader = aws.open("lab", told.append)
    lanes = reader._lanes  # type: ignore[attr-defined]
    for _ in range(5):
        lanes.slow_down("ec2", "us-east-1")
    stop = Event()
    monkeypatch.setattr(stop, "wait", lambda _: False)
    lanes.wait("ec2", "us-east-1", stop)
    assert [(e.kind, e.lane) for e in told if e.kind == "waiting"] == [("waiting", "ec2")]


def test_the_list_and_an_unknown_name(live: tuple[LiveAws, FakeAws]) -> None:
    aws, fake = live
    assert [p.name for p in aws.profiles()] == ["lab"]
    with pytest.raises(UserProblem) as caught:
        aws.look("other")
    assert (caught.value.code, fake.sent) == ("no_profile", [])
