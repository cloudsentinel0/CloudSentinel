"""One question, one reply, sent to the right place."""

from datetime import timedelta
from pathlib import Path

import pytest
from fake_aws import FakeAws, FakeTime
from saved import load, names

from cloudsentinel.aws.session import AwsSession
from cloudsentinel.collect.asks import GLOBAL, Ask, Status
from cloudsentinel.collect.lanes import Lanes
from cloudsentinel.collect.reader import LiveReader, old_name
from cloudsentinel.collect.redact import Redactor
from cloudsentinel.collect.replay import NotSaved, ReplayReader, load_replies, save_replies

BUCKETS = Ask.make("s3", "ListBuckets", GLOBAL)
POLICY = Ask.make("s3", "GetBucketPolicy", GLOBAL, Bucket="acme-backups")


@pytest.fixture
def everywhere(session: AwsSession, aws: FakeAws) -> FakeAws:
    aws.listen(session, ("s3", "eu-west-1"), ("s3", "eu-central-1"), ("ec2", "me-south-1"))
    return aws


def bucket_list(region: str) -> str:
    one = f"<Bucket><Name>acme-backups</Name><BucketRegion>{region}</BucketRegion></Bucket>"
    return f"<ListAllMyBucketsResult><Buckets>{one}</Buckets></ListAllMyBucketsResult>"


@pytest.mark.row(26)
def test_a_bucket_in_another_region(reader: LiveReader, everywhere: FakeAws, time: FakeTime) -> None:
    everywhere.say(bucket_list("eu-central-1"))
    everywhere.say('{"Version": "2012-10-17"}')
    reader.read(BUCKETS, time.stop)
    reply = reader.read(POLICY, time.stop)
    assert reply.status is Status.OK
    assert reply.ask.region == GLOBAL  # the name is the same everywhere. Only the asking has a place
    assert "eu-central-1" in everywhere.sent[1][0]
    assert len(everywhere.sent) == 2


@pytest.mark.row(26)
def test_the_bucket_list_did_not_say_where(reader: LiveReader, everywhere: FakeAws, time: FakeTime) -> None:
    everywhere.say("<LocationConstraint>EU</LocationConstraint>")
    everywhere.s3_error("NoSuchBucketPolicy", status=404)
    everywhere.s3_error("NoSuchBucketPolicy", status=404)
    assert reader.read(POLICY, time.stop).status is Status.NONE
    assert reader.read(POLICY, time.stop).status is Status.NONE  # and we remember where it is
    assert "location" in everywhere.sent[0][1]
    assert "eu-west-1" in everywhere.sent[1][0]
    assert len(everywhere.sent) == 3


def test_nobody_says_where_the_bucket_is(reader: LiveReader, everywhere: FakeAws, time: FakeTime) -> None:
    everywhere.s3_error("AccessDenied", status=403)
    everywhere.s3_error("AccessDenied", "no", 403)
    reply = reader.read(POLICY, time.stop)
    assert (reply.status, reply.error_text) == (Status.DENIED, "no")


@pytest.mark.parametrize(
    ("location", "region"),
    [(None, "us-east-1"), ("", "us-east-1"), ("EU", "eu-west-1"), ("eu-north-1", "eu-north-1")],
)
def test_old_names_for_regions(location: str | None, region: str) -> None:
    assert old_name(location) == region


def test_a_region_that_is_off(reader: LiveReader, everywhere: FakeAws, time: FakeTime) -> None:
    everywhere.ec2_error("AuthFailure", "AWS was not able to validate the provided access credentials", 401)
    assert reader.read(Ask.make("ec2", "DescribeVpcs", "me-south-1"), time.stop).status is Status.REGION_OFF


def test_nobody_may_list_the_regions(
    session: AwsSession, everywhere: FakeAws, lanes: Lanes, time: FakeTime
) -> None:
    reader = LiveReader(session, lanes, Redactor(b"test"), time.now, regions=None)
    everywhere.ec2_error("AuthFailure", status=401)
    assert reader.read(Ask.make("ec2", "DescribeVpcs", "me-south-1"), time.stop).status is Status.FAILED


def test_the_time_is_the_one_before_we_asked(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    """A change during a long read may be missing, so the reply must not look newer than its first page."""
    aws.vpcs("a", more="1")
    aws.vpcs("b")
    reply = reader.read(Ask.make("ec2", "DescribeVpcs", "us-east-1"), time.stop)
    assert reply.read_at == time.start
    assert reply.took_ms == round((time.now() - time.start) / timedelta(milliseconds=1)) > 0


def test_fixed_and_own_parameters_are_sent(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.say("<R></R>")
    reader.read(Ask.make("ec2", "DescribeRegions", "us-east-1"), time.stop)
    assert "AllRegions=true" in aws.sent[0][1]


@pytest.mark.row(35)
def test_a_saved_account_without_the_answer(time: FakeTime) -> None:
    saved = load("lab1")
    reader = ReplayReader(saved)
    assert reader.read(saved[0].ask, time.stop) == saved[0]
    unknown = Ask.make("ec2", "DescribeVolumes", "us-east-1")
    with pytest.raises(NotSaved, match="DescribeVolumes"):
        reader.read(unknown, time.stop)
    assert reader.asked == [saved[0].ask, unknown]
    assert ReplayReader(saved, unknown="denied").read(unknown, time.stop).status is Status.DENIED


@pytest.mark.parametrize("name", names())
def test_saving_an_account_changes_nothing(name: str, tmp_path: Path) -> None:
    save_replies(tmp_path, load(name))
    assert load_replies(tmp_path) == load(name)
