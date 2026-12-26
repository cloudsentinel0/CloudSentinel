"""Speed. The clock and the waiting are made up, so nothing here takes time."""

from datetime import datetime
from threading import Event

import pytest
from fake_aws import FakeAws, FakeTime

from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.catalogue import call, load
from cloudsentinel.collect.lanes import QUIET, SLOWEST, SPEED, Lanes
from cloudsentinel.collect.pages import Stopped
from cloudsentinel.collect.reader import LiveReader
from cloudsentinel.collect.redact import Redactor
from cloudsentinel.collect.together import PAUSE, read_all
from cloudsentinel.errors import UserProblem

VPCS = Ask.make("ec2", "DescribeVpcs", "us-east-1")
SUBNETS = Ask.make("ec2", "DescribeSubnets", "us-east-1")


def test_every_call_has_a_lane() -> None:
    names = {c.name: Lanes.name(c) for c in load().values()}
    assert set(names.values()) == set(SPEED)
    assert names["cloudtrail:LookupEvents"] == "events"
    assert names["iam:GetRole"] == "iam"
    assert names["s3:GetBucketPolicy"] == "other"


def test_calls_are_spread_out(lanes: Lanes, time: FakeTime) -> None:
    for _ in range(11):
        lanes.wait("iam", "us-east-1", time.stop)
    assert time.seconds == pytest.approx(10)  # one a second, and the first at once


def test_regions_do_not_wait_for_each_other(lanes: Lanes, time: FakeTime) -> None:
    for region in ("us-east-1", "eu-west-1", "ap-south-1"):
        lanes.wait("ec2", region, time.stop)
    assert time.seconds == 0


def test_slower_after_a_complaint_and_faster_after_a_quiet_minute(lanes: Lanes, time: FakeTime) -> None:
    def pace() -> float:
        lanes.wait("iam", "us-east-1", time.stop)
        before = time.seconds
        lanes.wait("iam", "us-east-1", time.stop)
        return time.seconds - before

    assert pace() == pytest.approx(1)
    lanes.slow_down("iam", "us-east-1")
    assert pace() == pytest.approx(2)
    lanes.slow_down("iam", "us-east-1")
    assert pace() == pytest.approx(4)
    time.seconds += QUIET
    assert pace() == pytest.approx(2)
    time.seconds += QUIET
    assert pace() == pytest.approx(1)


def test_never_slower_than_a_sixteenth(lanes: Lanes) -> None:
    for _ in range(20):
        lanes.slow_down("iam", "us-east-1")
    assert lanes._lane("iam", "us-east-1").share == SLOWEST


def test_only_so_many_side_by_side(lanes: Lanes, time: FakeTime) -> None:
    with lanes.place("iam", "us-east-1", time.stop):
        time.stop.set()
        with pytest.raises(Stopped), lanes.place("iam", "us-east-1", time.stop):
            pass
    with lanes.place("iam", "us-east-1", time.stop):  # the first one gave its place back
        pass


def test_stop_ends_the_waiting(lanes: Lanes, time: FakeTime) -> None:
    lanes.wait("iam", "us-east-1", time.stop)
    time.stop.set()
    with pytest.raises(Stopped):
        lanes.wait("iam", "us-east-1", time.stop)


@pytest.mark.row(23)
def test_too_many_calls(session: object, aws: FakeAws, time: FakeTime) -> None:
    """boto3 tries again by itself and says nothing. We hear it anyway, slow down and tell the person."""
    said: list[tuple[str, float]] = []
    lanes = Lanes(time.monotonic, lambda lane, seconds: said.append((lane, seconds)))
    reader = LiveReader(session, lanes, Redactor(b"test"), time.now)  # type: ignore[arg-type]
    for _ in range(4):
        aws.ec2_error("RequestLimitExceeded", "Request limit exceeded.", 503)
    aws.vpcs("a")
    assert reader.read(VPCS, time.stop).status is Status.OK
    assert len(aws.sent) == 5
    assert lanes._lane("ec2", "us-east-1").share == 1 / 16
    for _ in range(2):
        aws.vpcs("a")
        reader.read(VPCS, time.stop)
    assert said[0][0] == "ec2"


class Scripted:
    """Answers each ask with the next status from its list."""

    def __init__(self, now: datetime, **answers: list[Status | Exception]) -> None:
        self.now = now
        self.answers = answers
        self.asked: list[str] = []

    def read(self, ask: Ask, stop: Event) -> Reply:
        if stop.is_set():
            raise Stopped
        self.asked.append(ask.operation)
        answer = self.answers[ask.operation].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return Reply(ask, answer, {} if answer is Status.OK else None, self.now)


def together(reader: Scripted, stop: Event, *asks: Ask) -> dict[str, Status]:
    out: list[Reply] = []
    read_all(reader, asks, workers=1, stop=stop, done=out.append)
    assert len({r.ask for r in out}) == len(out)
    return {r.ask.operation: r.status for r in out}


@pytest.mark.row(23)
@pytest.mark.row(38)
def test_the_second_chance(now: datetime, time: FakeTime) -> None:
    reader = Scripted(
        now,
        DescribeVpcs=[Status.THROTTLED, Status.OK],
        DescribeSubnets=[Status.TIMEOUT, Status.TIMEOUT],
        DescribeRouteTables=[Status.DENIED],
    )
    tables = Ask.make("ec2", "DescribeRouteTables", "us-east-1")
    found = together(reader, time.stop, VPCS, SUBNETS, tables)
    assert found == {
        "DescribeVpcs": Status.OK,
        "DescribeSubnets": Status.TIMEOUT,  # a named hole
        "DescribeRouteTables": Status.DENIED,  # asking again wouldn't change it
    }
    assert reader.asked == [
        "DescribeVpcs",
        "DescribeSubnets",
        "DescribeRouteTables",
        "DescribeVpcs",
        "DescribeSubnets",
    ]
    assert time.stop.waits == [PAUSE]


def test_stop_before_the_second_chance(now: datetime, time: FakeTime) -> None:
    reader = Scripted(now, DescribeVpcs=[Status.THROTTLED, Status.OK])
    out: list[Reply] = []
    waits = time.stop.wait

    def press(timeout: float | None = None) -> bool:
        time.stop.set()
        return waits(timeout)

    time.stop.wait = press  # type: ignore[method-assign]
    read_all(reader, [VPCS], workers=1, stop=time.stop, done=out.append)
    assert [r.status for r in out] == [Status.THROTTLED]
    assert reader.asked == ["DescribeVpcs"]


def test_the_sign_in_ends_between_two_calls(now: datetime, time: FakeTime) -> None:
    ended = UserProblem("signed_out", "ended", "sign in")
    reader = Scripted(now, DescribeVpcs=[Status.OK], DescribeSubnets=[ended], DescribeRouteTables=[Status.OK])
    out: list[Reply] = []
    asks = [VPCS, SUBNETS, *(Ask.make("ec2", "DescribeRouteTables", r) for r in ("a", "b", "c"))]
    with pytest.raises(UserProblem):
        read_all(reader, asks, workers=1, stop=time.stop, done=out.append)
    assert VPCS in {r.ask for r in out}  # what came is kept


def test_an_unlucky_call_is_kept_when_the_sign_in_ends(now: datetime, time: FakeTime) -> None:
    ended = UserProblem("signed_out", "ended", "sign in")
    reader = Scripted(now, DescribeVpcs=[Status.TIMEOUT], DescribeSubnets=[ended])
    out: list[Reply] = []
    with pytest.raises(UserProblem):
        read_all(reader, [VPCS, SUBNETS], workers=1, stop=time.stop, done=out.append)
    assert [(r.ask, r.status) for r in out] == [(VPCS, Status.TIMEOUT)]


def test_the_catalogue_names_the_slow_lane() -> None:
    assert call("cloudtrail", "LookupEvents").lane == "events"
