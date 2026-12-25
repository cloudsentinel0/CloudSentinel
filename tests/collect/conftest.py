"""A made-up home folder with AWS files."""

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import pytest
from fake_aws import FakeAws, FakeTime
from play_aws import KEY

from cloudsentinel.aws.session import AwsSession
from cloudsentinel.collect.catalogue import load
from cloudsentinel.collect.lanes import Lanes
from cloudsentinel.collect.reader import LiveReader
from cloudsentinel.collect.redact import Redactor

AwsFiles = Callable[..., None]


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PATH", str(tmp_path / "no-programs"))  # so nobody starts the real AWS CLI
    (tmp_path / "home" / ".aws").mkdir(parents=True)
    return tmp_path / "home"


@pytest.fixture
def aws_files(home: Path) -> AwsFiles:
    def write(config: str = "", credentials: str = "") -> None:
        (home / ".aws" / "config").write_text(config)
        (home / ".aws" / "credentials").write_text(credentials)

    return write


@pytest.fixture
def session(aws_files: AwsFiles) -> AwsSession:
    aws_files("[profile lab]\nregion = us-east-1\n", f"[lab]\n{KEY}")
    return AwsSession.open("lab", load())


@pytest.fixture
def aws(session: AwsSession) -> FakeAws:
    fake = FakeAws()
    fake.listen(session, ("ec2", "us-east-1"), ("s3", "us-east-1"), ("iam", "us-east-1"))
    return fake


@pytest.fixture
def time(now: datetime, monkeypatch: pytest.MonkeyPatch) -> FakeTime:
    fake = FakeTime(now)
    monkeypatch.setattr(
        "botocore.endpoint.time.sleep", fake.stop.wait
    )  # boto3 waits between its own attempts
    return fake


@pytest.fixture
def lanes(time: FakeTime) -> Lanes:
    return Lanes(time.monotonic)


@pytest.fixture
def reader(session: AwsSession, lanes: Lanes, time: FakeTime) -> LiveReader:
    return LiveReader(
        session, lanes, Redactor(b"test"), time.now, regions={"us-east-1": True, "me-south-1": False}, most=5
    )
