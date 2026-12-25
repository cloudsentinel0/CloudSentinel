"""A made-up home folder with AWS files."""

from collections.abc import Callable
from pathlib import Path

import pytest
from play_aws import KEY

from cloudsentinel.aws.session import AwsSession
from cloudsentinel.collect.catalogue import load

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
