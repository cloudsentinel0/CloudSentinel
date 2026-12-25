"""The lock in conftest.py: a test can't reach AWS and can't see the owner's sign-ins."""

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import boto3
import pytest


def test_an_aws_call_fails_at_once(blocked: list[str]) -> None:
    made_up = {"aws_access_key_id": "made-up", "aws_secret_access_key": "made-up"}
    client = boto3.client("sts", region_name="us-east-1", **made_up)
    with pytest.raises(
        pytest.fail.Exception, match=r"may not use the network: sts\.us-east-1\.amazonaws\.com"
    ):
        client.get_caller_identity()
    assert len(blocked) == 1  # stopped at the first try, boto3 didn't try again
    blocked.clear()


@pytest.mark.parametrize("how", ["connect", "connect_ex"])
def test_a_plain_address_is_refused(how: str, blocked: list[str]) -> None:
    with socket.socket() as s, pytest.raises(pytest.fail.Exception, match=r"192\.0\.2\.1"):
        getattr(s, how)(("192.0.2.1", 443))
    blocked.clear()


def test_a_single_packet_is_refused(blocked: list[str]) -> None:
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        with pytest.raises(pytest.fail.Exception):
            s.sendto(b"x", ("192.0.2.1", 53))
        with pytest.raises(pytest.fail.Exception):
            s.sendto(b"x", 0, ("192.0.2.1", 53))
    blocked.clear()


def test_this_computer_is_allowed() -> None:
    with (
        socket.create_server(("127.0.0.1", 0)) as server,
        socket.create_connection(server.getsockname()) as client,
    ):
        assert client.getpeername() == server.getsockname()


def test_the_owner_cannot_be_seen() -> None:
    assert not [
        n for n in os.environ if n.startswith(("AWS_", "ANTHROPIC_")) and n != "AWS_EC2_METADATA_DISABLED"
    ]
    assert boto3.Session().available_profiles == []
    assert boto3.Session().get_credentials() is None
    assert list(Path.home().iterdir()) == []
    assert list(Path(os.environ["CLOUDSENTINEL_DATA"]).iterdir()) == []


HIDES_IT = """
import socket, threading

def test_quietly():
    def work():
        try:
            socket.create_connection(("example.com", 443))
        except BaseException:
            pass
    t = threading.Thread(target=work); t.start(); t.join()
"""


def test_a_call_hidden_in_a_thread_still_fails_the_test(tmp_path: Path) -> None:
    shutil.copy(Path(__file__).with_name("conftest.py"), tmp_path)
    (tmp_path / "test_hidden.py").write_text(HIDES_IT)
    run = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", str(tmp_path)],
        cwd=tmp_path, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert run.returncode == 1, run.stdout
    assert "Tests may not use the network: example.com" in run.stdout
