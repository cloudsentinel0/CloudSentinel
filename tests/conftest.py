"""Acts before every test: no network, no sign-ins, no data of the person who runs the tests.

What the lock can't see: programs a test starts, and libraries that open connections in C (awscrt).
They still find no keys, no profiles and an empty home folder.
"""

import atexit
import os
import shutil
import socket
import tempfile
from collections.abc import Generator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

import pytest

if TYPE_CHECKING:
    from scans import Lab

    from cloudsentinel.store.db import Store

LOCAL = {"127.0.0.1", "::1"}
HIDDEN = ("AWS_", "ANTHROPIC_", "CLOUDSENTINEL_", "XDG_")
attempts: list[str] = []


def hide_the_owner() -> None:
    """Runs once, while pytest loads this file, so before any test can import boto3."""
    empty = Path(tempfile.mkdtemp(prefix="cloudsentinel-tests-"))
    atexit.register(shutil.rmtree, empty, ignore_errors=True)
    for name in [n for n in os.environ if n.startswith(HIDDEN)]:
        del os.environ[name]
    (empty / "home").mkdir()
    (empty / "data").mkdir()
    os.environ["HOME"] = str(empty / "home")
    os.environ["CLOUDSENTINEL_DATA"] = str(empty / "data")
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"  # or boto3 looks for a role on this computer


def refuse(host: object) -> NoReturn:
    # Noted down as well, because code under test may run in a thread, where the error would be lost.
    attempts.append(str(host))
    pytest.fail(f"Tests may not use the network: {host}")


def lock_the_network() -> None:
    def guard_socket(name: str, address_at: int) -> None:
        real = getattr(socket.socket, name)

        def guarded(self: socket.socket, *args: Any) -> Any:
            address = args[address_at] if args else None
            if self.family != socket.AF_UNIX and address is not None and address[0] not in LOCAL:
                refuse(address[0])
            return real(self, *args)

        setattr(socket.socket, name, guarded)

    def guard_lookup(name: str) -> None:
        real = getattr(socket, name)

        def guarded(host: Any, *args: Any, **kwargs: Any) -> Any:
            text = host.decode() if isinstance(host, bytes) else host
            if text and text not in LOCAL:
                refuse(text)
            return real(host, *args, **kwargs)

        setattr(socket, name, guarded)

    guard_socket("connect", 0)
    guard_socket("connect_ex", 0)
    guard_socket("sendto", -1)  # sendto(data, address) or sendto(data, flags, address)
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
        guard_lookup(name)


hide_the_owner()
lock_the_network()


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup() -> None:
    attempts.clear()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call() -> Generator[None, Any, Any]:
    result = yield
    if attempts:
        pytest.fail(f"Tests may not use the network: {', '.join(attempts)}", pytrace=False)
    return result


@pytest.fixture
def blocked() -> list[str]:
    """The hosts this test was kept from. Only for the tests of the lock itself, which clear it."""
    return attempts


@pytest.fixture
def now() -> datetime:
    """The clock stands still. Code gets the time as an argument."""
    return datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


@pytest.fixture
def data_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty data folder of its own."""
    folder = tmp_path / "data"
    folder.mkdir()
    monkeypatch.setenv("CLOUDSENTINEL_DATA", str(folder))
    return folder


@pytest.fixture
def store(data_folder: Path, now: datetime) -> "Iterator[Store]":
    from cloudsentinel.store.db import open_store  # not above: first the owner's things are hidden

    opened = open_store(data_folder, now)
    yield opened
    opened.close()


@pytest.fixture
def lab(store: "Store", now: datetime) -> "Lab":
    """Scans saved accounts: `lab.scan(load("lab1"))`."""
    from scans import Lab, Ticking

    return Lab(store, Ticking(now))
