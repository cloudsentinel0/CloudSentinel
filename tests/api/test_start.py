"""The command: ports, a second start, Enter, Ctrl+C. Programs that run here use a saved account, never AWS."""

import json
import os
import pty
import re
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from threading import Thread

import httpx
import pytest
from served import SOON, START

from cloudsentinel import __main__ as app
from cloudsentinel.api.door import Door
from cloudsentinel.errors import UserProblem
from cloudsentinel.store.db import open_store

PROGRAM = """
import sys
from served import SavedAws
from cloudsentinel.__main__ import main
def saved(folder, settings, clock):
    aws = SavedAws(clock)
    aws.hold_after = 6
    aws.lingers = 0.5
    return aws
code = main(sys.argv[1:], open_aws=saved)
sys.stdout.flush()
import os
os._exit(code)
"""
TESTS = Path(__file__).parent.parent
SOURCE = Path(app.__file__).parent.parent  # the code that is being tested, also when it is a copy
Begin = Callable[..., "Running"]


class Running:
    def __init__(self, *options: str, terminal: bool = False) -> None:
        self.keyboard, theirs = pty.openpty() if terminal else (None, subprocess.DEVNULL)
        self.process = subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", PROGRAM, "--no-browser", *options],
            stdin=theirs,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={
                **os.environ,
                "PYTHONPATH": os.pathsep.join([str(TESTS), str(SOURCE)]),
                "PYTHONWARNINGS": "ignore",
            },
        )

    def lines(self, count: int) -> list[str]:
        out = self.process.stdout
        assert out is not None
        found: list[str] = []
        reading = Thread(target=lambda: found.extend(out.readline() for _ in range(count)), daemon=True)
        reading.start()
        reading.join(SOON)
        assert len(found) == count, "the program says nothing"
        return found

    def end(self, sig: signal.Signals = signal.SIGINT) -> tuple[int, str, str, float]:
        start = time.monotonic()
        self.process.send_signal(sig)
        out, err = self.process.communicate(timeout=20)
        return self.process.returncode, out, err, time.monotonic() - start


@pytest.fixture
def begin(data_folder: Path) -> Iterator[Begin]:
    running: list[Running] = []

    def start(*options: str, terminal: bool = False) -> Running:
        running.append(Running(*options, terminal=terminal))
        return running[-1]

    yield start
    for one in running:
        if one.process.poll() is None:
            one.process.kill()
            one.process.wait()
        if one.keyboard is not None:
            os.close(one.keyboard)


def link_in(lines: list[str]) -> tuple[str, str]:
    """(address, code)"""
    found = re.search(r"Open (http://127\.0\.0\.1:\d+)/#code=(\S+)", "".join(lines))
    assert found, lines
    return found[1], found[2]


def connect(address: str, code: str) -> httpx.Client:
    client = httpx.Client(base_url=address, headers={"origin": address}, timeout=10, trust_env=False)
    answer = client.post("/api/session", json={"code": code})
    assert answer.status_code == 204
    client.headers["cookie"] = answer.headers["set-cookie"].split(";")[0]
    client.cookies.clear()
    return client


# ---- the real program


@pytest.mark.row(185)
def test_the_link_in_the_terminal_connects(begin: Begin, data_folder: Path) -> None:
    program = begin()
    said = program.lines(3)
    assert said[0] == "CloudSentinel 0.1.0\n"
    assert said[2] == "The link works once. For a new one, start again.\n"  # nobody can press Enter here
    address, code = link_in(said)
    client = connect(address, code)
    assert client.get("/api/profiles").status_code == 200
    assert "server" not in client.get("/").headers
    client.close()
    ended, out, err, _ = program.end()
    assert (ended, out, err) == (0, "Stopped.\n", "")
    assert code not in (data_folder / "log" / "cloudsentinel.log").read_text()
    assert [f for f in data_folder.rglob("*") if f.stat().st_mode & 0o077] == []


def test_enter_gives_a_new_link(begin: Begin) -> None:
    program = begin(terminal=True)
    said = program.lines(3)
    assert "Press Enter for a new one, Ctrl+C to stop." in said[2]
    address, first = link_in(said)
    assert program.keyboard is not None
    os.write(program.keyboard, b"\n")
    _, second = link_in(program.lines(1))
    assert second != first
    refused = httpx.post(
        f"{address}/api/session", json={"code": first}, headers={"origin": address}, trust_env=False
    )
    assert refused.status_code == 401
    connect(address, second).close()


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_ctrl_c_with_a_running_scan_and_an_open_stream(
    begin: Begin, data_folder: Path, sig: signal.Signals
) -> None:
    program = begin()
    client = connect(*link_in(program.lines(3)))
    scan = client.post("/api/scans", json=START).json()["id"]
    with client.stream("GET", f"/api/scans/{scan}/events") as stream:
        lines = stream.iter_lines()  # with a name: when Python throws it away, the connection is closed
        next(lines)
        ended, out, err, seconds = program.end(sig)
    client.close()
    assert (ended, out, err) == (0, "Stopped.\n", "")
    assert seconds < 5
    assert (
        "uvicorn" not in (data_folder / "log" / "cloudsentinel.log").read_text()
    )  # it had nothing to cut off
    store = open_store(data_folder, datetime.now(UTC))
    with store.read() as db:
        assert [r[0] for r in db.execute("SELECT status FROM scan")] == ["stopped"]
    store.close()


@pytest.mark.row(183)
def test_a_second_start(begin: Begin, tmp_path: Path) -> None:
    first = begin()
    address, _ = link_in(first.lines(3))
    port = address.rsplit(":", 1)[1]
    second = begin()
    out, err = second.process.communicate(timeout=20)
    assert (second.process.returncode, out) == (1, "")
    assert re.search(
        rf"already running .* since \d\d:\d\d, process {first.process.pid}, on port {port}\.", err
    )
    assert "Press Enter in its terminal for a new link" in err

    other = begin("--data", str(tmp_path / "other"))  # another folder is fine: another port, another cookie
    assert link_in(other.lines(3))[0] != address


# ---- ports


@pytest.fixture
def some_ports(monkeypatch: pytest.MonkeyPatch) -> range:
    """Not the real ones: somebody may be using the app while the tests run."""
    for start in range(20000 + os.getpid() % 20000, 60000, 7):
        free = range(start, start + 3)
        with closing(socket.socket()) as a, closing(socket.socket()) as b, closing(socket.socket()) as c:
            try:
                for one, port in zip((a, b, c), free, strict=True):
                    one.bind(("127.0.0.1", port))
            except OSError:
                continue
        monkeypatch.setattr(app, "PORTS", free)
        return free
    raise AssertionError("no free ports")


@pytest.mark.row(184)
@pytest.mark.parametrize("theirs", ["127.0.0.1", ""])  # "": a program that listens on every address
def test_the_next_free_port(some_ports: range, theirs: str) -> None:
    with socket.create_server((theirs, some_ports[0])):
        with closing(app.take_port(None)) as ours:
            assert ours.getsockname() == ("127.0.0.1", some_ports[1])
        with pytest.raises(UserProblem, match=f"Port {some_ports[0]} is in use") as caught:
            app.take_port(some_ports[0])
        assert caught.value.code == "port_taken"


@pytest.mark.row(184)
def test_all_ports_are_taken(some_ports: range) -> None:
    held = [app.take_port(None) for _ in some_ports]
    with pytest.raises(UserProblem, match="all in use"):
        app.take_port(None)
    for one in held:
        one.close()


@pytest.mark.row(159)
def test_only_this_computer(some_ports: range, monkeypatch: pytest.MonkeyPatch) -> None:
    with closing(app.take_port(None)) as ours:
        assert ours.getsockname()[0] == "127.0.0.1"
    monkeypatch.setattr(sys, "stderr", open(os.devnull, "w"))  # noqa: SIM115, PTH123
    for option in ("--host", "--bind", "--address"):
        with pytest.raises(SystemExit):
            app.parse_args([option, "0.0.0.0"])  # noqa: S104


@pytest.mark.parametrize("port", ["80", "x", "-1", "70000", ""])
def test_a_port_that_makes_no_sense(port: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        app.parse_args(["--port", port])
    assert "a port is a number from 1024 to 65535" in capsys.readouterr().err


def test_the_defaults() -> None:
    options = app.parse_args([])
    assert (options.data, options.port, options.dev, options.no_browser) == (None, None, False, False)
    assert list(app.PORTS) == list(range(8750, 8760))


def test_a_data_folder_that_can_not_be_used(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".git").mkdir()
    assert app.main(["--data", str(tmp_path / "data")]) == 1
    assert "inside the git repo" in capsys.readouterr().err


# ---- the browser


def test_the_browser_gets_a_private_file_and_not_the_link(
    tmp_path: Path, now: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []
    monkeypatch.setattr(app, "LINK_FILE_STAYS", 0.05)
    monkeypatch.setattr("webbrowser.open", lambda address: opened.append(address) or True)
    before = os.umask(
        0o022
    )  # as most computers have it. The app sets a strict one, but this file must not rely on it
    (tmp_path / app.LINK_FILE).write_text("from a crash")
    link = Door(8750, lambda: now).new_link()
    assert app.open_browser(link, tmp_path)
    os.umask(before)
    file = tmp_path / app.LINK_FILE
    assert opened == [file.as_uri()]  # other users can see command lines, so the code isn't in it
    assert file.stat().st_mode & 0o777 == 0o600
    assert f"url={link}" in file.read_text()
    ends = time.monotonic() + 5
    while file.exists():
        assert time.monotonic() < ends
        time.sleep(0.01)


@pytest.mark.row(185)
def test_the_browser_does_not_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(app, "LINK_FILE_STAYS", 0)
    monkeypatch.setattr("webbrowser.open", lambda _: False)
    assert not app.open_browser("http://127.0.0.1:8750/#code=x", tmp_path)
    assert "Open the link above" in capsys.readouterr().out


def test_the_lock_file_names_the_port(data_folder: Path, now: datetime) -> None:
    store = open_store(data_folder, now)
    store.listens_on(8751)
    assert json.loads((data_folder / "app.lock").read_text()) == {
        "process": os.getpid(),
        "started_at": "2026-01-15T12:00:00.000Z",
        "port": 8751,
    }
    store.close()
