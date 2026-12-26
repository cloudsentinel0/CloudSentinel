"""The `cloudsentinel` command: starts the server on this computer and opens the browser."""

import argparse
import os
import socket
import sys
import threading
import webbrowser
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from html import escape
from importlib.metadata import version
from pathlib import Path
from types import FrameType

import uvicorn

from cloudsentinel.api.app import build_app
from cloudsentinel.api.context import Context
from cloudsentinel.api.door import Door
from cloudsentinel.api.log import Log
from cloudsentinel.api.runner import Aws, Runner
from cloudsentinel.collect.live import LiveAws
from cloudsentinel.errors import UserProblem
from cloudsentinel.settings import Settings
from cloudsentinel.store.db import Store, data_folder, open_store

HERE = "127.0.0.1"  # there is no option for this, and there won't be one
PORTS = range(8750, 8760)
VITE = 5173
LINK_FILE = "open.html"
LINK_FILE_STAYS = 30.0  # seconds
SCAN_MAY_FINISH = 3.0  # seconds after Ctrl+C

OpenAws = Callable[[Path, Settings, Callable[[], datetime]], Aws]


def run() -> None:
    """Leaves at once. Python would wait for calls that are on their way to AWS, up to a minute."""
    code = main()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)


def main(argv: Sequence[str] | None = None, open_aws: OpenAws = LiveAws) -> int:
    options = parse_args(argv)
    try:
        folder = data_folder(options.data)
        store = open_store(folder, now())
    except UserProblem as problem:
        return _sorry(problem)
    try:
        return serve(store, folder, options, open_aws)
    except UserProblem as problem:
        return _sorry(problem)
    finally:
        store.close()


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        "cloudsentinel", description="Finds real attack paths in an AWS account. It only reads."
    )
    parser.add_argument("--data", type=Path, metavar="FOLDER", help="where everything is saved")
    parser.add_argument("--port", type=_port, metavar="N", help="8750, or the next free one")
    parser.add_argument("--dev", action="store_true", help="for working on the page: the link goes to Vite")
    parser.add_argument("--no-browser", action="store_true", help="only print the link")
    parser.add_argument("--version", action="version", version=version("cloudsentinel"))
    return parser.parse_args(argv)


def serve(store: Store, folder: Path, options: argparse.Namespace, open_aws: OpenAws) -> int:
    listening = take_port(PORTS.start if options.dev and options.port is None else options.port)
    port = listening.getsockname()[1]
    store.listens_on(port)
    settings, log = Settings(), Log(folder, now)
    log.catch_others()
    door = Door(port, now, VITE if options.dev else None)
    aws = open_aws(folder, settings, now)
    runner = Runner(store, aws, settings, now, log)
    pages = Path(__file__).with_name("web_dist")
    app = build_app(Context(store, aws, runner, door, settings, now, log, pages))

    link = door.new_link()
    can_press_enter = sys.stdin is not None and sys.stdin.isatty()
    more = "Press Enter for a new one, Ctrl+C to stop." if can_press_enter else "For a new one, start again."
    print(f"CloudSentinel {version('cloudsentinel')}\nOpen {link}\nThe link works once. {more}", flush=True)
    if can_press_enter:
        threading.Thread(target=wait_for_enter, args=(door,), daemon=True).start()
    if not options.no_browser:
        threading.Thread(target=open_browser, args=(link, folder), daemon=True).start()

    config = uvicorn.Config(
        app,
        access_log=False,
        server_header=False,
        proxy_headers=False,
        log_config=None,
        lifespan="off",
        ws="none",
        timeout_graceful_shutdown=2,
    )
    try:
        Server(config, runner).run(sockets=[listening])
    except KeyboardInterrupt:  # pressed before uvicorn listens to it
        pass
    finally:
        listening.close()
        (folder / LINK_FILE).unlink(missing_ok=True)
        runner.close()
        runner.wait(SCAN_MAY_FINISH)
    print("Stopped.", flush=True)
    return 0


class Server(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, runner: Runner) -> None:
        super().__init__(config)
        self._runner = runner

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        self._runner.close()  # live streams would keep the server from ending
        super().handle_exit(sig, frame)
        self._captured_signals.clear()  # uvicorn would send them again at the end, before the scan is saved


def take_port(wanted: int | None) -> socket.socket:
    """We keep it from here on, so nobody can take it between looking and starting."""
    for port in PORTS if wanted is None else [wanted]:
        if _somebody_answers(port):
            continue
        listening = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listening.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # or a restart waits for a minute
        try:
            listening.bind((HERE, port))
            listening.listen()
        except OSError:
            listening.close()
            continue
        return listening
    if wanted is None:
        raise UserProblem(
            "port_taken",
            f"The ports {PORTS.start} to {PORTS.stop - 1} are all in use.",
            "Choose another one with --port N.",
        )
    raise UserProblem(
        "port_taken",
        f"Port {wanted} is in use, or this user may not open it.",
        "Choose another one with --port N.",
    )


def _somebody_answers(port: int) -> bool:
    """Another program may listen on this port for all addresses. Ours would open beside it, and confuse everybody."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.3)
        return probe.connect_ex((HERE, port)) == 0


def open_browser(link: str, folder: Path) -> bool:
    """Through a private file that leads to the link. On a command line, other users of this computer could read it."""
    file = folder / LINK_FILE
    file.unlink(missing_ok=True)
    with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(f'<!doctype html><meta http-equiv="refresh" content="0; url={escape(link)}">')
    timer = threading.Timer(LINK_FILE_STAYS, file.unlink, kwargs={"missing_ok": True})
    timer.daemon = True
    timer.start()
    try:
        opened = webbrowser.open(file.as_uri())
    except webbrowser.Error:
        opened = False
    if not opened:
        print("The browser didn't open by itself. Open the link above.", flush=True)
    return opened


def wait_for_enter(door: Door) -> None:
    for _ in sys.stdin:
        print(f"Open {door.new_link()}", flush=True)


def now() -> datetime:
    return datetime.now(UTC)


def _port(text: str) -> int:
    if not text.isdigit() or not 1024 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError("a port is a number from 1024 to 65535")
    return int(text)


def _sorry(problem: UserProblem) -> int:
    print(f"{problem.what}\n{problem.do}", file=sys.stderr, flush=True)
    return 1


if __name__ == "__main__":
    run()
