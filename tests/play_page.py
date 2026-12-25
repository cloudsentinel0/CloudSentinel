"""Starts the app for the browser tests in web/: the real server and the built page, on a saved account. Never AWS.

Each test asks for an app of its own: POST /apps gives its port and link. Then /apps/PORT/link, /stop and /start.
"""

import json
import socket
import tempfile
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import uvicorn
from scans import Ticking
from served import SOON, Served

import cloudsentinel.scan
from cloudsentinel.store.db import open_store

ASK_HERE = 48790  # far from the ports of the app and of most programs
PAGES = Path(cloudsentinel.scan.__file__).with_name("web_dist")


class App:
    def __init__(self, folder: Path) -> None:
        self.clock = Ticking(datetime(2026, 12, 25, 12, tzinfo=UTC))
        self.folder = folder
        self.port = 0
        self.start()

    def start(self) -> None:
        """Again on the same port, like a person who starts the program again."""
        listening = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listening.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listening.bind(("127.0.0.1", self.port))
        listening.listen()
        self.port = listening.getsockname()[1]
        self.store = open_store(self.folder, self.clock.now())
        self.served = Served(self.store, self.clock, PAGES, self.port)
        config = uvicorn.Config(
            self.served.app, log_config=None, lifespan="off", ws="none", timeout_graceful_shutdown=1
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [listening]}, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(SOON)
        self.served.close()
        self.store.close()

    def link(self) -> str:
        return self.served.door.new_link()


def answer_to(apps: dict[int, App], folder: Path) -> type[BaseHTTPRequestHandler]:
    class Asked(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.say({"apps": len(apps)})

        def do_POST(self) -> None:
            match self.path.strip("/").split("/"):
                case ["apps"]:
                    app = App(Path(tempfile.mkdtemp(dir=folder)))
                    apps[app.port] = app
                    self.say({"port": app.port, "link": app.link()})
                case ["apps", port, "link"]:
                    self.say({"link": apps[int(port)].link()})
                case ["apps", port, "stop"]:
                    apps[int(port)].stop()
                    self.say({})
                case ["apps", port, "start"]:
                    apps[int(port)].start()
                    self.say({"link": apps[int(port)].link()})
                case _:
                    self.send_error(404)

        def say(self, what: dict[str, object]) -> None:
            body = json.dumps(what).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    return Asked


if __name__ == "__main__":
    cloudsentinel.scan.LET_IT_SETTLE = 0
    with tempfile.TemporaryDirectory() as folder:
        ThreadingHTTPServer(("127.0.0.1", ASK_HERE), answer_to({}, Path(folder))).serve_forever()
