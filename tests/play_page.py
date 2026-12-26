"""Starts the app for the browser tests in web/: the real server and the built page, on a saved account. Never AWS.

Each test asks for an app of its own: POST /apps gives its port and link. Then /apps/PORT/link, /stop, /start and /go.
What should be different in the account comes along as JSON, see `Different`.
"""

import json
import socket
import tempfile
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TypedDict

import uvicorn
from scans import Ticking, refused
from served import SOON, SavedAws, Served

import cloudsentinel.scan
from cloudsentinel.aws.session import Profile
from cloudsentinel.collect.catalogue import call
from cloudsentinel.errors import UserProblem
from cloudsentinel.store.db import open_store

ASK_HERE = 48790  # far from the ports of the app and of most programs
PAGES = Path(cloudsentinel.scan.__file__).with_name("web_dist")


class Different(TypedDict, total=False):
    hold: int  # the scan stands still after so many calls, until /go
    profiles: list[str]
    regions: None  # this sign-in may not list them
    trouble: str  # what is wrong with the sign-in: "signed_out" or "root_user"
    refuse: list[str]  # calls that AWS refuses: "s3:GetBucketPolicy"


TROUBLE = {
    "signed_out": UserProblem(
        "signed_out",
        "The sign-in for lab has ended.",
        "Sign in again in the terminal.",
        "aws sso login --profile lab",
    ),
    "root_user": UserProblem(
        "root_user",
        "This is the root user, which can do everything in the account.",
        "Please use a read-only role. 'Set up read access' shows how to make one.",
    ),
}


class App:
    def __init__(self, folder: Path, different: Different) -> None:
        self.different = different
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
        self.change(self.served.aws)
        config = uvicorn.Config(
            self.served.app, log_config=None, lifespan="off", ws="none", timeout_graceful_shutdown=1
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [listening]}, daemon=True)
        self.thread.start()

    def change(self, aws: SavedAws) -> None:
        aws.hold_after = self.different.get("hold")
        if "regions" in self.different:
            aws.regions = None
        if refuse := self.different.get("refuse"):
            aws.replies = [
                refused(r.ask) if f"{r.ask.service}:{r.ask.operation}" in refuse else r for r in aws.replies
            ]
            if (
                "iam:GetAccountAuthorizationDetails" in refuse
            ):  # then the scan asks for the server's role alone
                one = next(r for r in aws.replies if r.ask.operation == "DescribeInstances").content
                profile = one["Reservations"][0]["Instances"][0]["IamInstanceProfile"]["Arn"]  # type: ignore[index]
                name = profile.rpartition("/")[2]
                aws.replies.append(
                    refused(call("iam", "GetInstanceProfile").ask("us-east-1", InstanceProfileName=name))
                )
        if "profiles" in self.different:
            names = self.different["profiles"]
            aws.profiles = lambda: [Profile(name, "sso", None) for name in names]  # type: ignore[method-assign]
        if trouble := self.different.get("trouble"):
            aws.trouble = TROUBLE[trouble]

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
                    different = json.loads(
                        self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}"
                    )
                    app = App(Path(tempfile.mkdtemp(dir=folder)), different)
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
                case ["apps", port, "go"]:
                    apps[int(port)].served.aws.go.set()
                    self.say({})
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
