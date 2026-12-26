"""Who may talk to us? Only our own page, in the browser that opened the link from the terminal."""

import hmac
import secrets
import threading
from collections.abc import Callable
from datetime import datetime, timedelta

from starlette.requests import Request

from cloudsentinel.errors import UserProblem

CODE_LASTS = timedelta(minutes=10)
READS = {"GET", "HEAD"}


class Door:
    def __init__(self, port: int, clock: Callable[[], datetime], dev_port: int | None = None) -> None:
        """`dev_port`: where Vite serves the page while somebody works on it."""
        self.port = port
        self.dev_port = dev_port
        self.cookie = (
            f"cs_session_{port}"  # cookies don't know ports, so two apps would overwrite each other's
        )
        self._hosts = {f"{h}:{p}" for h in ("127.0.0.1", "localhost") for p in (port, dev_port) if p}
        self._origins = {f"http://{host}" for host in self._hosts}
        self._clock = clock
        self._lock = threading.Lock()
        self._code: str | None = None
        self._code_ends = clock()
        self._session: str | None = None

    @property
    def address(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def new_link(self) -> str:
        """The code stands after the #, which browsers never send to any server. The last code stops working."""
        with self._lock:
            self._code = secrets.token_urlsafe(32)
            self._code_ends = self._clock() + CODE_LASTS
            return f"http://127.0.0.1:{self.dev_port or self.port}/#code={self._code}"

    def enter(self, code: str) -> str:
        """Swaps the code for the value of the cookie. From then on an older cookie is worth nothing."""
        with self._lock:
            right = self._code is not None and hmac.compare_digest(code.encode(), self._code.encode())
            if not right or self._clock() >= self._code_ends:
                raise UserProblem(
                    "used_link",
                    "This link was already used, or it is too old.",
                    "Press Enter in the terminal where CloudSentinel runs, and open the new link.",
                )
            self._code = None
            self._session = secrets.token_urlsafe(32)
            return self._session

    def check_host(self, request: Request) -> None:
        """A website can point its own name at this computer. The browser then still sends that name."""
        if request.headers.getlist("host") not in [[host] for host in self._hosts]:
            raise _wrong_address()

    def check_address(self, request: Request) -> None:
        """Is it our own page that asks? Other sites in the same browser can send requests here, too."""
        self.check_host(request)
        origin = request.headers.get("origin")
        if origin not in self._origins and not (origin is None and request.method in READS):
            raise _wrong_address()
        if request.headers.get("sec-fetch-site", "none") not in {"same-origin", "none"}:
            raise _wrong_address()

    def __call__(self, request: Request) -> None:
        self.check_address(request)
        shown = request.cookies.get(self.cookie, "")
        if self._session is None or not hmac.compare_digest(shown.encode(), self._session.encode()):
            raise UserProblem(
                "locked",
                "This page isn't connected to CloudSentinel.",
                "Press Enter in the terminal where it runs, and open the new link.",
            )


def _wrong_address() -> UserProblem:
    return UserProblem(
        "wrong_address",
        "This request didn't come from the page of CloudSentinel.",
        "Open the link from the terminal.",
    )
