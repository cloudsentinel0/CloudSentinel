"""Around the finished app: headers on every reply, no big bodies, and no details when something breaks.

Plain ASGI and not `add_middleware`: FastAPI answers a crash outside of that, without our headers.
"""

import time
from collections.abc import Callable

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from cloudsentinel.api.log import Log
from cloudsentinel.errors import Problem

MOST_BYTES = 64 * 1024
HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
        " font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
KEEP = "public, max-age=31536000, immutable"  # for files with a hash in their name


class Shell:
    def __init__(self, app: ASGIApp, log: Log, clock: Callable[[], float] = time.monotonic) -> None:
        self._app = app
        self._log = log
        self._clock = clock

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self._app(scope, receive, send)
        start = self._clock()
        status: int | None = None

        async def answer(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers.update(HEADERS)
                kept = scope["path"].startswith("/assets/") and status == 200
                headers["Cache-Control"] = KEEP if kept else "no-store"
            await send(message)

        try:
            if _too_big(scope):
                await _say(answer, 413, Problem(code="bad_input", what="That is too much.", do="Send less."))
            else:
                await self._app(scope, receive, answer)
        except Exception as error:
            ref = self._log.bug(error)
            if status is None:
                await _say(answer, 500, Problem.bug(ref))
        self._log.line(f"{scope['method']} {_pattern(scope)} {status} {(self._clock() - start) * 1000:.0f}ms")
        return None


def _too_big(scope: Scope) -> bool:
    """A body without a length could be endless, so it counts as too big."""
    headers = {name.lower(): value for name, value in scope["headers"]}
    if b"transfer-encoding" in headers:
        return True
    length = headers.get(b"content-length", b"0")
    return not length.isdigit() or int(length) > MOST_BYTES


def _pattern(scope: Scope) -> str:
    """ "/api/scans/{scan}" and never the address itself. Ours hold account numbers."""
    route = scope.get("route")
    if route is None:
        return "(no route)"
    return (
        f"/api{route.path}" if scope["path"].startswith("/api/") else str(route.path)
    )  # it knows its own part only


async def _say(send: Send, status: int, problem: Problem) -> None:
    body = problem.model_dump_json().encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
