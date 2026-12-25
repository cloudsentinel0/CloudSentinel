"""Start a scan, stop it, watch it, and see the earlier ones."""

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from fastapi.sse import EventSourceResponse, ServerSentEvent

from cloudsentinel.api.context import Context
from cloudsentinel.api.events import EventLog
from cloudsentinel.api.schemas import ScanIn, ScanLine


def inside(context: Context) -> APIRouter:
    routes = APIRouter()
    runner = context.runner

    @routes.post("/scans", status_code=202)
    def start(body: ScanIn) -> ScanLine:
        return runner.start(body.profile, body.service, body.region)

    @routes.get("/scans")
    def all_scans(account: str | None = None) -> list[ScanLine]:
        return runner.lines(account)

    @routes.get("/scans/{scan}")
    def one(scan: str) -> ScanLine:
        return runner.line(scan)

    @routes.post("/scans/{scan}/stop", status_code=202)
    def stop(scan: str, response: Response) -> ScanLine:
        line, stopping = runner.stop(scan)
        if not stopping:
            response.status_code = 200
        return line

    def listen(scan: str, last_event_id: Annotated[str | None, Header()] = None) -> tuple[EventLog, int]:
        """The browser sends the last number when it connects again. After a reload it sends none."""
        text = last_event_id or ""
        events = runner.events(scan)
        after = events.go_on_after(int(text) if text.isascii() and text.isdigit() and len(text) < 10 else 0)
        if events.over(after):
            raise HTTPException(204)  # tells the browser to stop. A route that yields can't say this any more
        return events, after

    @routes.get("/scans/{scan}/events", response_class=EventSourceResponse)
    async def events(
        heard: Annotated[tuple[EventLog, int], Depends(listen)],
    ) -> AsyncIterator[ServerSentEvent]:
        log, after = heard
        async for event in log.follow(after):
            yield event

    return routes
