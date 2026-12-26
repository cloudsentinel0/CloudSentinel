"""The local API's front door, as small as it can be. Only this machine, only our own page, no AWS keys through HTTP.
1. The server listens on 127.0.0.1 and prints a link with a one-time code after the #. Browsers never send that part to any server.
2. The page swaps the code for a cookie that scripts cannot read. The code then stops working.
3. Every call checks Host (stops DNS rebinding), Origin on changes (stops other sites) and the cookie."""
import asyncio, hmac, secrets
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.sse import EventSourceResponse, ServerSentEvent
from pydantic import BaseModel


class Gate:
    def __init__(self, port: int, dev_port: int | None = None):
        self.hosts = {f"{h}:{p}" for h in ("127.0.0.1", "localhost") for p in (port, dev_port) if p}
        self.code, self.session = secrets.token_urlsafe(32), None

    def check_origin(self, r: Request):
        if r.headers.get("host") not in self.hosts:
            raise HTTPException(403, "wrong host")
        origin = r.headers.get("origin")
        if r.method not in ("GET", "HEAD") and (origin is None or origin.split("://")[-1] not in self.hosts):
            raise HTTPException(403, "wrong origin")

    def __call__(self, r: Request):
        self.check_origin(r)
        if not (self.session and hmac.compare_digest(r.cookies.get("cs_session", ""), self.session)):
            raise HTTPException(401, "open the link from the terminal again")


class Code(BaseModel):
    code: str


def build(gate: Gate) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/api/session", status_code=204)
    def session(body: Code, r: Request, out: Response):
        gate.check_origin(r)
        if gate.code is None or not hmac.compare_digest(body.code, gate.code):
            raise HTTPException(401, "this link was already used")
        gate.code, gate.session = None, secrets.token_urlsafe(32)
        out.set_cookie("cs_session", gate.session, httponly=True, samesite="strict", path="/api")

    @app.get("/api/ping", dependencies=[Depends(gate)])
    def ping():
        return {"ok": True}

    @app.get("/api/scans/{scan}/events", response_class=EventSourceResponse, dependencies=[Depends(gate)])
    async def events(scan: str, r: Request):
        last = int(r.headers.get("last-event-id", "-1"))
        for i in range(last + 1, 3):                      # real code reads the saved events, so a reload loses nothing
            yield ServerSentEvent(data={"n": i, "scan": scan}, event="progress", id=str(i))
            await asyncio.sleep(0)
    return app
