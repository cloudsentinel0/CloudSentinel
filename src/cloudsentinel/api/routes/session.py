"""Connect: the page swaps its code for a cookie, then asks which sign-ins there are and what one of them is."""

from fastapi import APIRouter, Request, Response

from cloudsentinel.api.context import Context
from cloudsentinel.api.schemas import (
    SERVICES,
    CheckIn,
    CheckOut,
    CodeIn,
    ProfileLine,
    RegionLine,
    ServiceLine,
)
from cloudsentinel.ids import split_account_id
from cloudsentinel.scan import READY


def outside(context: Context) -> APIRouter:
    """The only route without a cookie. It checks the address itself."""
    routes = APIRouter()
    door = context.door

    @routes.post("/session", status_code=204)
    def session(body: CodeIn, request: Request, response: Response) -> None:
        door.check_address(request)
        response.set_cookie(
            door.cookie, door.enter(body.code), httponly=True, samesite="strict", path="/api"
        )  # not "secure": there is no HTTPS on 127.0.0.1

    return routes


def inside(context: Context) -> APIRouter:
    routes = APIRouter()

    @routes.get("/profiles")
    def profiles() -> list[ProfileLine]:
        return [ProfileLine(name=p.name, kind=p.kind, region=p.region) for p in context.aws.profiles()]

    @routes.post("/check")
    def check(body: CheckIn) -> CheckOut:
        """Two calls to AWS. Nothing is saved."""
        caller, regions = context.aws.look(body.profile)
        before = context.runner.lines(caller.account)
        return CheckOut(
            account=caller.account,
            number=split_account_id(caller.account)[1],
            name=body.profile,
            who=f"{caller.kind}/{caller.name}",
            kind=caller.kind,
            hint=caller.hint,
            region=body.region,
            regions=None if regions is None else [RegionLine(name=r.name, on=r.on) for r in regions],
            services=[ServiceLine(id=one, ready=one in READY) for one in SERVICES],
            last_scan=before[0] if before else None,
        )

    return routes
