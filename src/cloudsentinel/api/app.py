"""Puts the API together: the door, the routes, one shape for every error, and the built page."""

from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException

from cloudsentinel.api.context import Context
from cloudsentinel.api.routes import accounts, export, replies, results, scans, session
from cloudsentinel.api.runner import not_found
from cloudsentinel.api.shell import Shell
from cloudsentinel.errors import Problem, UserProblem

EVERY_METHOD = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
OTHERWISE = 409  # the sign-in problems, "scan_running", "result_changed"
STATUS = {
    "bad_input": 400,
    "locked": 401,
    "used_link": 401,
    "wrong_address": 403,
    "not_found": 404,
    "no_result": 404,
    "offline": 502,
    "disk_full": 507,
}
NOT_BUILT = """CloudSentinel is running, but its pages aren't built yet.

Run `npm run build` in web/, or start with --dev.
"""


def build_app(context: Context) -> Shell:
    app = build_routes(context)
    add_page(app, context)
    return Shell(app, context.log)


def build_routes(context: Context) -> FastAPI:
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, redirect_slashes=False)
    app.include_router(session.outside(context), prefix="/api", responses={"default": {"model": Problem}})

    # The check sits here and not on single routes, so a new route can't forget it.
    guarded = APIRouter(
        prefix="/api", dependencies=[Depends(context.door)], responses={"default": {"model": Problem}}
    )
    guarded.include_router(session.inside(context))
    guarded.include_router(scans.inside(context))
    for part in (accounts, results, replies, export):
        guarded.include_router(part.inside(context))

    @guarded.api_route("/{rest:path}", methods=EVERY_METHOD, include_in_schema=False)
    def nothing_here(rest: str) -> None:
        raise not_found()

    app.include_router(guarded)
    _one_shape_for_errors(app, context)
    return app


def _one_shape_for_errors(app: FastAPI, context: Context) -> None:
    @app.exception_handler(UserProblem)
    async def solvable(_: Request, error: UserProblem) -> Response:
        return _answer(STATUS.get(error.code, OTHERWISE), Problem.of(error))

    @app.exception_handler(RequestValidationError)
    async def wrong_input(_: Request, error: RequestValidationError) -> Response:
        """FastAPI would repeat what was sent. We only name the field."""
        fields = {
            str(e["loc"][-1]) for e in error.errors() if len(e["loc"]) > 1 and isinstance(e["loc"][-1], str)
        }
        what = f"Missing or wrong: {', '.join(sorted(fields))}." if fields else "That can't be read."
        return _answer(400, Problem(code="bad_input", what=what, do="Check it and try again."))

    @app.exception_handler(HTTPException)
    async def from_fastapi(_: Request, error: HTTPException) -> Response:
        if error.status_code == 204:
            return Response(status_code=204)
        return _answer(404, Problem.of(not_found()))

    @app.exception_handler(Exception)
    async def ours(_: Request, error: Exception) -> Response:
        return _answer(500, Problem.bug(context.log.bug(error)))


def _answer(status: int, problem: Problem) -> Response:
    return JSONResponse(problem.model_dump(), status)


def add_page(app: FastAPI, context: Context) -> None:
    """Every address outside /api gives the page, so a reload on /servers/i-0a1b works. It is never a file name."""
    door, index = context.door, context.pages / "index.html"
    if (context.pages / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=context.pages / "assets"))

    @app.get("/{rest:path}", include_in_schema=False)
    def page(request: Request, rest: str) -> Response:
        door.check_host(request)
        if request.headers["host"] == f"localhost:{door.port}":  # the cookie belongs to the other name
            return RedirectResponse(door.address + request.url.path)
        return _file(index)


def _file(index: Path) -> Response:
    return FileResponse(index) if index.is_file() else PlainTextResponse(NOT_BUILT, 503)
