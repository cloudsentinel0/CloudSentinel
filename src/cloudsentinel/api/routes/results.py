"""One finished result: the overview, a page for each server and each path, and the marks."""

from fastapi import APIRouter
from pydantic import AwareDatetime

from cloudsentinel.api.context import Context
from cloudsentinel.api.runner import not_found
from cloudsentinel.api.schemas import (
    GroupLine,
    MarkIn,
    MarkOut,
    PathLine,
    PathPage,
    PathSeen,
    ResultView,
    ServerLine,
    ServerPage,
)
from cloudsentinel.engine.group import groups
from cloudsentinel.engine.result import MarkKind, Path, Result, ServerView
from cloudsentinel.errors import UserProblem
from cloudsentinel.outcome import mark, unmark
from cloudsentinel.store.marks import Mark
from cloudsentinel.store.results import history, last_result, last_results


def inside(context: Context) -> APIRouter:
    routes = APIRouter(prefix="/accounts/{account}")
    store = context.store

    @routes.get("/result")
    def result(account: str, region: str, as_of: AwareDatetime | None = None) -> ResultView:
        found = last_result(store, account, region, as_of)
        if found is None:
            raise nothing_scanned()
        return in_short(found)

    @routes.get("/servers/{server}")
    def server(account: str, server: str, region: str | None = None) -> ServerPage:
        for found in last_results(store, account):
            for one in found.servers:
                if _id(one.thing.id) == server and region in (None, found.region):
                    return _server_page(found, one)
        raise not_found()

    @routes.get("/paths/{path_key}")
    def path(account: str, path_key: str) -> PathPage:
        """A path that is gone still answers."""
        seen = history(store, account, path_key)
        if not seen:
            raise not_found()
        last = seen[0]
        now = last_result(store, account, last.region)
        gone = now is None or now.scan_id != last.scan
        return PathPage(
            path_key=path_key,
            region=last.region,
            as_of=now.as_of if now else last.as_of,
            paths=[s.path for s in seen if s.scan == last.scan],
            gone=f"The newest result doesn't show it any more. It was last seen on {last.as_of:%-d %B %Y}."
            if gone
            else None,
            marks=[m for m in now.marks if m.subject == path_key] if now else [],
            history=[
                PathSeen(
                    scan=s.scan,
                    region=s.region,
                    as_of=s.as_of,
                    status=s.path.status,
                    severity=s.path.severity.level,
                )
                for s in {s.scan: s for s in reversed(seen)}.values()
            ][::-1],
        )

    @routes.put("/marks")
    def set_one(account: str, body: MarkIn) -> MarkOut:
        """Works the last result out again from what is saved. It calls no AWS."""
        told = Mark(body.subject, body.kind, "", body.note, context.clock())
        return MarkOut(result_changed=mark(store, context.settings, account, told))

    @routes.delete("/marks")
    def remove_one(account: str, subject: str, kind: MarkKind) -> MarkOut:
        changed = unmark(store, context.settings, account, subject, kind, context.clock())
        return MarkOut(result_changed=changed)

    return routes


def nothing_scanned() -> UserProblem:
    return UserProblem("no_result", "Nothing was scanned here yet.", "Start a scan.")


def in_short(found: Result) -> ResultView:
    return ResultView(
        account=found.account,
        region=found.region,
        service=found.service,
        scan_id=found.scan_id,
        as_of=found.as_of,
        complete=found.complete,
        notices=found.notices,
        servers=[_server_line(s) for s in found.servers],
        paths=[_path_line(p) for p in found.paths],
        groups=[GroupLine(title=g.title, paths=list(g.paths)) for g in groups(found.paths)],
        buckets=found.buckets,
        identities=found.identities,
        findings=found.findings,
        open_ends=found.open_ends,
        marks=found.marks,
        comparison=found.comparison,
    )


def _server_line(one: ServerView) -> ServerLine:
    return ServerLine(
        id=_id(one.thing.id),
        thing=one.thing,
        running=one.running,
        state=one.state,
        title=one.title,
        say=one.say,
        paths=one.paths,
        findings=one.findings,
        next=one.next,
    )


def _path_line(one: Path) -> PathLine:
    return PathLine(
        path_key=one.path_key,
        variant_key=one.variant_key,
        title=one.title,
        start=one.start,
        target=one.target,
        status=one.status,
        severity=one.severity.level,
        steps=len(one.steps),
        assumptions=len(one.assumptions),
        through_server=one.through_server and _id(one.through_server),
        change=one.change,
        accepted=one.accepted,
    )


def _server_page(found: Result, one: ServerView) -> ServerPage:
    return ServerPage(
        region=found.region,
        as_of=found.as_of,
        server=one,
        paths=[p for p in found.paths if p.path_key in one.paths],
        findings=[f for f in found.findings if f.key in one.findings],
    )


def _id(arn: str) -> str:
    """An ARN has a slash in it and doesn't fit into an address."""
    return arn.rpartition("/")[2]
