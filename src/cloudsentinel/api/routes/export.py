"""One result as a file: JSON for programs, Markdown for people."""

import json
import re
from collections.abc import Iterator
from typing import Literal

from fastapi import APIRouter, Response

from cloudsentinel.api.context import Context
from cloudsentinel.api.routes.results import nothing_scanned
from cloudsentinel.engine.result import Path, Result
from cloudsentinel.ids import split_account_id
from cloudsentinel.store.results import last_result

Format = Literal["json", "md"]
KINDS = {"json": "application/json", "md": "text/markdown; charset=utf-8"}
_SIGNS = re.compile(r"([\\`*_{}\[\]()#|~])")
_AT_THE_START = re.compile(r"^(\d*)([-+>=:.)])")  # would begin a list, a quote or a line
APART = "\u200b"  # takes no room, but a program no longer sees one word


def inside(context: Context) -> APIRouter:
    routes = APIRouter()

    @routes.get("/accounts/{account}/export", response_class=Response)
    def export(account: str, region: str, format: Format = "json") -> Response:
        found = last_result(context.store, account, region)
        if found is None:
            raise nothing_scanned()
        text = as_json(found) if format == "json" else as_markdown(found)
        name = f"cloudsentinel-{_number(found)}-{found.region}-{found.as_of:%Y%m%d}.{format}"
        return Response(
            text, media_type=KINDS[format], headers={"content-disposition": f'attachment; filename="{name}"'}
        )

    return routes


def _number(found: Result) -> str:
    return split_account_id(found.account)[1]


def _warning(found: Result) -> str:
    return f"This file shows ways into account {_number(found)}. Keep it as safe as a password."


def as_json(found: Result) -> str:
    """The whole result. `Result.model_validate_json` reads it back."""
    whole = {"warning": _warning(found), **found.model_dump(mode="json")}
    return json.dumps(whole, indent=1, ensure_ascii=False) + "\n"


def as_markdown(found: Result) -> str:
    return "\n".join(_lines(found)) + "\n"


def _lines(found: Result) -> Iterator[str]:
    yield f"**{_warning(found)}**"
    yield ""
    yield f"# Account {_number(found)}, {plain(found.region)}"
    yield ""
    yield f"As of {found.as_of:%Y-%m-%d %H:%M} UTC, scan {plain(found.scan_id)}."
    for notice in found.notices:
        yield f"- {plain(notice.text)} {plain(notice.settle_by)}"
    yield from ("", "## Paths", "")
    if not found.paths:
        yield "None found. That is not a promise: look at what we couldn't read."
    for path in found.paths:
        yield from _path(path)
    if found.servers:
        yield from ("", "## Servers", "")
        for server in found.servers:
            yield f"- {plain(server.thing.name)}: {plain(server.title)}. {plain(server.say)}"
    if found.findings:
        yield from ("", "## Worth fixing", "")
        for one in found.findings:
            yield f"- {plain(one.thing.name)}, {one.severity.level}: {plain(one.title)}. {plain(one.say)}"
    yield from ("", "## What we couldn't read", "")
    for gap in found.coverage.not_read:
        yield f"- {plain(gap.what)}: {plain(gap.cause)} {plain(gap.means)}".rstrip()
    if not found.coverage.not_read:
        yield "Every call was answered."
    if found.coverage.services_not_covered:
        yield f"- Not looked at yet: {plain(', '.join(found.coverage.services_not_covered))}"
    if found.coverage.regions_not_looked:
        yield f"- Regions not looked at: {plain(', '.join(found.coverage.regions_not_looked))}"
    yield ""
    made = found.versions
    yield f"CloudSentinel {plain(made.app)}, engine {plain(made.engine)}, rules {made.rules[:12]}"


def _path(path: Path) -> Iterator[str]:
    yield f"### {plain(path.title)}"
    yield ""
    yield f"{path.severity.level.capitalize()}, {path.status}. {'. '.join(map(plain, path.severity.reasons))}."
    if path.accepted:
        until = "" if path.accepted.holds else f" {plain(path.accepted.say)}"
        yield f"Accepted on {path.accepted.on:%Y-%m-%d}: {plain(path.accepted.note) or 'no reason given'}.{until}"
    yield ""
    for n, step in enumerate(path.steps, 1):
        yield f"{n}. {plain(step.say)}"
        if step.assumes:
            yield f"   - Assumes: {plain(step.assumes)}"
        for check in step.checks:
            for proof in check.proofs:
                yield f"   - {plain(proof.text)}"
    for gap in path.unknowns:
        yield f"- Not known: {plain(gap.what)}. {plain(gap.settle_by)}"
    yield ""


def plain(text: str) -> str:
    """Names and tags hold whatever somebody wrote. Here they can't become a link, a picture, HTML or a mention."""
    one_line = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    apart = re.sub(r"(?i)(@|#|://|www(?=\.)|mailto)", lambda m: m[0][0] + APART + m[0][1:], one_line)
    signs = _SIGNS.sub(r"\\\1", apart.replace("&", "&amp;").replace("<", "&lt;"))
    return _AT_THE_START.sub(r"\1\\\2", signs)
