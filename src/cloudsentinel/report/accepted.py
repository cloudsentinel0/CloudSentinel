"""Paths and findings that the person said yes to. The yes was for what they saw then, not for what came later."""

import json
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Protocol

from cloudsentinel.engine.result import Accepted, DoorView, Finding, Path

from .words import day, some

Evidence = dict[str, list[str]]  # what it is about -> the facts, in words


class Mark(Protocol):
    @property
    def note(self) -> str: ...
    @property
    def value(self) -> str: ...
    @property
    def created_at(self) -> datetime: ...


def of_path(paths: Iterable[Path], doors: Mapping[str, Iterable[DoorView]]) -> Evidence:
    """Of all servers that go the same way together. IDs are left out: a replaced server is no news."""
    found: dict[str, set[str]] = {}
    for path in paths:
        found.setdefault("how sure we are", set()).add(f"it is {path.status}")
        for n, step in enumerate(path.steps, 1):
            for check in step.checks:
                facts = found.setdefault(f"{n} {check.question}", set())
                if check.question == "reaches":
                    facts |= {
                        f"{p.ports} from {p.sources}"
                        for door in doors.get(step.target.id, [])
                        if door.answer != "denied"
                        for p in (*door.ports, *door.maybe)
                    }
                elif check.question in ("can", "anyone_can"):
                    facts |= {p.text for p in check.proofs} | {f"unknown: {m.what}" for m in check.missing}
    return {about: sorted(facts) for about, facts in sorted(found.items()) if facts}


def of_finding(finding: Finding) -> Evidence:
    return {"what we see": [finding.say], "how bad it is": [f"the level is {finding.severity.level}"]}


def write(evidence: Evidence) -> str:
    """For the mark."""
    return json.dumps(evidence, sort_keys=True, ensure_ascii=False)


def judge(mark: Mark, now: Evidence) -> Accepted:
    then: Evidence = json.loads(mark.value) if mark.value else {}
    if then == now:
        return Accepted(on=mark.created_at, note=mark.note, holds=True, say="")
    before, after = ({fact for facts in e.values() for fact in facts} for e in (then, now))
    said = f"You accepted this on {day(mark.created_at)}. Since then"
    if new := sorted(after - before):
        said += f" new: {some(new)}."
    if gone := sorted(before - after):
        said += f"{' No' if new else ' no'} longer there: {some(gone)}."
    return Accepted(on=mark.created_at, note=mark.note, holds=False, say=said)
