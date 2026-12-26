"""From everything that was found to the one finished result. The same input always gives the same bytes."""

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from cloudsentinel.account.coverage import coverage
from cloudsentinel.account.picture import Picture
from cloudsentinel.account.servers import servers
from cloudsentinel.analyse import Analysis, analyse, steps
from cloudsentinel.answers import Missing, Unread
from cloudsentinel.engine import result
from cloudsentinel.engine.keys import finding_key
from cloudsentinel.engine.result import MarkKind
from cloudsentinel.engine.severity import LEVELS
from cloudsentinel.knowledge.findings import About, Seen, findings
from cloudsentinel.knowledge.questions.network import SWITCHED_OFF
from cloudsentinel.knowledge.targets import fingerprint
from cloudsentinel.network.ways import NOT_BUILT
from cloudsentinel.settings import Settings

from . import accepted
from .checks import Checks
from .gaps import Answered, Gaps, Source
from .notices import Facts, HowItEnded, notices
from .paths import Paths
from .servers import Servers
from .things import Things
from .words import first_big, many

ENGINE = "1"  # goes up when the engine itself finds other things in the same account
OF_THE_RESULT = {  # calls that no path rests on
    "s3:GetBucketTagging": "We may rate something lower than it deserves.",
    "s3:GetBucketPolicyStatus": "We couldn't compare our own answer with AWS's.",
    "ec2:DescribeRegions": "We can't list the regions that we didn't look at.",
}


class Mark(accepted.Mark, Protocol):
    @property
    def subject(self) -> str: ...
    @property
    def kind(self) -> MarkKind: ...


@dataclass(frozen=True, slots=True)
class Given:
    """Everything that isn't in the replies themselves."""

    account: str
    region: str
    service: str
    scan_id: str
    as_of: datetime
    ended: HowItEnded
    app: str  # version
    answers: Sequence[Answered]  # what this scan asked, and what came of it
    sources: Mapping[str, Source]  # call -> the reply that counts
    marks: Sequence[Mark] = ()
    began: datetime | None = None  # what was read before it comes from an earlier scan
    scanned: Mapping[str, int] | None = None  # region -> servers that the last scan there saw


def conclude(picture: Picture[Any], given: Given, settings: Settings) -> result.Result:
    marks = {(m.subject, m.kind): m for m in given.marks}
    websites = [subject for subject, kind in marks if kind == "website"]
    found = analyse(picture, account=given.account, settings=settings, rules=steps().rules, websites=websites)
    things, gaps = Things(found.look), Gaps(given.answers, given.sources)
    checks = Checks(things, gaps)
    ages = {ask: source.read_at for ask, source in given.sources.items()}
    paths = Paths(found, checks, lambda subject, kind: (subject, kind) in marks, ages)
    made = _accept_paths(paths, paths.all(), marks)
    worth_fixing = _findings(found, paths, made, checks, marks)
    scanned = given.scanned or {}
    machines = Servers(
        found,
        paths,
        made,
        worth_fixing,
        now=given.as_of,
        looked_at=frozenset({given.region, *scanned}),
    )
    views = machines.all()
    facts = _how_old(picture, given, scanned)
    ends = _open_ends(found, gaps)
    return result.Result(
        account=given.account,
        region=given.region,
        service=given.service,
        scan_id=given.scan_id,
        as_of=given.as_of,
        complete=given.ended.whole,
        notices=list(notices(found, given.ended, facts, gaps, things)),
        servers=views,
        paths=made,
        findings=worth_fixing,
        open_ends=ends,
        marks=[_mark(m, things, made, worth_fixing) for _, m in sorted(marks.items())],
        comparison=None,
        coverage=_coverage(found, given, machines, gaps),
        versions=result.Versions(
            app=given.app, engine=ENGINE, rules=fingerprint(), settings=settings.fingerprint()
        ),
    )


def _how_old(picture: Picture[Any], given: Given, scanned: Mapping[str, int]) -> Facts:
    old = tuple(picture.old(picture.used))
    refused = {str(o.ask) for o in old if o.refused}
    earlier = [
        source.read_at
        for ask in map(str, picture.used)
        if given.began and ask not in refused and (source := given.sources.get(ask))
        if source.read_at < given.began
    ]
    return Facts(old, min(earlier, default=None), scanned)


# ---- what the person said yes to


def _accept_paths(
    paths: Paths, made: list[result.Path], marks: Mapping[tuple[str, MarkKind], Mark]
) -> list[result.Path]:
    alike: dict[str, list[result.Path]] = defaultdict(list)
    for path in made:
        alike[path.path_key].append(path)
    said = {}
    for key, some in alike.items():
        if mark := marks.get((key, "accepted")):
            doors = {
                s.target.id: paths.doors(s.target.id).views() for p in some for s in p.steps if _enters(s)
            }
            said[key] = accepted.judge(mark, accepted.of_path(some, doors))
    return [p.model_copy(update={"accepted": said.get(p.path_key)}) for p in made]


def _enters(step: result.Step) -> bool:
    return step.gives == "runs_code"


# ---- findings


def _findings(
    found: Analysis,
    paths: Paths,
    made: Iterable[result.Path],
    checks: Checks,
    marks: Mapping[tuple[str, MarkKind], Mark],
) -> list[result.Finding]:
    every = Servers(found, paths, (), (), now=datetime.min, looked_at=frozenset())
    listed = servers(found.look.picture, found.look.account)
    machines = [] if type(listed) is Unread else [a for a, s in listed.items() if s.state not in SWITCHED_OFF]
    inside = {a: every.inside(a) for (a,) in found.look.all("server").rows}
    about = About(
        on_a_path=frozenset(s.target.id for p in made for s in p.steps if _enters(s)),
        way_in=frozenset(a for a in machines if every.way_in(a)),
        something_behind=frozenset(a for a, i in inside.items() if i.goals),
    )
    shown = [_finding(one, checks, marks) for one in findings(found.look, about)]
    return sorted(shown, key=lambda f: (LEVELS.index(f.severity.level), f.kind, f.thing.name, f.key))


def _finding(one: Seen, checks: Checks, marks: Mapping[tuple[str, MarkKind], Mark]) -> result.Finding:
    thing = checks.things(one.thing)
    args = ("internet", one.thing) if one.question == "reaches" else (one.thing,)
    made = result.Finding(
        key=finding_key(one.kind, thing.stable_id),
        kind=one.kind,
        thing=thing,
        title=one.title,
        say=one.say,
        severity=result.Severity(level=one.level, likelihood="", impact="", reasons=[one.reason]),
        checks=[checks.make(one.question, args, one.answer)],
        fixes=[],
        change="first",
        accepted=None,
    )
    if mark := marks.get((made.key, "accepted")):
        return made.model_copy(update={"accepted": accepted.judge(mark, accepted.of_finding(made))})
    return made


# ---- what we couldn't see


def _lost(found: Analysis) -> dict[Missing, None]:
    stops = (*found.outside.open_ends, *found.inside.open_ends)
    return dict.fromkeys(m for s in stops for m in s.answer.missing if m.scope != "account")


def _open_ends(found: Analysis, gaps: Gaps) -> list[result.OpenEnd]:
    """300 buckets that need the same permission are one line."""
    alike: dict[tuple[str, str], list[Missing]] = defaultdict(list)
    for missing in _lost(found):
        why = gaps.about(missing)
        alike[why.call, why.cause].append(missing)
    made = []
    for (_, cause), some in sorted(alike.items()):
        names = sorted({m.what for m in some})
        more = f" and {many(len(names) - 1, 'more', 'more')}" if len(names) > 1 else ""
        where = first_big(names[0]) + more
        made.append(result.OpenEnd(where=where, cause=cause, permission=gaps.about(some[0]).permission))
    return made


def _coverage(found: Analysis, given: Given, machines: Servers, gaps: Gaps) -> result.Coverage:
    unsure: dict[str, set[int]] = defaultdict(set)  # call -> paths that are only possible because of it
    for n, way in enumerate(found.ways):
        for missing in way.status.gaps:
            unsure[gaps.about(missing).call].add(n)
    blind = {gaps.about(m).call for m in _lost(found)}
    every = (*found.outside.steps, *found.inside.steps)
    everywhere = {gaps.about(m).call for s in every for m in s.missing if m.scope == "account"}

    def means(call: str) -> str:
        if n := len(unsure.get(call, ())):
            return f"{many(n, 'path is', 'paths are').capitalize()} only possible because of this."
        if call in blind:
            return "There may be ways that we don't see."
        if call in everywhere:
            return "Something may block these steps for the whole account, and we can't tell."
        return OF_THE_RESULT.get(call, "Nothing that we show depends on it.")

    regions = found.look.picture.rows("ec2", "DescribeRegions")
    on = [] if type(regions) is Unread else [r["RegionName"] for r in regions if _is_on(r)]
    named = {s for (arn,) in found.look.all("server").rows for s in machines.inside(arn).beyond.services}
    return coverage(given.answers, means).model_copy(
        update={
            "regions_not_looked": sorted(set(on) - {given.region, *(given.scanned or {})}),
            "services_not_covered": [*sorted(named), *NOT_BUILT],
        }
    )


def _is_on(region: Mapping[str, str]) -> bool:
    return region.get("OptInStatus") != "not-opted-in"


def _mark(
    mark: Mark, things: Things, paths: Iterable[result.Path], seen: Iterable[result.Finding]
) -> result.MarkView:
    names = {p.path_key: p.title for p in paths} | {f.key: f.title for f in seen}
    name = names.get(mark.subject) or (
        things(mark.subject).name if mark.subject.startswith("arn:") else "No longer there"
    )
    return result.MarkView(
        subject=mark.subject, kind=mark.kind, name=name, note=mark.note, created_at=mark.created_at
    )
