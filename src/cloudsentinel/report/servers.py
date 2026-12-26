"""What we say about each server: is there a way in, and is something behind it?"""

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from cloudsentinel.account.identities import identity
from cloudsentinel.analyse import TARGETS, Analysis
from cloudsentinel.answers import Missing
from cloudsentinel.engine.discover import Step
from cloudsentinel.engine.onward import Onward
from cloudsentinel.engine.result import Behind, Finding, Path, ServerView, State
from cloudsentinel.engine.rules import Fact
from cloudsentinel.engine.severity import LEVELS
from cloudsentinel.knowledge.targets import EVERYTHING, Beyond, beyond, readable

from .doors import Doors
from .paths import Paths
from .words import joined, many, number, some

GETS = (
    ("reads", "reads", "may read"),
    ("writes", "changes", "may change"),
    ("found", "finds logins in", "may find logins in"),
)
STATES: tuple[State, ...] = ("path", "possible", "open", "closed", "quiet")


@dataclass(frozen=True, slots=True)
class Inside:
    """What somebody has who runs commands on one server."""

    goals: dict[Fact, bool]  # a target, and whether we are sure
    how: dict[Fact, Step]
    role: str | None
    usable: bool  # the server hands out the role's credentials
    gaps: tuple[Missing, ...]
    beyond: Beyond

    @property
    def cut(self) -> bool:
        """We didn't see everything, so "nothing" would be too much to say."""
        return bool(self.gaps or self.beyond.services)

    @property
    def prize(self) -> str:
        names = {f.name for f in self.goals}
        return "the whole account" if "admin" in names else "your data" if self.goals else ""


class Servers:
    def __init__(
        self,
        found: Analysis,
        paths: Paths,
        made: Sequence[Path],
        findings: Iterable[Finding],
        *,
        now: datetime,
        looked_at: frozenset[str],
    ) -> None:
        self._found, self._look, self._paths = found, found.look, paths
        self._things, self._gaps = paths.things, paths.gaps
        self._now, self._looked_at = now, looked_at
        self._onward = Onward(found.inside)
        self._through: dict[str, list[Path]] = {}
        for path in made:
            for arn in {s.target.id for s in path.steps if s.gives == "runs_code"}:
                self._through.setdefault(arn, []).append(path)
        self._findings: dict[str, list[str]] = {}
        for one in findings:
            self._findings.setdefault(one.thing.id, []).append(one.key)

    def all(self) -> list[ServerView]:
        views = [self._view(arn) for (arn,) in self._look.all("server").rows]
        return sorted(views, key=self._order)

    def _order(self, view: ServerView) -> tuple[object, ...]:
        worst = min(
            (LEVELS.index(p.severity.level) for p in self._through.get(view.thing.id, []) if p.counts),
            default=len(LEVELS),
        )
        return STATES.index(view.state), worst, view.thing.name, view.thing.id

    def inside(self, arn: str) -> Inside:
        return self._look.picture.once(("inside", arn), lambda: self._inside(arn))

    def _inside(self, arn: str) -> Inside:
        start = Fact("runs_code", (arn,))
        gives = self._onward.gained(start)
        sure = _sure(start, gives)
        goals = {f: f in sure for f in sorted(gives) if f.name in TARGETS and f not in self._found.on_purpose}
        rows = self._look.options("server_role", (arn, None)).rows
        role = rows[0][1] if rows else None
        ends = self._onward.lost([start, *gives])
        gaps = dict.fromkeys(m for s in ends for m in s.answer.missing if m.scope != "account")
        usable = role is not None and Fact("holds", (role,)) in gives
        named = Beyond()
        if role is not None and usable:
            named = self._look.picture.once(("beyond", role), lambda: self._beyond(role))
        return Inside(goals, {f: gives[f][0] for f in goals}, role, usable, tuple(gaps), named)

    def _beyond(self, role: str) -> Beyond:
        return readable(self._look, lambda look: beyond(identity(look.picture, role)), Beyond())

    def way_in(self, arn: str) -> bool:
        return self._paths.doors(arn).maybe or Fact("runs_code", (arn,)) in self._found.outside.facts

    # ---- one server

    def _view(self, arn: str) -> ServerView:
        doors, inside = self._paths.doors(arn), self.inside(arn)
        every = self._through.get(arn, [])
        counted = [p for p in every if p.counts]
        state = self._state(arn, doors, inside, counted)
        accepted = len(every) - len(counted)
        said = [doors.say(self._now, inside.prize), *self._behind_it(inside)]
        if state == "possible":
            said.append(f"Not settled: {counted[0].unknowns[0].what}.")
        if accepted:
            said.append(f"You accepted {many(accepted, 'path')} through it.")
        return ServerView(
            thing=self._things(arn),
            state=state,
            title=_title(state, doors, inside, counted, accepted),
            say=" ".join(said),
            running=not doors.off,
            doors=doors.views(),
            role=self._things(inside.role) if inside.role else None,
            behind=self._behind(inside),
            paths=list(dict.fromkeys(p.path_key for p in every)),
            findings=self._findings.get(arn, []),
            next=self._next(doors, inside, counted),
        )

    def _state(self, arn: str, doors: Doors, inside: Inside, counted: Sequence[Path]) -> State:
        if counted:
            return "path" if any(p.status == "confirmed" for p in counted) else "possible"
        if doors.off:
            return "closed"
        if self.way_in(arn):
            return "open"
        return "closed" if inside.goals else "quiet"

    def _behind(self, inside: Inside) -> list[Behind]:
        made = [
            Behind(
                thing=self._things(goal.args[0]),
                how=self._paths.say(inside.how[goal]),
                important=self._paths.matters(goal)[0] == "high",
            )
            for goal in inside.goals
        ]
        return sorted(made, key=lambda b: (not b.important, b.thing.name, b.how))

    def _behind_it(self, inside: Inside) -> list[str]:
        """The second half: what somebody would get to from here."""
        said = []
        if inside.role is None and not inside.gaps:
            return ["It has no role."]
        if inside.role is not None and not inside.usable and not inside.gaps:
            return ["It hands out no credentials, because its metadata service is off."]
        if gets := [text for sure in (True, False) for text in self._gets(inside, sure=sure)]:
            said.append(f"Its role {joined(gets)}.")
        if not inside.goals and not inside.cut:
            said.append("Its role reaches nothing that we look at.")
        if inside.gaps:
            said.append(f"We couldn't read {inside.gaps[0].what}, so there may be more behind it.")
        if inside.beyond.services and not inside.goals:
            said.append(f"Its role may also use {some(inside.beyond.services)}. {_not_yet(inside.beyond)}")
        return said

    def _gets(self, inside: Inside, *, sure: bool) -> Iterator[str]:
        """ "reads customer records", "may change edge logs". The most important names first."""
        goals = [g for g, known in inside.goals.items() if known is sure]
        if any(g.name == "admin" for g in goals):
            yield "controls the whole account" if sure else "may control the whole account"
            return
        goals.sort(key=lambda g: (self._paths.matters(g)[0] != "high", self._things.plain(g.args[0])))
        for kind, does, could in GETS:
            if names := [self._things.plain(g.args[0]) for g in goals if g.name == kind]:
                yield f"{does if sure else could} {some(names)}"

    def _next(self, doors: Doors, inside: Inside, counted: Sequence[Path]) -> str:
        """The first that fits."""
        for path in counted:
            for gap in path.unknowns:
                if gap.settle_by.startswith("Allow "):
                    return f"{gap.settle_by} It settles the possible path."
        for missing in (*doors.gaps, *inside.gaps):
            if permission := self._gaps.about(missing).permission:
                return f"Allow {permission} and scan again. Then we can see the rest."
        if other := [r for r in inside.beyond.regions if r not in self._looked_at]:
            return f"Its role names things in {joined(other[:2])}. Scan there too."
        if inside.beyond.services:
            return _not_yet(inside.beyond)
        return "Nothing more to look at from here."


def _not_yet(named: Beyond) -> str:
    if named.services == (EVERYTHING,):
        return "CloudSentinel only looks at S3 so far."
    return f"CloudSentinel doesn't look at {some(named.services)} yet."


def _sure(start: Fact, gives: Mapping[Fact, tuple[Step, ...]]) -> set[Fact]:
    """What holds without anything we couldn't read."""
    sure, more = {start}, True
    while more:
        new = {
            fact
            for fact, steps in gives.items()
            if fact not in sure and any(not s.cost()[0] and sure.issuperset(s.before) for s in steps)
        }
        sure |= new
        more = bool(new)
    return sure


def _title(state: State, doors: Doors, inside: Inside, counted: Sequence[Path], accepted: int) -> str:
    match state:
        case "path":
            sure = [p for p in counted if p.status == "confirmed"]
            return f"{_ways(len(sure))} to {_what(sure)}"
        case "possible":
            return f"{_ways(len(counted))}, if we're missing something"
        case "open":
            open_ = "Open" if doors.sure else "Perhaps open"
            if inside.goals:  # the ways were accepted, or a setting leaves them out
                return (
                    f"{open_}. You accepted what is behind it"
                    if accepted
                    else f"{open_}, with data behind it"
                )
            return (
                f"{open_}. We couldn't see everything behind it"
                if inside.cut
                else f"{open_}, nothing behind it"
            )
        case "closed":
            what = "admin rights" if any(f.name == "admin" for f in inside.goals) else "data"
            if doors.off:
                return f"Stopped, with {what} behind it" if inside.goals else "Stopped"
            if doors.gaps:  # not "shut": we don't know that
                there = "There are" if what == "admin rights" else "There is"
                return f"{there} {what} behind it. We couldn't see every way in"
            known = any(inside.goals.values())
            return f"Shut, with {what} behind it" if known else f"Shut, perhaps with {what} behind it"
        case "quiet":
            return "Nothing found so far" if inside.cut or doors.gaps else "Nothing found"


def _ways(n: int) -> str:
    return f"{number(n).capitalize()} way{'' if n == 1 else 's'}"


def _what(paths: Iterable[Path]) -> str:
    gains = {p.steps[-1].gives for p in paths}
    if "admin" in gains:
        return "your whole account"
    return "a login" if gains == {"found"} else "your data"
