"""From the steps an attacker takes to a path that a person can read."""

from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Literal

from cloudsentinel.analyse import Analysis, Way, behind
from cloudsentinel.engine import result
from cloudsentinel.engine.discover import Step
from cloudsentinel.engine.keys import pair_key, path_key, variant_key
from cloudsentinel.engine.result import MarkKind
from cloudsentinel.engine.rules import FACTS, Fact
from cloudsentinel.engine.severity import LEVELS, Importance, importance, level, likelihood
from cloudsentinel.knowledge.questions.base import ANYONE, INTERNET
from cloudsentinel.knowledge.targets import tags_of, targets

from .checks import Checks
from .doors import Doors
from .things import Things

Marked = Callable[[str, MarkKind], bool]
AUDIT = ("writes",)  # changing the audit log hides the traces, reading it doesn't


class Paths:
    def __init__(self, found: Analysis, checks: Checks, marked: Marked, ages: Mapping[str, datetime]) -> None:
        self._found, self._look = found, found.look
        self._checks, self.things, self.gaps = checks, checks.things, checks.gaps
        self._marked, self._ages = marked, ages
        self._doors: dict[str, Doors] = {}

    def doors(self, server: str) -> Doors:
        if server not in self._doors:
            self._doors[server] = Doors(self._look, self._checks, server)
        return self._doors[server]

    def all(self) -> list[result.Path]:
        made = [self._path(way) for way in self._found.ways]
        return sorted(made, key=order)

    def matters(self, target: Fact) -> tuple[Importance, str]:
        """How much it is worth to somebody who gets there."""
        thing = self.things(target.args[0])
        if target.name in AUDIT and self._marked(thing.id, "audit_log"):
            return "high", "You said that the audit log is in it. Whoever changes it hides their traces"
        mark: Literal["important", "not_important"] | None = None
        if self._marked(thing.id, "important"):
            mark = "important"
        elif self._marked(thing.id, "not_important"):
            mark = "not_important"
        return importance(
            thing.name,
            "account" if target.name == "admin" else thing.kind,
            words=targets().words,
            names=self._look.settings.important_words,
            tags=tags_of(self._look, thing.id),
            mark=mark,
        )

    def _path(self, way: Way) -> result.Path:
        begins = _start(way)
        servers = [f.args[0] for f in (s.fact for s in way.steps) if f.name == "runs_code"]
        assumed = next((s for s in way.steps if s.rule.assumes), None)
        door = self.doors(assumed.fact.args[0]) if assumed and assumed.fact.name == "runs_code" else None
        likely, why = likelihood(None if assumed is None else door.openings if door else (), targets().words)
        matters, reason = self.matters(way.target)
        who = door.who if door else ""
        asks = frozenset[str]().union(*(map(str, behind(self._look, s)) for s in way.steps))
        ages = [self._ages[a] for a in asks if a in self._ages]
        return result.Path(
            variant_key=variant_key(way.steps),
            path_key=path_key(way.steps, self.things.stable),
            pair_key=pair_key(begins, way.target, self.things.stable),
            title=self._title(way, servers),
            start=self._narrow(begins, who),
            target=self.things(way.target.args[0]),
            status=way.status.word,
            severity=result.Severity(
                level=level(likely, matters), likelihood=likely, impact=matters, reasons=[why, reason]
            ),
            steps=[self._step(s, who if s is assumed else "") for s in way.steps],
            assumptions=[self._say(s.rule.assumes, s, "") for s in way.steps if s.rule.assumes],
            unknowns=[self.gaps.shown(m) for m in way.status.gaps],
            also=[],
            through_server=servers[0] if servers else None,
            fixes=[],
            oldest_fact=min(ages, default=None),
            change="first",
            accepted=None,
        )

    def _step(self, step: Step, who: str) -> result.Step:
        rule = step.rule
        source = step.env[rule.who] if rule.who else step.before[0].args[0]
        things = {name: self._narrow(value, who) for name, value in sorted(step.env.items())}
        return result.Step(
            rule=rule.id,
            say=self._say(rule.say, step, who),
            source=self._narrow(source, who),
            target=self.things(step.fact.args[0]),
            gives=step.fact.name,
            things=things,
            checks=[
                self._checks.make(need.name, need.filled(step.env), answer, who)
                for need, answer in step.checks
                if need.name not in FACTS
            ],
            assumes=self._say(rule.assumes, step, who) if rule.assumes else None,
            changes=rule.changes,
            destructive=rule.destructive,
            learn_more=list(rule.learn_more),
        )

    def _narrow(self, name: str, who: str) -> result.Thing:
        """Not "the internet" when only one office gets in."""
        thing = self.things(name)
        return thing.model_copy(update={"name": who}) if who and name == INTERNET else thing

    def say(self, step: Step) -> str:
        return self._say(step.rule.say, step, "")

    def _say(self, text: str, step: Step, who: str) -> str:
        words = {name: self.things.shown(value) for name, value in step.env.items()}
        if who:
            words |= {name: who for name, value in step.env.items() if value == INTERNET}
        return text.format(**words)

    def _title(self, way: Way, servers: list[str]) -> str:
        end = gain(way.target, self.things)
        if servers:
            named = "the server" if self.things.one_server else self.things(servers[0]).name
            return f"Through {named} to {end}"
        if len(way.steps) == 1:
            return f"Straight to {end}"
        first = next((s.fact.args[0] for s in way.steps if s.fact.name == "holds"), None)
        if first is None:
            return f"From outside to {end}"
        who = self.things(first)
        return f"Through the {who.kind} {who.name} to {end}"


def gain(target: Fact, things: Things) -> str:
    """What the attacker has in the end, for a title."""
    if target.name == "admin":
        return "the whole account"
    name = things.plain(target.args[0])
    return {"reads": name, "writes": f"changing {name}", "found": f"a login in {name}"}[target.name]


def order(path: result.Path) -> tuple[object, ...]:
    """The same account always gives the same list."""
    return (
        LEVELS.index(path.severity.level),
        path.status != "confirmed",
        len(path.assumptions),
        len(path.steps),
        path.title,
        path.path_key,
        path.variant_key,
    )


def _start(way: Way) -> str:
    """The most specific one that it uses: an outside account, then anyone with an account, then the internet."""
    used = {f.args[0] for s in way.steps for f in s.before if f.name == "outside"}
    return min(used, key=lambda who: ({ANYONE: 1, INTERNET: 2}.get(who, 0), who))
