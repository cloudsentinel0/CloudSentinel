"""Finds every step that is possible, until nothing new comes out. There is no limit on depth."""

from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from cloudsentinel.answers import Answer, Missing, Value

from .rules import FACTS, Env, Fact, Look, Pattern, Rule

Key = tuple[str, tuple[tuple[str, str], ...]]
Move = tuple[str, Fact, frozenset[Fact]]
Cost = tuple[int, int, int, int]  # gaps, assumptions, destructive steps, steps


@dataclass(frozen=True, slots=True, eq=False)
class Step:
    """One way to gain one fact."""

    rule: Rule
    env: Env
    fact: Fact
    before: tuple[Fact, ...]  # the facts it uses, in the order of the rule
    checks: tuple[tuple[Pattern, Answer], ...]  # every question with its answer, in the order of the rule
    missing: tuple[Missing, ...]

    def key(self) -> Key:
        """The step with everything it touches. Two functions that carry the same role are two steps."""
        return self.rule.id, tuple(sorted(self.env.items()))

    def move(self) -> Move:
        """What is gained from what, no matter by which thing in the middle. To leave out a move is to leave out all
        of them, so "close function 1" never looks like the end of it."""
        return self.rule.id, self.fact, frozenset(self.before)

    def cost(self) -> Cost:
        gaps = sum(m.scope != "account" for m in self.missing)
        return gaps, int(bool(self.rule.assumes)), int(self.rule.destructive), 1


@dataclass(frozen=True, slots=True)
class Stop:
    """A need that ended a line: a no, or something we couldn't look at."""

    rule: Rule
    env: Env  # what was known at that moment
    need: Pattern
    answer: Answer


@dataclass(slots=True)
class Found:
    start: tuple[Fact, ...]
    steps: list[Step] = field(default_factory=list)
    facts: dict[Fact, None] = field(default_factory=dict)  # a set that remembers its order
    blocked: list[Stop] = field(default_factory=list)  # a need was a no
    open_ends: list[Stop] = field(default_factory=list)  # nothing says yes, we only couldn't look


def discover(
    rules: Iterable[Rule],
    look: Look,
    start: Iterable[Fact],
    *,
    note_blocked: bool = False,
    master: str = "admin",
) -> Found:
    """More facts only ever add steps.

    An identity that controls the whole account is followed no further, whatever it could do next adds nothing. So
    the rule that gives `master` is tried first, and no other rule is tried with that identity as the one acting.
    """
    search = _Search(tuple(rules), look, tuple(start), note_blocked, master)
    search.run()
    found = search.found
    found.steps.sort(key=Step.key)  # same account, same order, whatever came first
    for stops in (found.blocked, found.open_ends):
        stops.sort(key=_stop_key)
    return found


def _stop_key(s: Stop) -> tuple[str, list[tuple[str, str]], str]:
    return s.rule.id, sorted(s.env.items()), str(s.need)


@dataclass(frozen=True, slots=True)
class _Line:
    """A step that is being put together. Needs are met in any order, `used` and `checks` remember their place."""

    env: Env
    left: frozenset[int]
    used: tuple[tuple[int, Fact], ...] = ()
    checks: tuple[tuple[int, Pattern, Answer], ...] = ()


class _Search:
    def __init__(
        self, rules: tuple[Rule, ...], look: Look, start: tuple[Fact, ...], note: bool, master: str
    ) -> None:
        self.look, self.note, self.master = look, note, master
        self.found = Found(start)
        self.fact_names = FACTS | {r.gives.name for r in rules} | {f.name for f in start}
        self.rules = sorted(rules, key=lambda r: (r.gives.name != master, r.id))
        for rule in self.rules:
            facts = sum(n.name in self.fact_names for n in rule.needs)
            if not facts:
                raise ValueError(f"{rule.id} needs nothing that an attacker has, so it never starts")
            if rule.gives.name == master and facts > 1:
                # Else it would depend on the order of things whether somebody counts as master
                raise ValueError(f"{rule.id} gives {master} and needs more than one fact")
        self.by_name: dict[str, list[Fact]] = {}
        self.masters: set[str] = set()
        self.seen: set[Key] = set()
        self.stopped: set[tuple[str, tuple[tuple[str, str], ...], str]] = set()

    def run(self) -> None:
        todo = deque(self.found.start)
        while todo:
            fact = todo.popleft()
            if fact in self.found.facts:
                continue
            self.found.facts[fact] = None
            self.by_name.setdefault(fact.name, []).append(fact)
            for rule in self.rules:
                for step in self._steps(rule, fact):
                    if step.key() not in self.seen:
                        self.seen.add(step.key())
                        self.found.steps.append(step)
                        todo.append(step.fact)
                        if rule.gives.name == self.master and rule.who and not step.cost()[0]:
                            self.masters.add(step.env[rule.who])

    def _steps(self, rule: Rule, fact: Fact) -> Iterator[Step]:
        """Every step of this rule that uses this fact."""
        every = frozenset(range(len(rule.needs)))
        for n, need in enumerate(rule.needs):
            if need.name == fact.name and (env := need.fit(fact.args, {})) is not None:
                yield from self._finish(rule, _Line(env, every - {n}, ((n, fact),)))

    def _finish(self, rule: Rule, first: _Line) -> Iterator[Step]:
        lines = [first]
        while lines:
            line = lines.pop()
            if self._acts_as_master(rule, line.env):
                continue
            if line.left:
                lines += self._next(rule, line)
            elif (step := _step(rule, line)).fact not in step.before:
                yield step

    def _acts_as_master(self, rule: Rule, env: Env) -> bool:
        return rule.gives.name != self.master and env.get(rule.who) in self.masters

    def _next(self, rule: Rule, line: _Line) -> list[_Line]:
        """Meets one more need. First what has nothing left to look up: one no there ends the line."""

        def effort(n: int) -> tuple[int, int]:
            need = rule.needs[n]
            if need.name in self.fact_names:
                return 1, n
            return (0 if need.variables <= line.env.keys() else 2), n

        n = min(line.left, key=effort)
        need, left = rule.needs[n], line.left - {n}
        if need.name in self.fact_names:
            fits = ((f, need.fit(f.args, line.env)) for f in self.by_name.get(need.name, []))
            return [_Line(env, left, (*line.used, (n, f)), line.checks) for f, env in fits if env is not None]
        more = []
        for env in self._candidates(rule, need, line.env):
            answer = self.look.ask(need.name, need.filled(env))
            if answer.value is Value.DENIED:
                if self.note:
                    self._stop(self.found.blocked, Stop(rule, env, need, answer))
            elif any(m.blind for m in answer.missing):  # a possible step needs a yes somewhere
                self._stop(self.found.open_ends, Stop(rule, env, need, answer))
            else:
                more.append(_Line(env, left, line.used, (*line.checks, (n, need, answer))))
        return more

    def _candidates(self, rule: Rule, need: Pattern, env: Env) -> list[Env]:
        if need.variables <= env.keys():
            return [env]
        options = self.look.options(need.name, need.fill(env))
        if options.not_read:
            self._stop(
                self.found.open_ends, Stop(rule, env, need, Answer(Value.UNKNOWN, missing=options.not_read))
            )
        fits = (need.fit(row, env) for row in dict.fromkeys(options.rows))
        return [e for e in fits if e is not None]

    def _stop(self, where: list[Stop], stop: Stop) -> None:
        """Once each: a fact that meets two needs of a step brings up the same question twice."""
        key = stop.rule.id, tuple(sorted(stop.env.items())), str(stop.need)
        if key not in self.stopped:
            self.stopped.add(key)
            where.append(stop)


def _step(rule: Rule, line: _Line) -> Step:
    checks = tuple((need, answer) for _, need, answer in sorted(line.checks, key=lambda c: c[0]))
    return Step(
        rule=rule,
        env=line.env,
        fact=Fact(rule.gives.name, rule.gives.filled(line.env)),
        before=tuple(f for _, f in sorted(line.used, key=lambda u: u[0])),
        checks=checks,
        missing=tuple(dict.fromkeys(m for _, answer in checks for m in answer.missing)),
    )
